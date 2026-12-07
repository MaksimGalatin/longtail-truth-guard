# -*- coding: utf-8 -*-
"""Бесплатная ончейн-проверка прав выпуска/заморозки и рисков минта Solana (RPC + RugCheck API)."""
from __future__ import annotations

import os
from dataclasses import asdict, dataclass, field
from typing import Any

import httpx

DEFAULT_MAINNET_RPC = "https://api.mainnet-beta.solana.com"
RUGCHECK_SUMMARY_URL = "https://api.rugcheck.xyz/v1/tokens/{mint}/report/summary"


@dataclass(slots=True)
class TokenSecurityReport:
    """Результат ончейн-проверки безопасности минта Solana при нулевом бюджете ($0)."""

    mint_address: str
    checked: bool = False
    mint_authority_disabled: bool | None = None
    freeze_authority_disabled: bool | None = None
    is_token_2022: bool = False
    decimals: int | None = None
    supply_raw: str | None = None
    rugcheck_score: float | None = None
    rugcheck_risks: list[str] = field(default_factory=list)
    security_penalty: int = 0
    warnings: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)
    source: str = "none"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def parse_mint_account_info(mint_address: str, rpc_payload: dict[str, Any]) -> dict[str, Any]:
    """Разбор ответа Solana getAccountInfo (jsonParsed) для проверки прав mint/freeze."""
    val = ((rpc_payload.get("result") or {}).get("value")) or {}
    if not val:
        return {"found": False}
    owner = str(val.get("owner") or "")
    is_2022 = owner == "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"
    parsed = (((val.get("data") or {}).get("parsed")) or {})
    info = parsed.get("info") or {}
    if parsed.get("type") != "mint" or not info:
        return {"found": True, "is_token_2022": is_2022, "parsed_mint": False}
    mint_auth = info.get("mintAuthority")
    freeze_auth = info.get("freezeAuthority")
    extensions = [
        str(ext.get("extension") or "")
        for ext in (info.get("extensions") or [])
        if isinstance(ext, dict) and ext.get("extension")
    ]
    return {
        "found": True,
        "parsed_mint": True,
        "is_token_2022": is_2022,
        "mint_authority_disabled": mint_auth is None,
        "freeze_authority_disabled": freeze_auth is None,
        "decimals": info.get("decimals"),
        "supply_raw": str(info.get("supply") or ""),
        "extensions": extensions,
    }


def inspect_solana_token_security(
    mint_address: str,
    *,
    rpc_url: str | None = None,
    use_rugcheck: bool = True,
    timeout: float = 8.0,
) -> TokenSecurityReport:
    """Проверяет mintAuthority, freezeAuthority через Solana RPC и риски через бесплатный RugCheck API."""
    mint = str(mint_address or "").strip()
    rep = TokenSecurityReport(mint_address=mint)
    if not mint:
        return rep

    sources: list[str] = []
    rpc = (rpc_url or os.environ.get("SOLANA_MAINNET_RPC_URL") or DEFAULT_MAINNET_RPC).strip()

    with httpx.Client(timeout=timeout) as client:
        # 1. Прямая проверка минта в Solana RPC (jsonParsed)
        try:
            r_rpc = client.post(
                rpc,
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "getAccountInfo",
                    "params": [mint, {"encoding": "jsonParsed"}],
                },
            )
            if r_rpc.status_code == 200:
                parsed = parse_mint_account_info(mint, r_rpc.json())
                if parsed.get("parsed_mint"):
                    rep.checked = True
                    sources.append("solana_rpc")
                    rep.is_token_2022 = bool(parsed.get("is_token_2022"))
                    rep.mint_authority_disabled = bool(parsed.get("mint_authority_disabled"))
                    rep.freeze_authority_disabled = bool(parsed.get("freeze_authority_disabled"))
                    rep.decimals = parsed.get("decimals")
                    rep.supply_raw = parsed.get("supply_raw")

                    if rep.mint_authority_disabled:
                        rep.reasons.append("On-chain RPC: Mint Authority отключена")
                    else:
                        rep.security_penalty += 25
                        rep.warnings.append("КРИТИЧНО: Mint Authority НЕ отключена (возможна допечатка)")

                    if rep.freeze_authority_disabled:
                        rep.reasons.append("On-chain RPC: Freeze Authority отключена")
                    else:
                        rep.security_penalty += 25
                        rep.warnings.append("КРИТИЧНО: Freeze Authority активна (риск заморозки кошельков)")

                    exts = set(parsed.get("extensions") or [])
                    if "permanentDelegate" in exts:
                        rep.security_penalty += 20
                        rep.warnings.append("КРИТИЧНО: расширение Token-2022 PermanentDelegate")
                    if "transferHook" in exts:
                        rep.security_penalty += 8
                        rep.warnings.append("ВНИМАНИЕ: расширение Token-2022 TransferHook")
        except Exception:
            pass

        # 2. Бесплатный скан через RugCheck API (без API-ключа)
        if use_rugcheck:
            try:
                r_rc = client.get(RUGCHECK_SUMMARY_URL.format(mint=mint), headers={"Accept": "application/json"})
                if r_rc.status_code == 200:
                    rc_data = r_rc.json()
                    if isinstance(rc_data, dict):
                        rep.checked = True
                        sources.append("rugcheck")
                        if rc_data.get("score") is not None:
                            try:
                                rep.rugcheck_score = float(rc_data["score"])
                            except (TypeError, ValueError):
                                pass
                        risks_raw = rc_data.get("risks") or []
                        high_cnt = 0
                        for item in risks_raw[:8]:
                            if not isinstance(item, dict):
                                continue
                            name = str(item.get("name") or "").strip()
                            lvl = str(item.get("level") or "").strip().lower()
                            if name:
                                label = f"[{lvl}] {name}" if lvl else name
                                rep.rugcheck_risks.append(label)
                                if lvl in ("danger", "critical", "high"):
                                    high_cnt += 1
                                    rep.warnings.append(f"RugCheck: {name} ({lvl})")
                        if high_cnt:
                            rep.security_penalty += min(25, high_cnt * 10)
                        elif rep.rugcheck_score is not None and rep.rugcheck_score <= 15:
                            rep.reasons.append(f"RugCheck: низкий профиль риска (score={rep.rugcheck_score:g})")
            except Exception:
                pass

    rep.security_penalty = min(60, rep.security_penalty)
    rep.source = "+".join(sources) if sources else "unavailable"
    return rep
