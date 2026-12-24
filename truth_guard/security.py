# -*- coding: utf-8 -*-
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Бесплатная ончейн-проверка прав выпуска/заморозки и рисков минта Solana (RPC + RugCheck API)."""
from __future__ import annotations

import base64
import os
from dataclasses import asdict, dataclass, field
from typing import Any

import httpx
from solders.pubkey import Pubkey

from .cache import TTLCache

DEFAULT_MAINNET_RPC = "https://api.mainnet-beta.solana.com"
RUGCHECK_SUMMARY_URL = "https://api.rugcheck.xyz/v1/tokens/{mint}/report/summary"
METAPLEX_METADATA_PROGRAM = Pubkey.from_string("metaqbxxUerdq28cj1RbAWkYQm3ybzjb6a8bt518x1s")
_SEC_CACHE = TTLCache(max_items=256, default_ttl_s=90.0)


@dataclass(slots=True)
class TokenSecurityReport:
    """Результат ончейн-проверки безопасности минта Solana при нулевом бюджете ($0)."""

    mint_address: str
    checked: bool = False
    mint_authority_disabled: bool | None = None
    freeze_authority_disabled: bool | None = None
    is_token_2022: bool = False
    is_metadata_mutable: bool | None = None
    update_authority: str | None = None
    decimals: int | None = None
    supply_raw: str | None = None
    top1_holder_pct: float | None = None
    top10_holders_pct: float | None = None
    holder_hhi: float | None = None
    lp_locked_pct: float | None = None
    transfer_fee_bps: int | None = None
    rugcheck_score: float | None = None
    rugcheck_risks: list[str] = field(default_factory=list)
    security_penalty: int = 0
    warnings: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)
    source: str = "none"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def derive_metaplex_metadata_pda(mint_address: str) -> str | None:
    """Вычисляет PDA-адрес Metaplex Token Metadata для указанного минта Solana."""
    try:
        mint_pk = Pubkey.from_string(mint_address)
        pda, _ = Pubkey.find_program_address(
            [b"metadata", bytes(METAPLEX_METADATA_PROGRAM), bytes(mint_pk)],
            METAPLEX_METADATA_PROGRAM,
        )
        return str(pda)
    except Exception:
        return None


def parse_metaplex_metadata_bytes(raw: bytes) -> dict[str, Any] | None:
    """Декодирует updateAuthority и флаг isMutable из Borsh-буфера Metaplex Metadata V1/V3."""
    if len(raw) < 72:
        return None
    try:
        offset = 1
        update_auth = str(Pubkey.from_bytes(raw[offset : offset + 32]))
        offset += 64  # update_authority (32) + mint (32)

        def _read_str() -> str:
            nonlocal offset
            if offset + 4 > len(raw):
                raise ValueError("eof")
            ln = int.from_bytes(raw[offset : offset + 4], "little")
            offset += 4
            if ln > 512 or offset + ln > len(raw):
                raise ValueError("bad str")
            val = raw[offset : offset + ln].decode("utf-8", errors="ignore").replace("\x00", "").strip()
            offset += ln
            return val

        name = _read_str()
        symbol = _read_str()
        uri = _read_str()
        offset += 2  # seller_fee_basis_points
        has_creators = raw[offset]
        offset += 1
        if has_creators == 1:
            cnt = int.from_bytes(raw[offset : offset + 4], "little")
            offset += 4 + cnt * 34
        offset += 1  # primary_sale_happened
        is_mutable = raw[offset] == 1 if offset < len(raw) else None
        return {
            "update_authority": update_auth,
            "name": name,
            "symbol": symbol,
            "uri": uri,
            "is_mutable": is_mutable,
        }
    except Exception:
        return None


def parse_largest_accounts(supply_raw: str | None, rpc_payload: dict[str, Any]) -> dict[str, float] | None:
    """Считает концентрацию Top-1, Top-10 держателей и HHI по ответу getTokenLargestAccounts."""
    items = ((rpc_payload.get("result") or {}).get("value")) or []
    try:
        supply = float(supply_raw or 0)
    except (TypeError, ValueError):
        return None
    if supply <= 0 or not items:
        return None
    shares: list[float] = []
    for it in items[:10]:
        if not isinstance(it, dict):
            continue
        try:
            amt = float(it.get("amount") or 0)
        except (TypeError, ValueError):
            continue
        if amt > 0:
            shares.append((amt / supply) * 100.0)
    if not shares:
        return None
    shares.sort(reverse=True)
    top1 = round(min(100.0, shares[0]), 2)
    top10 = round(min(100.0, sum(shares[:10])), 2)
    hhi = round(sum((s / 100.0) ** 2 for s in shares[:10]), 4)
    return {"top1_pct": top1, "top10_pct": top10, "holder_hhi": hhi}


def parse_rugcheck_lp_locked(rc_data: dict[str, Any]) -> float | None:
    """Извлекает максимальный процент залоченной/сожжённой LP-ликвидности из рынков RugCheck."""
    markets = rc_data.get("markets") or []
    best: float | None = None
    for m in markets:
        if not isinstance(m, dict):
            continue
        lp = m.get("lp") or {}
        if not isinstance(lp, dict):
            continue
        val = lp.get("lpLockedPct")
        if val is not None:
            try:
                pct = float(val)
                best = pct if best is None else max(best, pct)
            except (TypeError, ValueError):
                pass
    return round(best, 2) if best is not None else None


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
    transfer_fee_bps: int | None = None
    extensions: list[str] = []
    for ext in info.get("extensions") or []:
        if not isinstance(ext, dict) or not ext.get("extension"):
            continue
        ename = str(ext.get("extension"))
        extensions.append(ename)
        if ename == "transferFeeConfig":
            st = ext.get("state") or {}
            fee_obj = st.get("newerTransferFee") or st.get("olderTransferFee") or {}
            if isinstance(fee_obj, dict) and fee_obj.get("transferFeeBasisPoints") is not None:
                try:
                    transfer_fee_bps = int(fee_obj["transferFeeBasisPoints"])
                except (TypeError, ValueError):
                    pass
    return {
        "found": True,
        "parsed_mint": True,
        "is_token_2022": is_2022,
        "mint_authority_disabled": mint_auth is None,
        "freeze_authority_disabled": freeze_auth is None,
        "decimals": info.get("decimals"),
        "supply_raw": str(info.get("supply") or ""),
        "extensions": extensions,
        "transfer_fee_bps": transfer_fee_bps,
    }


def inspect_solana_token_security(
    mint_address: str,
    *,
    rpc_url: str | None = None,
    use_rugcheck: bool = True,
    use_cache: bool = True,
    timeout: float = 8.0,
) -> TokenSecurityReport:
    """Проверяет mint/freeze/Token-2022, Top-10 концентрацию, Metaplex isMutable и RugCheck LP Lock."""
    mint = str(mint_address or "").strip()
    rep = TokenSecurityReport(mint_address=mint)
    if not mint:
        return rep

    cache_key = f"sec:{mint}:{bool(use_rugcheck)}"
    if use_cache:
        cached = _SEC_CACHE.get(cache_key)
        if cached is not None:
            return cached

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
                    rep.transfer_fee_bps = parsed.get("transfer_fee_bps")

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
                    if rep.transfer_fee_bps is not None and rep.transfer_fee_bps > 0:
                        pct = rep.transfer_fee_bps / 100.0
                        if rep.transfer_fee_bps >= 500:
                            rep.security_penalty += 18
                        else:
                            rep.security_penalty += 6
                        rep.warnings.append(f"ВНИМАНИЕ: Token-2022 комиссия перевода {pct:.2f}% ({rep.transfer_fee_bps} bps)")
        except Exception:
            pass

        # 1b. Концентрация крупнейших держателей (Top-1 / Top-10 / HHI)
        if rep.supply_raw:
            try:
                r_top = client.post(
                    rpc,
                    json={"jsonrpc": "2.0", "id": 2, "method": "getTokenLargestAccounts", "params": [mint]},
                )
                if r_top.status_code == 200:
                    conc = parse_largest_accounts(rep.supply_raw, r_top.json())
                    if conc:
                        rep.top1_holder_pct = conc["top1_pct"]
                        rep.top10_holders_pct = conc["top10_pct"]
                        rep.holder_hhi = conc["holder_hhi"]
                        if rep.top10_holder_pct >= 65.0 if False else (rep.top10_holders_pct >= 65.0 or rep.top1_holder_pct >= 30.0):
                            rep.security_penalty += 12
                            rep.warnings.append(
                                f"Концентрация китов: Top-1={rep.top1_holder_pct}%, Top-10={rep.top10_holders_pct}%"
                            )
                        else:
                            rep.reasons.append(f"Распределение держателей: Top-10={rep.top10_holders_pct}%")
            except Exception:
                pass

        # 1c. Проверка изменяемости Metaplex метаданных (isMutable)
        pda = derive_metaplex_metadata_pda(mint)
        if pda:
            try:
                r_meta = client.post(
                    rpc,
                    json={
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "getAccountInfo",
                        "params": [pda, {"encoding": "base64"}],
                    },
                )
                if r_meta.status_code == 200:
                    val_m = ((r_meta.json().get("result") or {}).get("value")) or {}
                    b64_pair = val_m.get("data")
                    if isinstance(b64_pair, list) and b64_pair:
                        meta = parse_metaplex_metadata_bytes(base64.b64decode(b64_pair[0]))
                        if meta:
                            rep.is_metadata_mutable = meta.get("is_mutable")
                            rep.update_authority = meta.get("update_authority")
                            if rep.is_metadata_mutable is False:
                                rep.reasons.append("Metaplex Metadata неизменяема (isMutable=false)")
                            elif rep.is_metadata_mutable is True:
                                rep.security_penalty += 4
                                rep.warnings.append("Метаданные Metaplex изменяемы (isMutable=true)")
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
                        lp_pct = parse_rugcheck_lp_locked(rc_data)
                        if lp_pct is not None:
                            rep.lp_locked_pct = lp_pct
                            if lp_pct < 50.0:
                                rep.security_penalty += 10
                                rep.warnings.append(f"Низкая блокировка LP ({lp_pct:.1f}% locked)")
                            else:
                                rep.reasons.append(f"LP защищена ({lp_pct:.1f}% locked/burned)")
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

    rep.security_penalty = min(65, rep.security_penalty)
    rep.source = "+".join(sources) if sources else "unavailable"
    if use_cache:
        _SEC_CACHE.set(cache_key, rep)
    return rep
