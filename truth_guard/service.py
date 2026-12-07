# -*- coding: utf-8 -*-
"""Единый сервисный слой LongTail Truth Guard для CLI, HTTP-дашборда и MCP-сервера."""
from __future__ import annotations

import hashlib
import json
from typing import Any

from solders.pubkey import Pubkey
from solders.signature import Signature

from .analyzer import TruthReport, analyze_pool, build_symbol_index
from .coingecko import CoinGeckoSolanaClient, PoolSnapshot
from .ledger import TruthLedger
from .security import TokenSecurityReport, inspect_solana_token_security


def scan_pools(
    client: CoinGeckoSolanaClient,
    ledger: TruthLedger,
    *,
    mode: str = "trending",
    limit: int = 10,
    horizon_minutes: int = 60,
    commit: bool = False,
    anchor_solana: bool = False,
    with_security: bool = False,
) -> dict[str, Any]:
    """Сканирует trending/new пулы Solana, проверяет качество и при необходимости подписывает прогнозы."""
    raw_pools = client.fetch_new_pools() if mode == "new" else client.fetch_trending_pools()
    pools = raw_pools[: max(1, min(30, int(limit)))]
    return _score_pools(
        pools,
        client=client,
        ledger=ledger,
        horizon_minutes=horizon_minutes,
        commit=commit,
        anchor_solana=anchor_solana,
        with_security=with_security,
    )


def inspect_target(
    query: str,
    client: CoinGeckoSolanaClient,
    ledger: TruthLedger,
    *,
    horizon_minutes: int = 60,
    commit: bool = False,
    anchor_solana: bool = False,
    with_security: bool = True,
    limit: int = 5,
) -> dict[str, Any]:
    """Точечный аудит пула, mint-адреса токена или тикера на Solana (CoinGecko + RPC/RugCheck)."""
    q = str(query or "").strip()
    if not q:
        raise ValueError("empty query or address")

    pools: list[PoolSnapshot] = []
    # Base58 адрес в Solana имеет длину 32..44 символа без пробелов
    is_pubkey_like = len(q) >= 32 and len(q) <= 44 and q.isalnum()
    if is_pubkey_like:
        try:
            one = client.fetch_pool_details(q)
            if one is not None:
                pools = [one]
        except Exception:
            pools = []
        if not pools:
            try:
                pools = client.fetch_token_pools(q)
            except Exception:
                pools = []
    if not pools:
        pools = client.search_pools(q)

    pools = pools[: max(1, min(15, int(limit)))]
    return _score_pools(
        pools,
        client=client,
        ledger=ledger,
        horizon_minutes=horizon_minutes,
        commit=commit,
        anchor_solana=anchor_solana,
        with_security=with_security,
    )


def _score_pools(
    pools: list[PoolSnapshot],
    *,
    client: CoinGeckoSolanaClient,
    ledger: TruthLedger,
    horizon_minutes: int,
    commit: bool,
    anchor_solana: bool,
    with_security: bool,
) -> dict[str, Any]:
    idx = build_symbol_index(pools)
    sec_cache: dict[str, TokenSecurityReport] = {}
    reports: list[TruthReport] = []
    for p in pools:
        sec_rep: TokenSecurityReport | None = None
        if with_security and p.base_token_address:
            if p.base_token_address not in sec_cache:
                sec_cache[p.base_token_address] = inspect_solana_token_security(p.base_token_address)
            sec_rep = sec_cache[p.base_token_address]
        reports.append(analyze_pool(p, symbol_index=idx, horizon_minutes=horizon_minutes, security=sec_rep))

    committed: list[str] = []
    if commit:
        for rep in reports:
            rec = ledger.commit_forecast(rep, anchor_solana=anchor_solana)
            committed.append(rec.forecast_sha256)

    return {
        "attribution": "Data by CoinGecko API",
        "source": client.source_label,
        "count": len(reports),
        "committed_count": len(committed),
        "committed_sha256": committed,
        "reports": [r.to_dict() for r in reports],
        "security_audits": {k: v.to_dict() for k, v in sec_cache.items()},
    }


def verify_forecast_proof(ledger: TruthLedger, sha256_prefix: str) -> dict[str, Any]:
    """Проверяет SHA-256 и криптографическую подпись Ed25519 сохранённого прогноза."""
    pref = str(sha256_prefix or "").strip().lower()
    if not pref:
        return {"ok": False, "error": "empty_sha256_prefix"}
    rows = [r for r in ledger.list_forecasts(500) if str(r["forecast_sha256"]).lower().startswith(pref)]
    if not rows:
        return {"ok": False, "error": "forecast_not_found"}
    row = rows[0]
    canon = str(row["canonical_json"])
    recomputed_sha = hashlib.sha256(canon.encode("utf-8")).hexdigest()
    sig_ok = False
    try:
        sig_ok = Signature.from_string(str(row["signature_b58"])).verify(
            Pubkey.from_string(str(row["signer_pubkey"])),
            canon.encode("utf-8"),
        )
    except Exception:
        sig_ok = False

    ok = (recomputed_sha == row["forecast_sha256"]) and bool(sig_ok)
    return {
        "ok": ok,
        "forecast_sha256": row["forecast_sha256"],
        "sha256_matches": recomputed_sha == row["forecast_sha256"],
        "ed25519_valid": bool(sig_ok),
        "pool_name": row["pool_name"],
        "pool_address": row["pool_address"],
        "verdict": row["verdict"],
        "truth_score": row["truth_score"],
        "status": row["status"],
        "outcome": row["outcome"],
        "solana_tx": row["solana_tx"],
        "signer_pubkey": row["signer_pubkey"],
        "attribution": "Data by CoinGecko API",
    }


def export_proof_bundle(ledger: TruthLedger, sha256_prefix: str) -> dict[str, Any]:
    """Собирает переносимый JSON Proof Bundle для независимой проверки третьей стороной."""
    pref = str(sha256_prefix or "").strip().lower()
    rows = [r for r in ledger.list_forecasts(500) if str(r["forecast_sha256"]).lower().startswith(pref)]
    if not rows:
        raise LookupError("forecast_not_found")
    row = rows[0]
    ver = verify_forecast_proof(ledger, row["forecast_sha256"])
    return {
        "bundle_version": "LTTG-PROOF-1.0",
        "attribution": "Data by CoinGecko API",
        "verification": ver,
        "canonical_json": row["canonical_json"],
        "payload": json.loads(row["canonical_json"]),
        "signature": {
            "algorithm": "Ed25519",
            "signer_pubkey": row["signer_pubkey"],
            "signature_b58": row["signature_b58"],
            "forecast_sha256": row["forecast_sha256"],
            "solana_tx": row["solana_tx"],
        },
        "resolution": {
            "status": row["status"],
            "actual_close_usd": row["actual_close_usd"],
            "actual_return_pct": row["actual_return_pct"],
            "outcome": row["outcome"],
            "resolved_at_utc": row["resolved_at_utc"],
        },
    }
