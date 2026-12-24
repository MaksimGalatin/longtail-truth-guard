# -*- coding: utf-8 -*-
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Единый сервисный слой LongTail Truth Guard для CLI, HTTP-дашборда и MCP-сервера."""
from __future__ import annotations

import csv
import hashlib
import io
import json
from typing import Any

from solders.pubkey import Pubkey
from solders.signature import Signature

from .analytics import (
    analyze_ohlcv_microstructure,
    compare_token_pools,
    compute_noise_reduction_lift,
    evaluate_ohlcv_backtest,
)
from .analyzer import TruthReport, analyze_pool, build_symbol_index
from .coingecko import CoinGeckoSolanaClient, PoolSnapshot
from .demo import run_demo_showcase
from .ledger import TruthLedger, forecast_memo, verify_solana_memo_tx
from .proofs import verify_receipt_offline
from .security import TokenSecurityReport, inspect_solana_token_security
from .watchlist import WatchlistStore


def _csv_safe(val: Any) -> str:
    """Нейтрализация CSV Injection (=, +, -, @, tab, cr) перед экспортом."""
    s = str("" if val is None else val)
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + s
    return s


def export_reports_csv(reports: list[dict[str, Any]]) -> str:
    """Генерирует безопасный CSV по результатам скана/инспекции."""
    buf = io.StringIO()
    cols = [
        "pool_name", "dex", "pool_address", "base_token_address", "truth_score",
        "verdict", "expected_direction", "reserve_in_usd", "volume_h1_usd",
        "unique_traders_h1", "mint_authority_disabled", "freeze_authority_disabled",
        "top10_holders_pct", "lp_locked_pct", "warnings",
    ]
    w = csv.writer(buf)
    w.writerow(cols)
    for r in reports:
        row = []
        for c in cols:
            v = "; ".join(r.get("warnings") or []) if c == "warnings" else r.get(c)
            row.append(_csv_safe(v))
        w.writerow(row)
    return buf.getvalue()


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
    profile: str = "BALANCED",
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
        profile=profile,
    )


def _resolve_pools_for_query(query: str, client: CoinGeckoSolanaClient) -> list[PoolSnapshot]:
    q = str(query or "").strip()
    if not q:
        raise ValueError("empty query or address")
    pools: list[PoolSnapshot] = []
    is_pubkey_like = 32 <= len(q) <= 44 and q.isalnum()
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
    return pools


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
    profile: str = "BALANCED",
) -> dict[str, Any]:
    """Точечный аудит пула, mint-адреса токена или тикера на Solana (CoinGecko + RPC/RugCheck)."""
    pools = _resolve_pools_for_query(query, client)[: max(1, min(15, int(limit)))]
    return _score_pools(
        pools,
        client=client,
        ledger=ledger,
        horizon_minutes=horizon_minutes,
        commit=commit,
        anchor_solana=anchor_solana,
        with_security=with_security,
        profile=profile,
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
    profile: str = "BALANCED",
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
        reports.append(
            analyze_pool(p, symbol_index=idx, horizon_minutes=horizon_minutes, security=sec_rep, profile=profile)
        )

    committed: list[str] = []
    if commit:
        for rep in reports:
            rec = ledger.commit_forecast(rep, anchor_solana=anchor_solana)
            committed.append(rec.forecast_sha256)

    return {
        "attribution": "Data by CoinGecko API",
        "source": client.source_label,
        "profile": profile,
        "count": len(reports),
        "committed_count": len(committed),
        "committed_sha256": committed,
        "noise_lift": compute_noise_reduction_lift(reports),
        "cache": client.cache_stats() if hasattr(client, "cache_stats") else {},
        "reports": [r.to_dict() for r in reports],
        "security_audits": {k: v.to_dict() for k, v in sec_cache.items()},
    }


def backtest_target(
    query: str,
    client: CoinGeckoSolanaClient,
    *,
    timeframe: str = "hour",
    aggregate: int = 1,
    limit: int = 48,
) -> dict[str, Any]:
    """Запускает микроструктурный анализ свечей и исторический бэктест на ведущем пуле."""
    pools = _resolve_pools_for_query(query, client)
    if not pools:
        return {"attribution": "Data by CoinGecko API", "ok": False, "error": "pool_not_found"}
    lead = max(pools, key=lambda p: p.reserve_in_usd)
    candles = client.fetch_pool_ohlcv(lead.pool_address, timeframe=timeframe, aggregate=aggregate, limit=limit)
    return {
        "attribution": "Data by CoinGecko API",
        "ok": True,
        "pool_address": lead.pool_address,
        "pool_name": lead.name,
        "dex": lead.dex,
        "microstructure": analyze_ohlcv_microstructure(candles),
        "backtest": evaluate_ohlcv_backtest(candles),
        "candles": [
            {"timestamp": c.timestamp, "open": c.open, "high": c.high, "low": c.low, "close": c.close, "volume_usd": c.volume_usd}
            for c in candles
        ],
    }


def compare_dex_target(
    query: str,
    client: CoinGeckoSolanaClient,
    ledger: TruthLedger,
    *,
    with_security: bool = True,
    profile: str = "BALANCED",
) -> dict[str, Any]:
    """Сравнивает все доступные DEX-пулы токена и выделяет лучший маршрут исполнения."""
    pools = _resolve_pools_for_query(query, client)[:10]
    idx = build_symbol_index(pools)
    sec_cache: dict[str, TokenSecurityReport] = {}
    reps: list[TruthReport] = []
    for p in pools:
        sec_rep = None
        if with_security and p.base_token_address:
            if p.base_token_address not in sec_cache:
                sec_cache[p.base_token_address] = inspect_solana_token_security(p.base_token_address)
            sec_rep = sec_cache[p.base_token_address]
        reps.append(analyze_pool(p, symbol_index=idx, security=sec_rep, profile=profile))
    cmp_res = compare_token_pools(reps)
    cmp_res["attribution"] = "Data by CoinGecko API"
    return cmp_res


def run_watchlist_check(
    client: CoinGeckoSolanaClient,
    ledger: TruthLedger,
    store: WatchlistStore,
    *,
    profile: str = "BALANCED",
    webhook_url: str | None = None,
) -> dict[str, Any]:
    """Перепроверяет все сохранённые цели Watchlist и возвращает сработавшие алерты."""
    targets = store.list_targets()
    all_alerts: list[dict[str, Any]] = []
    checked: list[dict[str, Any]] = []
    for item in targets:
        tgt = item["target"]
        res = inspect_target(tgt, client, ledger, with_security=True, limit=1, profile=profile)
        reps = res.get("reports") or []
        if not reps:
            continue
        rep = reps[0]
        alerts = store.evaluate_snapshot(tgt, rep, webhook_url=webhook_url)
        for a in alerts:
            all_alerts.append({"target": tgt, **a})
        checked.append({"target": tgt, "truth_score": rep.get("truth_score"), "verdict": rep.get("verdict"), "alerts": alerts})
    return {"checked_count": len(checked), "alerts_count": len(all_alerts), "checked": checked, "alerts": all_alerts}


def verify_forecast_proof(ledger: TruthLedger, sha256_prefix: str, *, on_chain: bool = False) -> dict[str, Any]:
    """Проверяет SHA-256 и подпись Ed25519 сохранённого прогноза; с on_chain — ещё и его якорь в Solana."""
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
    anchor: dict[str, Any] | None = None
    if on_chain:
        if row["solana_tx"]:
            memo = forecast_memo(str(row["forecast_sha256"]), datetime.fromisoformat(row["deadline_utc"]))
            anchor = verify_solana_memo_tx(str(row["solana_tx"]), memo, str(row["signer_pubkey"]))
        else:
            anchor = {"verified": False, "error": "This forecast was not anchored"}
        ok = ok and bool(anchor["verified"])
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
        "anchor": anchor,
        "attribution": "Data by CoinGecko API",
    }


def export_proof_bundle(ledger: TruthLedger, sha256_prefix: str) -> dict[str, Any]:
    """Собирает переносимый JSON Proof Bundle (с Merkle Proof и prev_record_sha256) для независимой проверки."""
    pref = str(sha256_prefix or "").strip().lower()
    rows = [r for r in ledger.list_forecasts(500) if str(r["forecast_sha256"]).lower().startswith(pref)]
    if not rows:
        raise LookupError("forecast_not_found")
    row = rows[0]
    ver = verify_forecast_proof(ledger, row["forecast_sha256"])
    merkle = ledger.get_merkle_proof(row["forecast_sha256"])
    from .cache import decode_json_strict
    bundle = {
        "bundle_version": "LTTG-PROOF-1.0",
        "attribution": "Data by CoinGecko API",
        "verification": ver,
        "canonical_json": row["canonical_json"],
        "payload": decode_json_strict(row["canonical_json"]),
        "forecast": {
            "forecast_sha256": row["forecast_sha256"],
            "signer_pubkey": row["signer_pubkey"],
            "signature_b58": row["signature_b58"],
            "prev_record_sha256": row.get("prev_record_sha256", ""),
            "solana_tx": row["solana_tx"],
        },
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
            "post_mortem": row.get("post_mortem"),
            "resolved_at_utc": row["resolved_at_utc"],
        },
    }
    if merkle:
        bundle["merkle_root"] = merkle["merkle_root"]
        bundle["merkle_proof"] = merkle["merkle_proof"]
        bundle["merkle_batch_id"] = merkle["batch_id"]
    return bundle


__all__ = [
    "backtest_target",
    "compare_dex_target",
    "export_proof_bundle",
    "export_reports_csv",
    "inspect_target",
    "run_demo_showcase",
    "run_watchlist_check",
    "scan_pools",
    "verify_forecast_proof",
    "verify_receipt_offline",
    "verify_solana_memo_tx",
]
