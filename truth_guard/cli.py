# -*- coding: utf-8 -*-
"""CLI для LongTail Truth Guard."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from .analyzer import analyze_pool, build_symbol_index
from .coingecko import CoinGeckoSolanaClient
from .ledger import TruthLedger
from .server import serve_dashboard


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="truth-guard",
        description="LongTail Truth Guard — проверяемая аналитика малых токенов Solana (Data by CoinGecko API).",
    )
    parser.add_argument("--db", default="data/truth_guard.db", help="Путь к SQLite журналу прогнозов")
    parser.add_argument("--api-key", default=None, help="CoinGecko Analyst/Pro API ключ (или COINGECKO_API_KEY)")

    sub = parser.add_subparsers(dest="cmd", required=True)

    p_scan = sub.add_parser("scan", help="Просканировать новые/трендовые пулы Solana")
    p_scan.add_argument("--mode", choices=("trending", "new"), default="trending")
    p_scan.add_argument("--limit", type=int, default=10)
    p_scan.add_argument("--commit", action="store_true", help="Подписать и сохранить прогнозы в журнал")
    p_scan.add_argument("--anchor-solana", action="store_true", help="Отправить Memo-якорь в Solana RPC")
    p_scan.add_argument("--horizon", type=int, default=60, help="Горизонт проверки в минутах")
    p_scan.add_argument("--json", action="store_true", help="Вывод в JSON")

    sub.add_parser("resolve", help="Сверить созревшие прогнозы со свечами CoinGecko")
    sub.add_parser("stats", help="Показать статистику точности и подписи")

    p_ver = sub.add_parser("verify", help="Проверить SHA-256 и подпись Ed25519 сохранённого прогноза")
    p_ver.add_argument("sha256", help="SHA-256 хеш прогноза (полный или префикс)")

    p_srv = sub.add_parser("serve", help="Запустить локальный веб-дашборд")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=8787)

    args = parser.parse_args(argv)
    client = CoinGeckoSolanaClient(api_key=args.api_key)
    ledger = TruthLedger(Path(args.db))

    if args.cmd == "scan":
        pools = client.fetch_trending_pools() if args.mode == "trending" else client.fetch_new_pools()
        pools = pools[: max(1, args.limit)]
        idx = build_symbol_index(pools)
        reports = [analyze_pool(p, symbol_index=idx, horizon_minutes=args.horizon) for p in pools]
        committed = []
        if args.commit:
            for rep in reports:
                rec = ledger.commit_forecast(rep, anchor_solana=args.anchor_solana)
                committed.append(rec.forecast_sha256)
        if args.json:
            print(json.dumps({
                "attribution": "Data by CoinGecko API",
                "source": client.source_label,
                "count": len(reports),
                "reports": [r.to_dict() for r in reports],
                "committed_sha256": committed,
            }, ensure_ascii=False, indent=2))
        else:
            print(f"LongTail Truth Guard · {client.source_label} · Data by CoinGecko API")
            for r in reports:
                warn = f" | ⚠ {'; '.join(r.warnings)}" if r.warnings else ""
                print(f"[{r.truth_score:3d}/100] {r.pool_name:24s} | {r.verdict:21s} | res=${r.reserve_in_usd:,.0f} | tr/h={r.unique_traders_h1}{warn}")
            if committed:
                print(f"Подписано и сохранено в журнал: {len(committed)} прогнозов (ключ {ledger.keypair.pubkey()})")
        return 0

    if args.cmd == "resolve":
        res = ledger.resolve_due_forecasts(client)
        print(json.dumps({"resolved_count": len(res), "stats": ledger.summary_stats()}, ensure_ascii=False, indent=2))
        return 0

    if args.cmd == "stats":
        print(json.dumps({"stats": ledger.summary_stats(), "recent": ledger.list_forecasts(10)}, ensure_ascii=False, indent=2))
        return 0

    if args.cmd == "verify":
        import hashlib
        from solders.pubkey import Pubkey
        from solders.signature import Signature

        rows = [r for r in ledger.list_forecasts(500) if str(r["forecast_sha256"]).startswith(args.sha256)]
        if not rows:
            print(json.dumps({"ok": False, "error": "forecast_not_found"}, ensure_ascii=False))
            return 1
        row = rows[0]
        canon = str(row["canonical_json"])
        recomputed_sha = hashlib.sha256(canon.encode("utf-8")).hexdigest()
        sig_ok = Signature.from_string(str(row["signature_b58"])).verify(
            Pubkey.from_string(str(row["signer_pubkey"])),
            canon.encode("utf-8"),
        )
        print(json.dumps({
            "ok": recomputed_sha == row["forecast_sha256"] and sig_ok,
            "sha256_matches": recomputed_sha == row["forecast_sha256"],
            "ed25519_valid": sig_ok,
            "forecast_sha256": row["forecast_sha256"],
            "pool_name": row["pool_name"],
            "verdict": row["verdict"],
            "solana_tx": row["solana_tx"],
            "status": row["status"],
            "outcome": row["outcome"],
        }, ensure_ascii=False, indent=2))
        return 0 if (recomputed_sha == row["forecast_sha256"] and sig_ok) else 2

    if args.cmd == "serve":
        serve_dashboard(client=client, ledger=ledger, host=args.host, port=args.port)
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
