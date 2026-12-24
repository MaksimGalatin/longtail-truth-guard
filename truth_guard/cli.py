# -*- coding: utf-8 -*-
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""CLI для LongTail Truth Guard."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from .coingecko import CoinGeckoSolanaClient
from .demo import run_demo_showcase
from .ledger import TruthLedger
from .proofs import verify_receipt_offline
from .server import serve_dashboard
from .service import (
    backtest_target,
    compare_dex_target,
    export_proof_bundle,
    export_reports_csv,
    inspect_target,
    run_watchlist_check,
    scan_pools,
    verify_forecast_proof,
)
from .watchlist import WatchlistStore


def _print_reports(out: dict, *, fmt: str, signer_pubkey: str) -> None:
    if fmt == "json":
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return
    if fmt == "markdown":
        print(f"### LongTail Truth Guard ({out.get('mode') or out.get('source')}) · Data by CoinGecko API\n")
        print("| Pool | Score | Verdict | Liquidity | Slippage @$1k | Traders/h |")
        print("|---|---:|---|---:|---:|---:|")
        for r in out.get("reports") or []:
            sl = (r.get("slippage_bps") or {}).get("1000")
            sl_s = f"{sl/100:.2f}%" if sl is not None else "—"
            print(f"| {r['pool_name']} | {r['truth_score']}/100 | `{r['verdict']}` | ${r['reserve_in_usd']:,.0f} | {sl_s} | {r['unique_traders_h1']} |")
        return

    print(f"LongTail Truth Guard · {out.get('mode') or out.get('source')} · Data by CoinGecko API")
    for r in out.get("reports") or []:
        warn = f" | ⚠ {'; '.join(r['warnings'])}" if r.get("warnings") else ""
        sec_tag = ""
        if r.get("security_checked"):
            ma = "off" if r.get("mint_authority_disabled") else "ACTIVE"
            fa = "off" if r.get("freeze_authority_disabled") else "ACTIVE"
            sec_tag = f" | mint={ma},freeze={fa}"
        print(
            f"[{r['truth_score']:3d}/100] {r['pool_name']:24s} | {r['verdict']:21s} | "
            f"res=${r['reserve_in_usd']:,.0f} | tr/h={r['unique_traders_h1']}{sec_tag}{warn}"
        )
    committed = out.get("committed_sha256") or []
    if committed:
        print(f"Подписано и сохранено в журнал: {len(committed)} прогнозов (ключ {signer_pubkey})")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="truth-guard",
        description="LongTail Truth Guard — проверяемая аналитика малых токенов Solana (Data by CoinGecko API).",
        epilog="Free for personal use and research. Commercial use needs a paid licence: contact@codeofdigitaleternity.com",
    )
    parser.add_argument("--db", default="data/truth_guard.db", help="Путь к SQLite журналу прогнозов")
    parser.add_argument("--api-key", default=None, help="CoinGecko Analyst/Pro API ключ (или COINGECKO_API_KEY)")

    sub = parser.add_subparsers(dest="cmd", required=True)

    def _add_common_fmt(p: argparse.ArgumentParser) -> None:
        p.add_argument("--profile", choices=("BALANCED", "CONSERVATIVE", "DEGEN_GUARD"), default="BALANCED")
        p.add_argument("--format", choices=("table", "json", "markdown"), default="table")
        p.add_argument("--json", action="store_true", help="Сокращение для --format json")

    p_scan = sub.add_parser("scan", help="Просканировать новые/трендовые пулы Solana")
    p_scan.add_argument("--mode", choices=("trending", "new"), default="trending")
    p_scan.add_argument("--limit", type=int, default=10)
    p_scan.add_argument("--with-security", action="store_true")
    p_scan.add_argument("--commit", action="store_true")
    p_scan.add_argument("--anchor-solana", action="store_true")
    p_scan.add_argument("--horizon", type=int, default=60)
    _add_common_fmt(p_scan)

    p_insp = sub.add_parser("inspect", help="Глубокий аудит конкретного пула, mint-адреса или тикера")
    p_insp.add_argument("query")
    p_insp.add_argument("--limit", type=int, default=5)
    p_insp.add_argument("--no-security", action="store_true")
    p_insp.add_argument("--commit", action="store_true")
    p_insp.add_argument("--anchor-solana", action="store_true")
    p_insp.add_argument("--horizon", type=int, default=60)
    _add_common_fmt(p_insp)

    p_bt = sub.add_parser("backtest", help="Исторический OHLCV бэктест стратегии vs Buy-and-Hold")
    p_bt.add_argument("query")
    p_bt.add_argument("--timeframe", choices=("minute", "hour", "day"), default="hour")
    p_bt.add_argument("--limit", type=int, default=48)

    p_cmp = sub.add_parser("compare", help="Сравнить все DEX пулы токена и выбрать лучший")
    p_cmp.add_argument("query")
    p_cmp.add_argument("--profile", choices=("BALANCED", "CONSERVATIVE", "DEGEN_GUARD"), default="BALANCED")

    p_demo = sub.add_parser("demo", help="Показать детерминированный DEMO_REPLAY на 4 эталонных кейсах")
    _add_common_fmt(p_demo)

    p_merkle = sub.add_parser("merkle", help="Построить корень Меркла по журналу и (опционально) заякорить в Solana")
    p_merkle.add_argument("--anchor-solana", action="store_true")

    p_watch = sub.add_parser("watch", help="Управление Watchlist и проверка аномалий")
    p_watch.add_argument("action", choices=("list", "add", "remove", "check", "alerts"))
    p_watch.add_argument("--target", default="")
    p_watch.add_argument("--label", default="")
    p_watch.add_argument("--webhook", default="")

    sub.add_parser("resolve", help="Сверить созревшие прогнозы со свечами CoinGecko")
    sub.add_parser("stats", help="Показать статистику точности, Brier Score и целостность цепочки")

    p_ver = sub.add_parser("verify", help="Проверить прогноз в БД или автономный JSON-файл квитанции")
    p_ver.add_argument("sha256", nargs="?", default="")
    p_ver.add_argument("--file", default="", help="Путь к JSON Proof Bundle для автономной проверки")
    p_ver.add_argument("--signer", default="", help="Публичный ключ автора, которому вы доверяете (для --file)")
    p_ver.add_argument("--on-chain", action="store_true", help="Проверить якорь в Solana: статус, подписант, текст Memo")

    p_exp = sub.add_parser("export", help="Выгрузить переносимый JSON Proof Bundle")
    p_exp.add_argument("sha256")
    p_exp.add_argument("--out", default="")

    p_csv = sub.add_parser("export-csv", help="Выгрузить безопасный CSV-отчёт")
    p_csv.add_argument("--query", default="")
    p_csv.add_argument("--out", default="")

    p_srv = sub.add_parser("serve", help="Запустить локальный веб-дашборд")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=8787)

    args = parser.parse_args(argv)
    client = CoinGeckoSolanaClient(api_key=args.api_key)
    ledger = TruthLedger(Path(args.db))

    def _fmt(a: argparse.Namespace) -> str:
        return "json" if getattr(a, "json", False) else getattr(a, "format", "table")

    if args.cmd == "scan":
        out = scan_pools(
            client, ledger, mode=args.mode, limit=args.limit, horizon_minutes=args.horizon,
            commit=args.commit, anchor_solana=args.anchor_solana, with_security=args.with_security, profile=args.profile,
        )
        _print_reports(out, fmt=_fmt(args), signer_pubkey=str(ledger.keypair.pubkey()))
        return 0

    if args.cmd == "inspect":
        out = inspect_target(
            args.query, client, ledger, horizon_minutes=args.horizon, commit=args.commit,
            anchor_solana=args.anchor_solana, with_security=not args.no_security, limit=args.limit, profile=args.profile,
        )
        _print_reports(out, fmt=_fmt(args), signer_pubkey=str(ledger.keypair.pubkey()))
        return 0

    if args.cmd == "demo":
        out = run_demo_showcase(profile=args.profile)
        _print_reports(out, fmt=_fmt(args), signer_pubkey=str(ledger.keypair.pubkey()))
        return 0

    if args.cmd == "backtest":
        try:
            print(json.dumps(backtest_target(args.query, client, timeframe=args.timeframe, limit=args.limit), ensure_ascii=False, indent=2))
            return 0
        except Exception as exc:
            print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False, indent=2))
            return 2

    if args.cmd == "compare":
        print(json.dumps(compare_dex_target(args.query, client, ledger, profile=args.profile), ensure_ascii=False, indent=2))
        return 0

    if args.cmd == "merkle":
        print(json.dumps(ledger.commit_merkle_batch(anchor_solana=args.anchor_solana), ensure_ascii=False, indent=2))
        return 0

    if args.cmd == "watch":
        ws = WatchlistStore(ledger.db_path)
        if args.action == "add":
            print(json.dumps(ws.add_target(args.target, args.label), ensure_ascii=False, indent=2))
        elif args.action == "remove":
            print(json.dumps({"removed": ws.remove_target(args.target)}, ensure_ascii=False))
        elif args.action == "check":
            print(json.dumps(run_watchlist_check(client, ledger, ws, webhook_url=args.webhook or None), ensure_ascii=False, indent=2))
        elif args.action == "alerts":
            print(json.dumps({"alerts": ws.list_alerts()}, ensure_ascii=False, indent=2))
        else:
            print(json.dumps({"targets": ws.list_targets(), "alerts": ws.list_alerts(10)}, ensure_ascii=False, indent=2))
        return 0

    if args.cmd == "resolve":
        res = ledger.resolve_due_forecasts(client)
        print(json.dumps({"attribution": "Data by CoinGecko API", "resolved_count": len(res), "stats": ledger.summary_stats()}, ensure_ascii=False, indent=2))
        return 0

    if args.cmd == "stats":
        print(json.dumps({"attribution": "Data by CoinGecko API", "stats": ledger.summary_stats(), "recent": ledger.list_forecasts(10)}, ensure_ascii=False, indent=2))
        return 0

    if args.cmd == "verify":
        if args.file:
            from .cache import decode_json_strict
            receipt = decode_json_strict(Path(args.file).read_text(encoding="utf-8"))
            ver = verify_receipt_offline(receipt, args.signer or None)
            print(json.dumps(ver, ensure_ascii=False, indent=2))
            return 0 if ver.get("valid") else 2
        ver = verify_forecast_proof(ledger, args.sha256, on_chain=args.on_chain)
        print(json.dumps(ver, ensure_ascii=False, indent=2))
        return 1 if ver.get("error") == "forecast_not_found" else (0 if ver.get("ok") else 2)

    if args.cmd == "export":
        try:
            bundle = export_proof_bundle(ledger, args.sha256)
        except LookupError:
            print(json.dumps({"ok": False, "error": "forecast_not_found"}, ensure_ascii=False))
            return 1
        raw_out = json.dumps(bundle, ensure_ascii=False, indent=2)
        if args.out:
            Path(args.out).write_text(raw_out, encoding="utf-8")
            print(json.dumps({"ok": True, "exported_to": args.out, "sha256": bundle["signature"]["forecast_sha256"]}, ensure_ascii=False))
        else:
            print(raw_out)
        return 0

    if args.cmd == "export-csv":
        res = inspect_target(args.query, client, ledger, limit=8) if args.query else scan_pools(client, ledger, limit=15)
        csv_txt = export_reports_csv(res.get("reports") or [])
        if args.out:
            Path(args.out).write_text(csv_txt, encoding="utf-8")
            print(json.dumps({"ok": True, "exported_to": args.out}, ensure_ascii=False))
        else:
            print(csv_txt)
        return 0

    if args.cmd == "serve":
        serve_dashboard(client=client, ledger=ledger, host=args.host, port=args.port)
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
