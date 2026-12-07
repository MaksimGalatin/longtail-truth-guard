# -*- coding: utf-8 -*-
"""CLI для LongTail Truth Guard."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from .coingecko import CoinGeckoSolanaClient
from .ledger import TruthLedger
from .server import serve_dashboard
from .service import export_proof_bundle, inspect_target, scan_pools, verify_forecast_proof


def _print_reports(out: dict, *, json_mode: bool, signer_pubkey: str) -> None:
    if json_mode:
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return
    print(f"LongTail Truth Guard · {out.get('source')} · Data by CoinGecko API")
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
    )
    parser.add_argument("--db", default="data/truth_guard.db", help="Путь к SQLite журналу прогнозов")
    parser.add_argument("--api-key", default=None, help="CoinGecko Analyst/Pro API ключ (или COINGECKO_API_KEY)")

    sub = parser.add_subparsers(dest="cmd", required=True)

    p_scan = sub.add_parser("scan", help="Просканировать новые/трендовые пулы Solana")
    p_scan.add_argument("--mode", choices=("trending", "new"), default="trending")
    p_scan.add_argument("--limit", type=int, default=10)
    p_scan.add_argument("--with-security", action="store_true", help="Проверять права mint/freeze и RugCheck")
    p_scan.add_argument("--commit", action="store_true", help="Подписать и сохранить прогнозы в журнал")
    p_scan.add_argument("--anchor-solana", action="store_true", help="Отправить Memo-якорь в Solana RPC")
    p_scan.add_argument("--horizon", type=int, default=60, help="Горизонт проверки в минутах")
    p_scan.add_argument("--json", action="store_true", help="Вывод в JSON")

    p_insp = sub.add_parser("inspect", help="Глубокий аудит конкретного пула, mint-адреса или тикера")
    p_insp.add_argument("query", help="Mint-адрес, адрес пула или тикер")
    p_insp.add_argument("--limit", type=int, default=5)
    p_insp.add_argument("--no-security", action="store_true", help="Пропустить ончейн-запросы Solana RPC / RugCheck")
    p_insp.add_argument("--commit", action="store_true", help="Подписать и сохранить прогнозы в журнал")
    p_insp.add_argument("--anchor-solana", action="store_true", help="Отправить Memo-якорь в Solana RPC")
    p_insp.add_argument("--horizon", type=int, default=60, help="Горизонт проверки в минутах")
    p_insp.add_argument("--json", action="store_true", help="Вывод в JSON")

    sub.add_parser("resolve", help="Сверить созревшие прогнозы со свечами CoinGecko")
    sub.add_parser("stats", help="Показать статистику точности и подписи")

    p_ver = sub.add_parser("verify", help="Проверить SHA-256 и подпись Ed25519 сохранённого прогноза")
    p_ver.add_argument("sha256", help="SHA-256 хеш прогноза (полный или префикс)")

    p_exp = sub.add_parser("export", help="Выгрузить переносимый JSON Proof Bundle")
    p_exp.add_argument("sha256", help="SHA-256 хеш прогноза (полный или префикс)")
    p_exp.add_argument("--out", default="", help="Файл для сохранения Proof Bundle (иначе stdout)")

    p_srv = sub.add_parser("serve", help="Запустить локальный веб-дашборд")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=8787)

    args = parser.parse_args(argv)
    client = CoinGeckoSolanaClient(api_key=args.api_key)
    ledger = TruthLedger(Path(args.db))

    if args.cmd == "scan":
        out = scan_pools(
            client,
            ledger,
            mode=args.mode,
            limit=args.limit,
            horizon_minutes=args.horizon,
            commit=args.commit,
            anchor_solana=args.anchor_solana,
            with_security=args.with_security,
        )
        _print_reports(out, json_mode=args.json, signer_pubkey=str(ledger.keypair.pubkey()))
        return 0

    if args.cmd == "inspect":
        out = inspect_target(
            args.query,
            client,
            ledger,
            horizon_minutes=args.horizon,
            commit=args.commit,
            anchor_solana=args.anchor_solana,
            with_security=not args.no_security,
            limit=args.limit,
        )
        _print_reports(out, json_mode=args.json, signer_pubkey=str(ledger.keypair.pubkey()))
        return 0

    if args.cmd == "resolve":
        res = ledger.resolve_due_forecasts(client)
        print(json.dumps({"attribution": "Data by CoinGecko API", "resolved_count": len(res), "stats": ledger.summary_stats()}, ensure_ascii=False, indent=2))
        return 0

    if args.cmd == "stats":
        print(json.dumps({"attribution": "Data by CoinGecko API", "stats": ledger.summary_stats(), "recent": ledger.list_forecasts(10)}, ensure_ascii=False, indent=2))
        return 0

    if args.cmd == "verify":
        ver = verify_forecast_proof(ledger, args.sha256)
        print(json.dumps(ver, ensure_ascii=False, indent=2))
        if ver.get("error") == "forecast_not_found":
            return 1
        return 0 if ver.get("ok") else 2

    if args.cmd == "export":
        try:
            bundle = export_proof_bundle(ledger, args.sha256)
        except LookupError:
            print(json.dumps({"ok": False, "error": "forecast_not_found"}, ensure_ascii=False))
            return 1
        raw_out = json.dumps(bundle, ensure_ascii=False, indent=2)
        if args.out:
            out_path = Path(args.out)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(raw_out, encoding="utf-8")
            print(json.dumps({"ok": True, "exported_to": str(out_path), "sha256": bundle["signature"]["forecast_sha256"]}, ensure_ascii=False))
        else:
            print(raw_out)
        return 0

    if args.cmd == "serve":
        serve_dashboard(client=client, ledger=ledger, host=args.host, port=args.port)
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
