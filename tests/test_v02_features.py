# -*- coding: utf-8 -*-
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Комплексные тесты 30 возможностей LongTail Truth Guard v0.2 (аналитика, криптография, безопасность, MCP, Web)."""
from __future__ import annotations

import json
import struct
from datetime import datetime, timedelta, timezone
from pathlib import Path

from solders.pubkey import Pubkey

from truth_guard.analytics import (
    analyze_ohlcv_microstructure,
    compare_token_pools,
    compute_noise_reduction_lift,
    detect_sybil_flow,
    detect_symbol_spoofing,
    estimate_slippage_bps,
    evaluate_ohlcv_backtest,
)
from truth_guard.analyzer import CANONICAL_SOLANA_MINTS, analyze_pool, build_symbol_index
from truth_guard.cache import TTLCache
from truth_guard.cli import main as cli_main
from truth_guard.coingecko import OhlcvCandle, PoolSnapshot
from truth_guard.demo import run_demo_showcase
from truth_guard.ledger import TruthLedger
from truth_guard.mcp_server import TOOLS, handle_rpc
from truth_guard.proofs import build_merkle_tree, verify_merkle_proof, verify_receipt_offline
from truth_guard.security import (
    TokenSecurityReport,
    derive_metaplex_metadata_pda,
    parse_largest_accounts,
    parse_metaplex_metadata_bytes,
    parse_mint_account_info,
    parse_rugcheck_lp_locked,
)
from truth_guard.service import export_proof_bundle, export_reports_csv
from truth_guard.watchlist import WatchlistStore


def _pool(
    name: str = "ALPHA / SOL",
    mint: str = "AlphaMint1111111111111111111111111111111111",
    addr: str = "PoolAlpha111",
    dex: str = "raydium",
    reserve: float = 120_000.0,
    price: float = 0.05,
    buys: int = 180,
    sells: int = 120,
    buyers: int = 130,
    sellers: int = 90,
    traders: int = 200,
) -> PoolSnapshot:
    return PoolSnapshot(
        pool_address=addr,
        name=name,
        dex=dex,
        base_token_address=mint,
        quote_token_address=CANONICAL_SOLANA_MINTS["SOL"],
        pool_created_at=(datetime.now(timezone.utc) - timedelta(days=10)).isoformat(),
        price_usd=price,
        fdv_usd=1_000_000.0,
        market_cap_usd=1_000_000.0,
        reserve_in_usd=reserve,
        volume_m5_usd=3_000.0,
        volume_h1_usd=40_000.0,
        volume_h6_usd=150_000.0,
        volume_h24_usd=420_000.0,
        change_m5_pct=1.0,
        change_h1_pct=9.0,
        change_h6_pct=12.0,
        change_h24_pct=19.0,
        buys_h1=buys,
        sells_h1=sells,
        buyers_h1=buyers,
        sellers_h1=sellers,
        unique_traders_h1=traders,
        buys_h24=buys * 10,
        sells_h24=sells * 10,
        unique_traders_h24=traders * 4,
    )


def test_ttl_cache_hit_miss_and_eviction() -> None:
    c = TTLCache(max_items=2, default_ttl_s=10.0)
    assert c.get("a") is None
    c.set("a", 1)
    c.set("b", 2)
    assert c.get("a") == 1
    c.set("c", 3)
    assert c.get("b") is None  # LRU вытеснил 'b'
    st = c.stats()
    assert st["hits"] == 1 and st["misses"] == 2


def test_unicode_homoglyph_and_typo_squat_detection() -> None:
    cyr_bonk = detect_symbol_spoofing("ВОNK", CANONICAL_SOLANA_MINTS.keys())
    assert cyr_bonk["is_spoofed"] is True
    assert cyr_bonk["spoof_target"] == "BONK"

    zw_jup = detect_symbol_spoofing("JU\u200bP", CANONICAL_SOLANA_MINTS.keys())
    assert zw_jup["has_zero_width"] is True
    assert zw_jup["is_spoofed"] is True

    typo = detect_symbol_spoofing("JUZ", CANONICAL_SOLANA_MINTS.keys())
    assert typo["is_spoofed"] is True and typo["spoof_target"] == "JUP"

    legit = detect_symbol_spoofing("JUP", CANONICAL_SOLANA_MINTS.keys())
    assert legit["is_spoofed"] is False


def test_honeypot_and_sybil_wash_detector() -> None:
    honey_p = _pool(buys=40, sells=0, buyers=35, sellers=0)
    sybil = detect_sybil_flow(honey_p)
    assert sybil["honeypot_suspected"] is True
    rep = analyze_pool(honey_p)
    assert rep.honeypot_suspected is True
    assert rep.verdict == "HIGH_RISK_NOISE"

    wash_p = _pool(buys=120, sells=80, buyers=4, sellers=3, traders=7)
    rep2 = analyze_pool(wash_p)
    assert rep2.sybil_wash_suspected is True


def test_slippage_curve_and_risk_profiles() -> None:
    sl_deep = estimate_slippage_bps(1_000_000.0)
    sl_thin = estimate_slippage_bps(2_000.0)
    assert sl_deep["1000"] < 25.0
    assert sl_thin["1000"] == 5000.0

    p = _pool(reserve=20_000.0, traders=30)
    cons = analyze_pool(p, profile="CONSERVATIVE")
    degen = analyze_pool(p, profile="DEGEN_GUARD")
    assert cons.truth_score <= degen.truth_score
    assert cons.risk_profile == "CONSERVATIVE"


def test_onchain_parsers_holders_metaplex_transfer_fee_lp() -> None:
    conc = parse_largest_accounts(
        "1000",
        {"result": {"value": [{"amount": "400"}, {"amount": "300"}, {"amount": "50"}]}},
    )
    assert conc is not None
    assert conc["top1_pct"] == 40.0
    assert conc["top10_pct"] == 75.0
    assert conc["holder_hhi"] > 0.25

    lp = parse_rugcheck_lp_locked({"markets": [{"lp": {"lpLockedPct": 12.0}}, {"lp": {"lpLockedPct": 91.5}}]})
    assert lp == 91.5

    mint_info = parse_mint_account_info(
        "Mint2022",
        {
            "result": {
                "value": {
                    "owner": "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb",
                    "data": {
                        "parsed": {
                            "type": "mint",
                            "info": {
                                "mintAuthority": None,
                                "freezeAuthority": None,
                                "decimals": 9,
                                "supply": "1000000",
                                "extensions": [
                                    {
                                        "extension": "transferFeeConfig",
                                        "state": {"newerTransferFee": {"transferFeeBasisPoints": 500}},
                                    }
                                ],
                            },
                        }
                    },
                }
            }
        },
    )
    assert mint_info["transfer_fee_bps"] == 500

    # Синтетический Borsh-буфер Metaplex Metadata (updateAuthority + mint + name + symbol + uri + fee + creators=0 + primary=0 + isMutable=0)
    def _bstr(s: str) -> bytes:
        b = s.encode("utf-8")
        return struct.pack("<I", len(b)) + b

    pk1 = bytes(Pubkey.from_string(CANONICAL_SOLANA_MINTS["JUP"]))
    buf = (
        b"\x04"
        + pk1
        + pk1
        + _bstr("GALATIN")
        + _bstr("GALATIN")
        + _bstr("https://arweave.net/demo")
        + struct.pack("<H", 0)
        + b"\x00\x00\x00"  # creators=0, primary_sale=0, is_mutable=0
    )
    meta = parse_metaplex_metadata_bytes(buf)
    assert meta is not None
    assert meta["is_mutable"] is False
    assert meta["name"] == "GALATIN"
    assert derive_metaplex_metadata_pda(CANONICAL_SOLANA_MINTS["JUP"]) is not None


def test_ohlcv_microstructure_backtest_cross_dex_and_lift() -> None:
    base_ts = 1_760_000_000
    candles = []
    px = 1.0
    for i in range(30):
        nxt = px * (1.02 if i % 5 != 0 else 0.995)
        candles.append(OhlcvCandle(base_ts + i * 3600, px, max(px, nxt) * 1.01, min(px, nxt) * 0.99, nxt, 10_000.0 + i * 500))
        px = nxt

    ms = analyze_ohlcv_microstructure(candles)
    assert ms["candles_count"] == 30
    bt = evaluate_ohlcv_backtest(candles)
    assert bt["trades"] >= 1
    assert bt["win_rate_pct"] is not None

    r_ray = analyze_pool(_pool(addr="Ray1", dex="raydium", reserve=250_000.0, price=1.00))
    r_orc = analyze_pool(_pool(addr="Orc1", dex="orca", reserve=12_000.0, price=1.08))
    cmp = compare_token_pools([r_orc, r_ray])
    assert cmp["best_pool"]["dex"] == "raydium"
    assert cmp["price_spread_pct"] == 8.0
    assert cmp["arbitrage_warning"] is True

    lift = compute_noise_reduction_lift([r_ray, analyze_pool(_pool(buys=30, sells=0, sellers=0))])
    assert lift["filtered_noise_count"] == 1
    assert lift["quality_lift_points"] > 0


def test_hash_chain_tamper_detection_merkle_proof_and_brier(tmp_path: Path) -> None:
    ledger = TruthLedger(tmp_path / "l.db")
    rep1 = analyze_pool(_pool(addr="P1"))
    rep2 = analyze_pool(_pool(addr="P2", buys=25, sells=0, sellers=0))

    t0 = datetime.now(timezone.utc) - timedelta(hours=2)
    rec1 = ledger.commit_forecast(rep1, issued_at=t0)
    rec2 = ledger.commit_forecast(rep2, issued_at=t0)
    assert rec2.prev_record_sha256 == rec1.forecast_sha256

    chain_ok = ledger.verify_chain_integrity()
    assert chain_ok["intact"] is True and chain_ok["checked_records"] == 2

    # Merkle batch + автономный Proof Bundle + офлайн верификация
    batch = ledger.commit_merkle_batch()
    assert batch["leaves_count"] == 2
    assert verify_merkle_proof(rec1.forecast_sha256, batch["merkle_root"], batch["proofs"][rec1.forecast_sha256])

    bundle = export_proof_bundle(ledger, rec1.forecast_sha256)
    off = verify_receipt_offline(bundle)
    assert off["valid"] is True and off["merkle_valid"] is True

    # Резолв прогнозов с провалом -> проверка Post-Mortem и Brier Score
    class _FakeCg:
        def fetch_pool_ohlcv(self, pool_address: str, **kwargs):
            dl = int(datetime.fromisoformat(rec1.deadline_utc).timestamp())
            close_px = 0.03 if pool_address == "P1" else 0.04  # P1 ожидался UP -> MISS + post_mortem!
            return [OhlcvCandle(dl, 0.05, 0.052, 0.029, close_px, 12_000.0)]

    res = ledger.resolve_due_forecasts(_FakeCg(), now_utc=datetime.now(timezone.utc))  # type: ignore[arg-type]
    assert len(res) == 2
    assert any(r.post_mortem for r in res)
    st = ledger.summary_stats()
    assert st["brier_score"] is not None

    # Проверка выявления фальсификации в SQLite (Hash-chain tamper detection)
    with ledger._connect() as conn:
        with conn:
            conn.execute("UPDATE forecasts SET canonical_json = '{}' WHERE forecast_sha256 = ?", (rec1.forecast_sha256,))
    broken = ledger.verify_chain_integrity()
    assert broken["intact"] is False


def test_csv_injection_neutralized_and_watchlist_alerts(tmp_path: Path) -> None:
    csv_txt = export_reports_csv([{"pool_name": "=CMD|'/C calc'!A0", "warnings": ["+ALERT"]}])
    assert "'=CMD" in csv_txt
    assert "'+ALERT" in csv_txt

    ws = WatchlistStore(tmp_path / "w.db")
    ws.add_target("MintX", "Test")
    a1 = ws.evaluate_snapshot("MintX", {"truth_score": 82, "reserve_in_usd": 100_000, "verdict": "HIGH_CONVICTION_LONG", "mint_authority_disabled": True, "freeze_authority_disabled": True})
    assert a1 == []
    a2 = ws.evaluate_snapshot("MintX", {"truth_score": 55, "reserve_in_usd": 45_000, "verdict": "HIGH_RISK_NOISE", "mint_authority_disabled": False, "freeze_authority_disabled": True})
    assert len(a2) >= 3  # падение score + отток ликвидности >30% + активация Mint


def test_mcp_8_tools_resources_and_demo_cli(tmp_path: Path) -> None:
    assert len(TOOLS) == 8
    lg = TruthLedger(tmp_path / "mcp.db")
    r_res = handle_rpc({"jsonrpc": "2.0", "id": 1, "method": "resources/list"}, ledger=lg)
    assert r_res is not None and len(r_res["result"]["resources"]) == 2
    r_read = handle_rpc({"jsonrpc": "2.0", "id": 2, "method": "resources/read", "params": {"uri": "truthguard://demo"}}, ledger=lg)
    assert r_read is not None and "DEMO_REPLAY" in r_read["result"]["contents"][0]["text"]

    demo = run_demo_showcase()
    assert demo["mode"] == "DEMO_REPLAY"
    assert len(demo["reports"]) == 4
    verdicts = {r["pool_name"]: r["verdict"] for r in demo["reports"]}
    assert verdicts["JUP / SOL"] == "HIGH_CONVICTION_LONG"
    assert verdicts["ВОNK / SOL"] == "HIGH_RISK_NOISE"
    assert verdicts["SAFE100X / SOL"] == "HIGH_RISK_NOISE"

    assert cli_main(["--db", str(tmp_path / "cli.db"), "demo", "--format", "markdown"]) == 0
    assert cli_main(["--db", str(tmp_path / "cli.db"), "merkle"]) == 0


def test_live_http_dashboard_endpoints_roundtrip(tmp_path: Path) -> None:
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    import httpx
    from truth_guard.coingecko import CoinGeckoSolanaClient
    from truth_guard.server import HTML_PAGE

    # Поднимаем встроенный сервер дашборда через monkeypatch нельзя без блокировки forever,
    # поэтому проверяем реальный handler-пайплайн через импорт и эфемерный порт
    import truth_guard.server as srv
    orig_cls = srv.ThreadingHTTPServer
    bound: dict[str, object] = {}

    class _GrabServer(orig_cls):  # type: ignore[misc]
        def __init__(self, addr, handler_cls):
            super().__init__((addr[0], 0), handler_cls)
            bound["srv"] = self

        def serve_forever(self, poll_interval: float = 0.5) -> None:
            return None

    srv.ThreadingHTTPServer = _GrabServer  # type: ignore[misc]
    try:
        lg = TruthLedger(tmp_path / "web.db")
        cg = CoinGeckoSolanaClient(api_key="", use_cache=True)
        srv.serve_dashboard(client=cg, ledger=lg, host="127.0.0.1", port=0, key="owner-key-for-tests")
        http_srv: ThreadingHTTPServer = bound["srv"]  # type: ignore[assignment]
        t = threading.Thread(target=orig_cls.serve_forever, args=(http_srv,), daemon=True)
        t.start()
        port = http_srv.server_address[1]
        base = f"http://127.0.0.1:{port}"
        try:
            r_root = httpx.get(f"{base}/", timeout=5.0)
            assert r_root.status_code == 200
            assert "default-src 'self'" in r_root.headers.get("Content-Security-Policy", "")
            assert len(r_root.text) == len(HTML_PAGE)

            r_hp = httpx.get(f"{base}/api/health", timeout=5.0)
            assert r_hp.status_code == 200 and r_hp.json()["ok"] is True

            r_demo = httpx.get(f"{base}/api/demo?profile=CONSERVATIVE", timeout=5.0)
            assert r_demo.status_code == 200 and r_demo.json()["mode"] == "DEMO_REPLAY"

            own = {"X-Truth-Guard-Key": "owner-key-for-tests"}
            for path in ("/api/merkle", "/api/merkle?anchor=1", "/api/resolve", "/api/watchlist?action=add&target=X",
                         "/api/watchlist?action=remove&target=X", "/api/watchlist?action=check", "/api/scan?commit=1", "/api/inspect?query=X&commit=1"):
                assert httpx.get(base + path, timeout=5.0).status_code == 403, path
                assert httpx.post(base + path, timeout=5.0).status_code == 403, path
                assert httpx.get(base + path, headers=own, timeout=5.0).status_code == 403, path      # ссылка с картинки не меняет журнал
                assert httpx.post(base + path, headers={"X-Truth-Guard-Key": "wrong"}, timeout=5.0).status_code == 403, path
            assert lg.get_merkle_proof("x") is None and httpx.get(f"{base}/api/watchlist", timeout=5.0).json()["targets"] == []

            r_merkle = httpx.post(f"{base}/api/merkle", headers=own, timeout=5.0)
            assert r_merkle.status_code == 200 and "merkle_root" in r_merkle.json()
            r_anchor = httpx.post(f"{base}/api/merkle?anchor=1", headers=own, timeout=5.0)
            assert r_anchor.status_code == 403 and "ALLOW_ANCHOR" in r_anchor.json()["error"]
        finally:
            http_srv.shutdown()
            http_srv.server_close()
    finally:
        srv.ThreadingHTTPServer = orig_cls  # type: ignore[misc]
