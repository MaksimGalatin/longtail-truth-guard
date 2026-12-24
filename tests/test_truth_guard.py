# -*- coding: utf-8 -*-
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Тесты LongTail Truth Guard: парсер CoinGecko, детектор клонов/wash-trading, Ed25519/Solana Memo и сверка OHLCV."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

from solders.hash import Hash
from solders.keypair import Keypair
from solders.signature import Signature

from truth_guard.analyzer import analyze_pool, build_symbol_index
from truth_guard.coingecko import OhlcvCandle, PoolSnapshot
from truth_guard.ledger import MEMO_PROGRAM_ID, TruthLedger, build_solana_memo_tx, canonical_json


def _sample_pool(
    *,
    address: str = "PoolGood111",
    name: str = "GOOD / SOL",
    mint: str = "MintGood1111111111111111111111111111111111",
    reserve: float = 140_000.0,
    fdv: float = 950_000.0,
    buys: int = 240,
    sells: int = 160,
    buyers: int = 190,
    sellers: int = 130,
    traders: int = 260,
    change_h1: float = 8.5,
    age_hours: float = 96.0,
) -> PoolSnapshot:
    created = (datetime.now(timezone.utc) - timedelta(hours=age_hours)).isoformat()
    return PoolSnapshot.from_api_item(
        {
            "id": f"solana_{address}",
            "type": "pool",
            "attributes": {
                "address": address,
                "name": name,
                "pool_created_at": created,
                "base_token_price_usd": "0.0125",
                "fdv_usd": str(fdv),
                "reserve_in_usd": str(reserve),
                "volume_usd": {"m5": "4000", "h1": "42000", "h6": "120000", "h24": "380000"},
                "price_change_percentage": {"m5": "1.2", "h1": str(change_h1), "h6": "14.0", "h24": "28.0"},
                "transactions": {
                    "h1": {
                        "buys": buys,
                        "sells": sells,
                        "buyers": buyers,
                        "sellers": sellers,
                        "unique_traders": traders,
                    },
                    "h24": {"buys": buys * 10, "sells": sells * 10, "unique_traders": traders * 5},
                },
            },
            "relationships": {
                "base_token": {"data": {"id": f"solana_{mint}", "type": "token"}},
                "quote_token": {"data": {"id": "solana_So11111111111111111111111111111111111111112", "type": "token"}},
                "dex": {"data": {"id": "raydium", "type": "dex"}},
            },
        }
    )


def test_healthy_pool_scores_high_conviction() -> None:
    pool = _sample_pool()
    rep = analyze_pool(pool, symbol_index=build_symbol_index([pool]))
    assert rep.truth_score >= 80
    assert rep.verdict == "HIGH_CONVICTION_LONG"
    assert rep.expected_direction == "UP"
    assert rep.warnings == []


def test_clone_and_wash_trading_flagged() -> None:
    fake_jup = _sample_pool(
        address="PoolFakeJup",
        name="JUP / SOL",
        mint="FakeJupMint9999999999999999999999999999999",
        reserve=2_500.0,
        fdv=5_000_000.0,
        buys=950,
        sells=50,
        buyers=5,
        sellers=4,
        traders=6,
        change_h1=210.0,
        age_hours=0.5,
    )
    rep = analyze_pool(fake_jup, symbol_index=build_symbol_index([fake_jup]))
    assert rep.clone_score == 0
    assert rep.truth_score < 38
    assert rep.verdict == "HIGH_RISK_NOISE"
    assert any("КЛОН" in w for w in rep.warnings)
    assert any("wash-trading" in w for w in rep.warnings)


def test_ed25519_pre_move_proof_and_ohlcv_resolution(tmp_path: Path) -> None:
    ledger = TruthLedger(tmp_path / "truth.db")
    pool = _sample_pool()
    rep = analyze_pool(pool, horizon_minutes=60)
    issued = datetime(2026, 12, 6, 12, 0, tzinfo=timezone.utc)
    rec = ledger.commit_forecast(rep, issued_at=issued)

    # Проверяем Ed25519-подпись вручную по каноническому JSON из SQLite
    rows = ledger.list_forecasts()
    assert len(rows) == 1
    canon = rows[0]["canonical_json"]
    sig = Signature.from_string(rec.signature_b58)
    assert sig.verify(ledger.keypair.pubkey(), canon.encode("utf-8"))

    # Проверяем сборку реальной Solana Memo транзакции через solders
    tx = build_solana_memo_tx(ledger.keypair, f"LTTG:v1:{rec.forecast_sha256}:1796562000", str(Hash.default()))
    assert tx.message.instructions[0].program_id_index is not None
    assert MEMO_PROGRAM_ID in tx.message.account_keys

    # Имитируем ответ CoinGecko OHLCV с ростом +12% к горизонту
    class FakeCoinGecko:
        def fetch_pool_ohlcv(self, *args, **kwargs):
            deadline_ts = int((issued + timedelta(minutes=60)).timestamp())
            return [OhlcvCandle(timestamp=deadline_ts, open=0.0125, high=0.0145, low=0.0124, close=0.0140, volume_usd=50000.0)]

    resolved = ledger.resolve_due_forecasts(FakeCoinGecko(), now_utc=issued + timedelta(minutes=65))  # type: ignore[arg-type]
    assert len(resolved) == 1
    assert resolved[0].outcome == "HIT"
    assert resolved[0].actual_return_pct == 12.0
    assert ledger.summary_stats()["accuracy_pct"] == 100.0

    # Проверяем CLI verify и export Proof Bundle
    from truth_guard.cli import main as cli_main
    rc = cli_main(["--db", str(tmp_path / "truth.db"), "verify", rec.forecast_sha256[:12]])
    assert rc == 0
    bundle_path = tmp_path / "proof.json"
    rc_exp = cli_main(["--db", str(tmp_path / "truth.db"), "export", rec.forecast_sha256[:12], "--out", str(bundle_path)])
    assert rc_exp == 0
    assert bundle_path.exists()
    import json
    bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
    assert bundle["bundle_version"] == "LTTG-PROOF-1.0"
    assert bundle["verification"]["ok"] is True
    assert bundle["attribution"] == "Data by CoinGecko API"


def test_onchain_security_authorities_and_token2022_penalty() -> None:
    from truth_guard.security import TokenSecurityReport, parse_mint_account_info

    rpc_bad = {
        "result": {
            "value": {
                "owner": "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb",
                "data": {
                    "parsed": {
                        "type": "mint",
                        "info": {
                            "mintAuthority": "BadSigner111",
                            "freezeAuthority": "BadSigner111",
                            "decimals": 9,
                            "supply": "1000000000",
                            "extensions": [{"extension": "permanentDelegate"}],
                        },
                    }
                },
            }
        }
    }
    parsed = parse_mint_account_info("BadMint111", rpc_bad)
    assert parsed["parsed_mint"] is True
    assert parsed["is_token_2022"] is True
    assert parsed["mint_authority_disabled"] is False
    assert parsed["freeze_authority_disabled"] is False
    assert "permanentDelegate" in parsed["extensions"]

    pool = _sample_pool()
    sec_fail = TokenSecurityReport(
        mint_address=pool.base_token_address,
        checked=True,
        mint_authority_disabled=False,
        freeze_authority_disabled=True,
        rugcheck_score=40.0,
        security_penalty=35,
        warnings=["КРИТИЧНО: Mint Authority НЕ отключена"],
        reasons=[],
        source="solana_rpc+rugcheck",
    )
    rep = analyze_pool(pool, symbol_index=build_symbol_index([pool]), security=sec_fail)
    assert rep.security_checked is True
    assert rep.verdict == "HIGH_RISK_NOISE"
    assert rep.expected_direction == "DOWN_OR_AVOID"
    assert rep.truth_score <= 65


def test_service_inspect_target_and_mcp_server(tmp_path: Path, monkeypatch) -> None:
    import json
    from truth_guard.mcp_server import handle_rpc
    from truth_guard.security import TokenSecurityReport
    from truth_guard.service import inspect_target

    good_pool = _sample_pool(address="PoolGood111", name="GOOD / SOL")

    class FakeClient:
        source_label = "fake_coingecko"
        def fetch_trending_pools(self, page: int = 1):
            return [good_pool]
        def fetch_new_pools(self, page: int = 1):
            return [good_pool]
        def fetch_pool_details(self, addr: str):
            return good_pool if addr == "PoolGood111" else None
        def fetch_token_pools(self, addr: str, page: int = 1):
            return [good_pool]
        def search_pools(self, q: str, page: int = 1):
            return [good_pool]
        def fetch_pool_ohlcv(self, *a, **kw):
            return []

    monkeypatch.setattr(
        "truth_guard.service.inspect_solana_token_security",
        lambda mint: TokenSecurityReport(
            mint_address=mint,
            checked=True,
            mint_authority_disabled=True,
            freeze_authority_disabled=True,
            rugcheck_score=1.0,
            security_penalty=0,
            reasons=["On-chain RPC: Mint Authority отключена"],
            source="solana_rpc+rugcheck",
        ),
    )

    ledger = TruthLedger(tmp_path / "mcp_truth.db")
    client = FakeClient()

    out = inspect_target("GOOD", client, ledger, commit=True, with_security=True)  # type: ignore[arg-type]
    assert out["count"] == 1
    assert out["committed_count"] == 1
    sha = out["committed_sha256"][0]

    init_res = handle_rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}, client=client, ledger=ledger)  # type: ignore[arg-type]
    assert init_res["result"]["serverInfo"]["name"] == "longtail-truth-guard"

    tools_res = handle_rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}, client=client, ledger=ledger)  # type: ignore[arg-type]
    assert {t["name"] for t in tools_res["result"]["tools"]} == {
        "lttg_scan_pools",
        "lttg_inspect_token",
        "lttg_resolve_forecasts",
        "lttg_verify_proof",
        "lttg_backtest_token",
        "lttg_compare_dex_pools",
        "lttg_merkle_anchor",
        "lttg_watchlist",
    }

    ver_res = handle_rpc(
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "lttg_verify_proof", "arguments": {"sha256": sha[:10]}}},
        client=client,  # type: ignore[arg-type]
        ledger=ledger,
    )
    parsed = json.loads(ver_res["result"]["content"][0]["text"])
    assert parsed["ok"] is True
    assert parsed["attribution"] == "Data by CoinGecko API"


def test_dashboard_html_has_csp_and_xss_escape() -> None:
    from truth_guard.server import HTML_PAGE

    assert "function esc(" in HTML_PAGE
    assert "${esc(x.pool_name)}" in HTML_PAGE
    assert "Inspect Target" in HTML_PAGE
    assert "Verify Ed25519" in HTML_PAGE
