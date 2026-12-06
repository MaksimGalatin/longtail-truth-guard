# -*- coding: utf-8 -*-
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

    # Проверяем CLI verify
    from truth_guard.cli import main as cli_main
    rc = cli_main(["--db", str(tmp_path / "truth.db"), "verify", rec.forecast_sha256[:12]])
    assert rc == 0
