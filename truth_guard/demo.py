# -*- coding: utf-8 -*-
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Детерминированный режим DEMO_REPLAY для быстрой оценки жюри (честно промаркирован как симуляция)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from .analyzer import analyze_pool, build_symbol_index
from .coingecko import OhlcvCandle, PoolSnapshot
from .security import TokenSecurityReport


def build_demo_dataset() -> tuple[list[PoolSnapshot], dict[str, TokenSecurityReport], list[OhlcvCandle]]:
    """Возвращает 4 реалистичных кейса Solana (органический, клон с гомоглифом, активный Mint, ханипот)."""
    now = datetime.now(timezone.utc)
    t_old = (now - timedelta(days=90)).isoformat()
    t_new = (now - timedelta(minutes=35)).isoformat()

    pools = [
        PoolSnapshot(
            pool_address="C1Q7ExampleOrganicJupPool1111111111111111111",
            name="JUP / SOL",
            dex="raydium-clmm",
            base_token_address="JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN",
            quote_token_address="So11111111111111111111111111111111111111112",
            pool_created_at=t_old,
            price_usd=1.18,
            fdv_usd=1_400_000_000.0,
            market_cap_usd=1_400_000_000.0,
            reserve_in_usd=1_450_000.0,
            volume_m5_usd=18_500.0,
            volume_h1_usd=210_000.0,
            volume_h6_usd=1_100_000.0,
            volume_h24_usd=4_800_000.0,
            change_m5_pct=0.8,
            change_h1_pct=6.4,
            change_h6_pct=11.2,
            change_h24_pct=18.5,
            buys_h1=420,
            sells_h1=310,
            buyers_h1=280,
            sellers_h1=210,
            unique_traders_h1=415,
            buys_h24=8200,
            sells_h24=6900,
            unique_traders_h24=3900,
            source="demo_replay",
        ),
        PoolSnapshot(
            pool_address="CloneBonkHomoglyphPool222222222222222222222",
            name="ВОNK / SOL",  # кириллические 'В' и 'О' маскируют подделку под BONK
            dex="raydium",
            base_token_address="FakeBonkMint9999999999999999999999999999999",
            quote_token_address="So11111111111111111111111111111111111111112",
            pool_created_at=t_new,
            price_usd=0.00042,
            fdv_usd=420_000_000.0,
            market_cap_usd=420_000_000.0,
            reserve_in_usd=8_200.0,
            volume_m5_usd=78_000.0,
            volume_h1_usd=92_000.0,
            volume_h6_usd=92_000.0,
            volume_h24_usd=92_000.0,
            change_m5_pct=140.0,
            change_h1_pct=210.0,
            change_h6_pct=210.0,
            change_h24_pct=210.0,
            buys_h1=190,
            sells_h1=12,
            buyers_h1=9,
            sellers_h1=4,
            unique_traders_h1=12,
            buys_h24=190,
            sells_h24=12,
            unique_traders_h24=12,
            source="demo_replay",
        ),
        PoolSnapshot(
            pool_address="MintRiskTokenPool333333333333333333333333333",
            name="TURBOAI / SOL",
            dex="meteora",
            base_token_address="MintActiveToken333333333333333333333333333",
            quote_token_address="So11111111111111111111111111111111111111112",
            pool_created_at=(now - timedelta(hours=18)).isoformat(),
            price_usd=0.041,
            fdv_usd=4_100_000.0,
            market_cap_usd=4_100_000.0,
            reserve_in_usd=54_000.0,
            volume_m5_usd=3_100.0,
            volume_h1_usd=36_000.0,
            volume_h6_usd=120_000.0,
            volume_h24_usd=260_000.0,
            change_m5_pct=2.1,
            change_h1_pct=14.0,
            change_h6_pct=24.0,
            change_h24_pct=35.0,
            buys_h1=110,
            sells_h1=65,
            buyers_h1=68,
            sellers_h1=42,
            unique_traders_h1=95,
            buys_h24=1400,
            sells_h24=980,
            unique_traders_h24=620,
            source="demo_replay",
        ),
        PoolSnapshot(
            pool_address="HoneyPotPool4444444444444444444444444444444",
            name="SAFE100X / SOL",
            dex="raydium",
            base_token_address="HoneyToken444444444444444444444444444444444",
            quote_token_address="So11111111111111111111111111111111111111112",
            pool_created_at=(now - timedelta(hours=3)).isoformat(),
            price_usd=0.0085,
            fdv_usd=850_000.0,
            market_cap_usd=850_000.0,
            reserve_in_usd=19_000.0,
            volume_m5_usd=4_500.0,
            volume_h1_usd=18_000.0,
            volume_h6_usd=28_000.0,
            volume_h24_usd=28_000.0,
            change_m5_pct=12.0,
            change_h1_pct=88.0,
            change_h6_pct=190.0,
            change_h24_pct=190.0,
            buys_h1=64,
            sells_h1=0,
            buyers_h1=51,
            sellers_h1=0,
            unique_traders_h1=51,
            buys_h24=95,
            sells_h24=0,
            unique_traders_h24=72,
            source="demo_replay",
        ),
    ]

    sec_map = {
        "JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN": TokenSecurityReport(
            mint_address="JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN",
            checked=True,
            mint_authority_disabled=True,
            freeze_authority_disabled=True,
            is_metadata_mutable=False,
            top1_holder_pct=12.4,
            top10_holders_pct=38.2,
            lp_locked_pct=96.5,
            rugcheck_score=4.0,
            security_penalty=0,
            reasons=[
                "On-chain RPC: Mint Authority отключена",
                "On-chain RPC: Freeze Authority отключена",
                "Metaplex Metadata неизменяема (isMutable=false)",
                "LP защищена (96.5% locked/burned)",
            ],
            source="demo_replay",
        ),
        "MintActiveToken333333333333333333333333333": TokenSecurityReport(
            mint_address="MintActiveToken333333333333333333333333333",
            checked=True,
            mint_authority_disabled=False,
            freeze_authority_disabled=True,
            is_metadata_mutable=True,
            top1_holder_pct=41.0,
            top10_holders_pct=78.5,
            lp_locked_pct=18.0,
            rugcheck_score=74.0,
            security_penalty=45,
            warnings=[
                "КРИТИЧНО: Mint Authority НЕ отключена (возможна допечатка)",
                "Концентрация китов: Top-1=41.0%, Top-10=78.5%",
                "Низкая блокировка LP (18.0% locked)",
            ],
            source="demo_replay",
        ),
    }

    base_ts = int(now.timestamp()) - 30 * 900
    candles = []
    px = 1.00
    for i in range(30):
        nxt = round(px * (1.0 + (0.014 if i % 4 != 2 else -0.008)), 4)
        candles.append(
            OhlcvCandle(
                timestamp=base_ts + i * 900,
                open=px,
                high=round(max(px, nxt) * 1.009, 4),
                low=round(min(px, nxt) * 0.994, 4),
                close=nxt,
                volume_usd=float(32_000 + (i % 5) * 7_500),
            )
        )
        px = nxt
    return pools, sec_map, candles


def run_demo_showcase(profile: str = "BALANCED") -> dict:
    """Формирует полный демонстрационный отчёт DEMO_REPLAY."""
    pools, sec_map, candles = build_demo_dataset()
    idx = build_symbol_index(pools)
    reports = [
        analyze_pool(p, symbol_index=idx, security=sec_map.get(p.base_token_address), profile=profile)
        for p in pools
    ]
    return {
        "mode": "DEMO_REPLAY",
        "attribution": "Data by CoinGecko API",
        "reports": [r.to_dict() for r in reports],
        "candles": [
            {"timestamp": c.timestamp, "open": c.open, "high": c.high, "low": c.low, "close": c.close, "volume_usd": c.volume_usd}
            for c in candles
        ],
    }
