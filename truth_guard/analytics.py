# -*- coding: utf-8 -*-
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Количественный анализ микроструктуры пулов Solana: гомоглифы, проскальзывание, сибилы, OHLCV-бэктест и Cross-DEX."""
from __future__ import annotations

import math
import statistics
import unicodedata
from dataclasses import dataclass
from typing import Any, Iterable

from .coingecko import OhlcvCandle, PoolSnapshot

# Таблица визуально схожих символов (кириллица, греческие, цифры-подстановки) для ловли гомоглиф-клонов
_CONFUSABLES = str.maketrans({
    "А": "A", "В": "B", "Е": "E", "З": "3", "К": "K", "М": "M",
    "Н": "H", "О": "O", "Р": "P", "С": "C", "Т": "T", "Х": "X",
    "І": "I", "Ј": "J", "Ѕ": "S", "Ү": "Y", "0": "O", "1": "I",
    "Α": "A", "Β": "B", "Ε": "E", "Ζ": "Z", "Η": "H", "Ι": "I",
    "Κ": "K", "Μ": "M", "Ν": "N", "Ο": "O", "Ρ": "P", "Τ": "T",
    "Χ": "X",
})

RISK_PROFILES: dict[str, dict[str, Any]] = {
    "BALANCED": {
        "min_liquidity_usd": 5_000.0,
        "min_traders_h1": 10,
        "high_conviction_score": 74,
        "noise_cutoff": 38,
        "security_multiplier": 1.0,
    },
    "CONSERVATIVE": {
        "min_liquidity_usd": 25_000.0,
        "min_traders_h1": 35,
        "high_conviction_score": 82,
        "noise_cutoff": 48,
        "security_multiplier": 1.35,
    },
    "DEGEN_GUARD": {
        "min_liquidity_usd": 2_000.0,
        "min_traders_h1": 5,
        "high_conviction_score": 68,
        "noise_cutoff": 32,
        "security_multiplier": 0.9,
    },
}


def get_risk_profile(name: str | None) -> tuple[str, dict[str, Any]]:
    key = str(name or "BALANCED").strip().upper()
    if key not in RISK_PROFILES:
        key = "BALANCED"
    return key, RISK_PROFILES[key]


def detect_symbol_spoofing(raw_symbol: str, canonical_symbols: Iterable[str]) -> dict[str, Any]:
    """Обнаруживает скрытые невидимые символы, кириллические гомоглифы и опечаточные подмены тикера."""
    has_non_ascii = any(ord(c) > 127 for c in raw_symbol)
    has_zero_width = any(unicodedata.category(c) == "Cf" for c in raw_symbol)
    ascii_norm = unicodedata.normalize("NFKC", raw_symbol).upper().translate(_CONFUSABLES)
    clean_ascii = "".join(c for c in ascii_norm if c.isalnum())

    spoof_target: str | None = None
    reason = ""
    if clean_ascii in set(canonical_symbols) and (has_non_ascii or clean_ascii != raw_symbol.upper()):
        spoof_target = clean_ascii
        reason = f"Гомоглифная или символьная маскировка под тикер {clean_ascii}"
    else:
        for cand in canonical_symbols:
            if len(cand) >= 3 and cand != clean_ascii and abs(len(cand) - len(clean_ascii)) <= 1:
                diffs = sum(1 for a, b in zip(cand, clean_ascii) if a != b) + abs(len(cand) - len(clean_ascii))
                if diffs == 1 and len(clean_ascii) >= 3:
                    spoof_target = cand
                    reason = f"Возможная опечатка-клон ({raw_symbol} ~ {cand})"
                    break

    return {
        "has_non_ascii": has_non_ascii,
        "has_zero_width": has_zero_width,
        "normalized_symbol": clean_ascii,
        "spoof_target": spoof_target,
        "is_spoofed": spoof_target is not None or has_zero_width,
        "reason": reason,
    }


def estimate_slippage_bps(reserve_usd: float, trade_sizes_usd: tuple[int, ...] = (100, 1000, 10000)) -> dict[str, float]:
    """Оценка проскальзывания (в б.п. = 0.01%) на кривой xy=k при половине резерва в каждой стороне."""
    side_depth = max(0.0, float(reserve_usd)) * 0.5
    out: dict[str, float] = {}
    for size in trade_sizes_usd:
        if side_depth <= 0:
            out[str(size)] = 10_000.0
        else:
            impact = (size / (side_depth + size)) * 10_000.0
            out[str(size)] = round(min(10_000.0, impact), 1)
    return out


def detect_sybil_flow(pool: PoolSnapshot) -> dict[str, Any]:
    """Оценивает скоординированную сибил/бот-активность и признаки одностороннего ханипота."""
    buy_per_buyer = (pool.buys_h1 / pool.buyers_h1) if pool.buyers_h1 > 0 else float(pool.buys_h1)
    sell_per_seller = (pool.sells_h1 / pool.sellers_h1) if pool.sellers_h1 > 0 else float(pool.sells_h1)
    honeypot_suspected = pool.buys_h1 >= 15 and pool.sells_h1 == 0
    sybil_wash = (pool.buys_h1 >= 20 and buy_per_buyer >= 8.0) or (pool.sells_h1 >= 20 and sell_per_seller >= 8.0)
    return {
        "buy_per_buyer_h1": round(buy_per_buyer, 2),
        "sell_per_seller_h1": round(sell_per_seller, 2),
        "honeypot_suspected": honeypot_suspected,
        "sybil_wash_suspected": sybil_wash,
    }


def analyze_ohlcv_microstructure(candles: list[OhlcvCandle]) -> dict[str, Any]:
    """Анализирует фитили памп-дамп свечей, реализованную волатильность и Z-score последнего объёма."""
    if not candles:
        return {"candles_count": 0, "wick_trap_ratio": 0.0, "volatility_pct": 0.0, "volume_zscore": 0.0}

    returns: list[float] = []
    upper_wicks: list[float] = []
    vols: list[float] = []
    for i, c in enumerate(candles):
        vols.append(max(0.0, float(c.volume_usd)))
        rng = max(1e-12, c.high - c.low)
        upper = max(0.0, c.high - max(c.open, c.close))
        upper_wicks.append(upper / rng)
        if i > 0 and candles[i - 1].close > 0:
            returns.append((c.close - candles[i - 1].close) / candles[i - 1].close * 100.0)

    vol_pct = round(statistics.pstdev(returns), 2) if len(returns) >= 2 else 0.0
    avg_wick = round(sum(upper_wicks[-5:]) / min(5, len(upper_wicks)), 3)
    vol_z = 0.0
    if len(vols) >= 5:
        base_vols = vols[:-1]
        mu = statistics.mean(base_vols)
        sd = statistics.pstdev(base_vols)
        if sd > 0:
            vol_z = round((vols[-1] - mu) / sd, 2)

    return {
        "candles_count": len(candles),
        "wick_trap_ratio": avg_wick,
        "volatility_pct": vol_pct,
        "volume_zscore": vol_z,
        "latest_close": candles[-1].close,
    }


def compare_token_pools(reports: list[Any]) -> dict[str, Any]:
    """Cross-DEX сравнитель: ранжирует пулы одного токена и выявляет ценовой спред между DEX."""
    if not reports:
        return {"count": 0, "best_pool": None, "price_spread_pct": 0.0, "pools": []}
    ranked = sorted(reports, key=lambda r: (r.truth_score, r.reserve_in_usd), reverse=True)
    prices = [float(r.price_usd) for r in ranked if float(r.price_usd) > 0]
    spread_pct = round(((max(prices) - min(prices)) / min(prices)) * 100.0, 2) if len(prices) >= 2 and min(prices) > 0 else 0.0
    best = ranked[0]
    return {
        "count": len(ranked),
        "best_pool": {
            "pool_address": best.pool_address,
            "pool_name": best.pool_name,
            "dex": best.dex,
            "truth_score": best.truth_score,
            "reserve_in_usd": best.reserve_in_usd,
        },
        "price_spread_pct": spread_pct,
        "arbitrage_warning": spread_pct > 5.0,
        "pools": [
            {
                "pool_address": r.pool_address,
                "dex": r.dex,
                "truth_score": r.truth_score,
                "verdict": r.verdict,
                "price_usd": r.price_usd,
                "reserve_in_usd": r.reserve_in_usd,
            }
            for r in ranked
        ],
    }


def evaluate_ohlcv_backtest(
    candles: list[OhlcvCandle],
    *,
    lookback: int = 6,
    horizon_bars: int = 3,
) -> dict[str, Any]:
    """Скользящий исторический бэктест отбора импульсов по свечам OHLCV против Buy-and-Hold."""
    if len(candles) < lookback + horizon_bars + 2:
        return {
            "trades": 0,
            "win_rate_pct": None,
            "strategy_return_pct": 0.0,
            "buy_and_hold_pct": 0.0,
            "alpha_pct": 0.0,
            "max_drawdown_pct": 0.0,
        }

    equity = 1.0
    peak = 1.0
    max_dd = 0.0
    wins = 0
    trades = 0
    step = max(1, horizon_bars)

    for i in range(lookback, len(candles) - horizon_bars, step):
        prev_window = candles[i - lookback : i]
        cur = candles[i]
        fut = candles[i + horizon_bars]
        avg_vol = sum(c.volume_usd for c in prev_window) / lookback
        prev_close = prev_window[-1].close
        rng = max(1e-12, cur.high - cur.low)
        upper_wick = max(0.0, cur.high - max(cur.open, cur.close)) / rng

        # Вход стратегии: живой объём без гигантского сброса-фитиля и положительный локальный импульс
        if cur.close > prev_close and cur.volume_usd >= avg_vol * 0.9 and upper_wick < 0.55 and cur.close > 0:
            ret = (fut.close - cur.close) / cur.close
            trades += 1
            if ret > 0:
                wins += 1
            equity *= max(0.05, 1.0 + ret)
            peak = max(peak, equity)
            dd = ((peak - equity) / peak) * 100.0 if peak > 0 else 0.0
            max_dd = max(max_dd, dd)

    strat_pct = round((equity - 1.0) * 100.0, 2)
    start_px = candles[lookback].close
    end_px = candles[-1].close
    bh_pct = round(((end_px - start_px) / start_px) * 100.0, 2) if start_px > 0 else 0.0
    win_rate = round((wins / trades) * 100.0, 2) if trades else None
    return {
        "trades": trades,
        "wins": wins,
        "win_rate_pct": win_rate,
        "strategy_return_pct": strat_pct,
        "buy_and_hold_pct": bh_pct,
        "alpha_pct": round(strat_pct - bh_pct, 2),
        "max_drawdown_pct": round(max_dd, 2),
    }


def compute_noise_reduction_lift(reports: list[Any]) -> dict[str, Any]:
    """Сравнивает качество выборки 'до фильтра' (весь Trending) и 'после Truth Guard' (одобренные)."""
    if not reports:
        return {"raw_count": 0, "passed_count": 0, "filtered_noise_count": 0, "noise_filtered_pct": 0.0}
    passed = [r for r in reports if r.verdict != "HIGH_RISK_NOISE"]
    avg_raw = sum(r.truth_score for r in reports) / len(reports)
    avg_pass = (sum(r.truth_score for r in passed) / len(passed)) if passed else 0.0
    filtered = len(reports) - len(passed)
    return {
        "raw_count": len(reports),
        "passed_count": len(passed),
        "filtered_noise_count": filtered,
        "noise_filtered_pct": round((filtered / len(reports)) * 100.0, 1),
        "avg_score_raw": round(avg_raw, 1),
        "avg_score_filtered": round(avg_pass, 1),
        "quality_lift_points": round(avg_pass - avg_raw, 1),
    }
