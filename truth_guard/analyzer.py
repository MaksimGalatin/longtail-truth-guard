# -*- coding: utf-8 -*-
"""Движок анализа качества пулов Solana: глубина, wash-trading, детектор клонов и прогноз."""
from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Iterable

from .coingecko import PoolSnapshot

if TYPE_CHECKING:
    from .security import TokenSecurityReport

# Канонические адреса известных токенов Solana для обнаружения поддельных клонов по символу.
CANONICAL_SOLANA_MINTS: dict[str, str] = {
    "SOL": "So11111111111111111111111111111111111111112",
    "WSOL": "So11111111111111111111111111111111111111112",
    "USDC": "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
    "USDT": "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB",
    "JUP": "JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN",
    "BONK": "DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263",
    "WIF": "EKpQGSJtjMFqKZ9KQanSqYXRcF8fBopzLHYxdM65zcjm",
    "RAY": "4k3Dyjzvzp8eMZWUXbBCjEvwSkkk59S5iCNLY3QrkX6R",
    "PYTH": "HZ1JovNiVvGrGNiiYvEozEVgZ58xaU3RKwX8eACQBCt3",
    "ORCA": "orcaEKTdK7LKz57vaAYr9QeNsVEPfiu6QeMU1kektZE",
    "WBTC": "3NZ9JMVBmGAqocybic2c7LQCJScmgsAZ6vQqTDzcqmJh",
    "WETH": "7vfCXTUXx5WJV5JADk17DUJ4ksgau7utNKj4b963voxs",
}


def extract_base_symbol(pool_name: str) -> str:
    """Выделить символ базового токена из названия пула вида 'TOKEN / SOL'."""
    part = pool_name.split("/", 1)[0].strip().upper()
    return "".join(ch for ch in part if ch.isalnum() or ch in ("-", "_"))


def _parse_iso_utc(raw: str | None) -> datetime | None:
    if not raw:
        return None
    try:
        return datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None


@dataclass(slots=True)
class TruthReport:
    """Результат проверки одного пула малого токена Solana."""

    pool_address: str
    pool_name: str
    base_symbol: str
    base_token_address: str
    dex: str
    price_usd: float
    reserve_in_usd: float
    fdv_usd: float
    volume_h1_usd: float
    volume_h24_usd: float
    unique_traders_h1: int
    tx_per_trader_h1: float
    liquidity_score: int
    flow_score: int
    clone_score: int
    stability_score: int
    truth_score: int
    verdict: str
    expected_direction: str
    horizon_minutes: int
    warnings: list[str]
    reasons: list[str]
    security_checked: bool = False
    mint_authority_disabled: bool | None = None
    freeze_authority_disabled: bool | None = None
    rugcheck_score: float | None = None
    security_penalty: int = 0
    rugcheck_risks: list[str] | None = None

    def to_dict(self) -> dict:
        return asdict(self)


def build_symbol_index(pools: Iterable[PoolSnapshot]) -> dict[str, list[PoolSnapshot]]:
    """Индекс по символам в текущей выборке — нужен для выявления дубликатов-клонов."""
    idx: dict[str, list[PoolSnapshot]] = {}
    for p in pools:
        sym = extract_base_symbol(p.name)
        if sym:
            idx.setdefault(sym, []).append(p)
    return idx


def analyze_pool(
    pool: PoolSnapshot,
    *,
    symbol_index: dict[str, list[PoolSnapshot]] | None = None,
    now_utc: datetime | None = None,
    horizon_minutes: int = 60,
    security: "TokenSecurityReport | None" = None,
) -> TruthReport:
    """Вычислить прозрачный Truth Score (0..100) и прогноз по данным CoinGecko Onchain API."""
    now = now_utc or datetime.now(timezone.utc)
    sym = extract_base_symbol(pool.name)
    warnings: list[str] = []
    reasons: list[str] = []

    # 1. Ликвидность и глубина пула (0..25)
    liq = 0
    if pool.reserve_in_usd >= 100_000:
        liq = 25
        reasons.append(f"Глубокий пул (${pool.reserve_in_usd:,.0f} резерв)")
    elif pool.reserve_in_usd >= 25_000:
        liq = 20
        reasons.append(f"Достаточный резерв (${pool.reserve_in_usd:,.0f})")
    elif pool.reserve_in_usd >= 5_000:
        liq = 12
        warnings.append(f"Узкая ликвидность (${pool.reserve_in_usd:,.0f})")
    else:
        liq = 4
        warnings.append(f"Критически низкий резерв (${pool.reserve_in_usd:,.0f})")

    if pool.reserve_in_usd > 0 and pool.fdv_usd > 0:
        fdv_ratio = pool.fdv_usd / pool.reserve_in_usd
        if fdv_ratio > 80:
            liq = max(0, liq - 8)
            warnings.append(f"Раздутый FDV/Liquidity ({fdv_ratio:.1f}x)")
        elif fdv_ratio <= 15:
            reasons.append(f"Здоровое соотношение FDV/Liquidity ({fdv_ratio:.1f}x)")

    # 2. Органичность потока и детектор wash-trading (0..25)
    total_tx_h1 = pool.buys_h1 + pool.sells_h1
    tx_per_trader = (total_tx_h1 / pool.unique_traders_h1) if pool.unique_traders_h1 > 0 else float(total_tx_h1)
    flow = 0
    if pool.unique_traders_h1 >= 150 and tx_per_trader <= 4.5:
        flow = 22
        reasons.append(f"Широкий органический поток ({pool.unique_traders_h1} трейдеров/ч, {tx_per_trader:.2f} сделок/трейдер)")
    elif pool.unique_traders_h1 >= 40 and tx_per_trader <= 7.0:
        flow = 16
    elif pool.unique_traders_h1 >= 10:
        flow = 10
        warnings.append(f"Мало уникальных трейдеров за час ({pool.unique_traders_h1})")
    else:
        flow = 3
        warnings.append("Почти нет живых трейдеров за последний час")

    if total_tx_h1 >= 25 and tx_per_trader > 8.0:
        flow = max(0, flow - 9)
        warnings.append(f"Признаки wash-trading ({tx_per_trader:.1f} сделок на трейдера)")

    if pool.buys_h1 > 0 and pool.sells_h1 > 0:
        buy_share = pool.buys_h1 / total_tx_h1
        if 0.45 <= buy_share <= 0.72:
            flow = min(25, flow + 3)
        elif buy_share > 0.90 or buy_share < 0.15:
            flow = max(0, flow - 4)
            warnings.append(f"Резкий перекос потока покупок/продаж ({buy_share:.0%})")

    # 3. Детектор клонов и подделок (0..25)
    clone = 25
    canonical_mint = CANONICAL_SOLANA_MINTS.get(sym)
    if canonical_mint and pool.base_token_address and pool.base_token_address != canonical_mint:
        clone = 0
        warnings.append(f"ВОЗМОЖНЫЙ КЛОН известного тикера {sym} (чужой mint {pool.base_token_address[:8]}…)")
    elif symbol_index and sym in symbol_index:
        peers = symbol_index[sym]
        distinct_mints = {p.base_token_address for p in peers if p.base_token_address}
        if len(distinct_mints) > 1:
            max_res = max(p.reserve_in_usd for p in peers)
            if pool.reserve_in_usd < max_res * 0.35:
                clone = 8
                warnings.append(f"Дубль-конкурент тикера {sym} с меньшей ликвидностью")
            else:
                clone = 19
                reasons.append(f"Ведущий пул среди одноимённых по тикеру {sym}")

    # 4. Возраст пула и устойчивость импульса (0..25)
    stability = 15
    created = _parse_iso_utc(pool.pool_created_at)
    if created is not None:
        age_hours = max(0.0, (now - created).total_seconds() / 3600.0)
        if age_hours >= 72:
            stability = 23
            reasons.append(f"Пул живёт {age_hours / 24:.1f} дн.")
        elif age_hours >= 12:
            stability = 18
        elif age_hours >= 2:
            stability = 12
        else:
            stability = 6
            warnings.append(f"Сверхновый пул ({age_hours * 60:.0f} мин)")

    if abs(pool.change_h1_pct) > 120:
        stability = max(0, stability - 7)
        warnings.append(f"Экстремальная волатильность 1ч ({pool.change_h1_pct:+.1f}%)")
    elif -8 <= pool.change_h1_pct <= 35 and pool.volume_h1_usd > 5_000:
        stability = min(25, stability + 2)

    # Краткосрочный памп/дамп всплеск за 5 минут на тонком рынке
    if pool.volume_h1_usd > 0 and pool.volume_m5_usd >= pool.volume_h1_usd * 0.78 and abs(pool.change_m5_pct) >= 45:
        stability = max(0, stability - 5)
        warnings.append(f"Всплеск импульса 5м ({pool.change_m5_pct:+.1f}%, {pool.volume_m5_usd / pool.volume_h1_usd:.0%} объёма часа)")

    # Учёт ончейн-проверки прав токена (Solana RPC + RugCheck API)
    sec_checked = False
    mint_disabled: bool | None = None
    freeze_disabled: bool | None = None
    rc_score: float | None = None
    sec_penalty = 0
    rc_risks: list[str] | None = None
    critical_sec_fail = False
    if security is not None and security.checked:
        sec_checked = True
        mint_disabled = security.mint_authority_disabled
        freeze_disabled = security.freeze_authority_disabled
        rc_score = security.rugcheck_score
        sec_penalty = int(security.security_penalty)
        rc_risks = list(security.rugcheck_risks)
        warnings.extend(security.warnings)
        reasons.extend(security.reasons)
        if mint_disabled is False or freeze_disabled is False:
            critical_sec_fail = True

    score = max(0, min(100, (liq + flow + clone + stability) - sec_penalty))

    if clone == 0 or critical_sec_fail or score < 38:
        verdict = "HIGH_RISK_NOISE"
        direction = "DOWN_OR_AVOID"
    elif score >= 74 and pool.change_h1_pct >= 0 and pool.buys_h1 >= pool.sells_h1:
        verdict = "HIGH_CONVICTION_LONG"
        direction = "UP"
    elif score >= 55:
        verdict = "SPECULATIVE_WATCH"
        direction = "UP" if pool.change_h1_pct > 2 and pool.buyers_h1 >= pool.sellers_h1 else "FLAT"
    else:
        verdict = "NEUTRAL"
        direction = "FLAT"

    return TruthReport(
        pool_address=pool.pool_address,
        pool_name=pool.name,
        base_symbol=sym,
        base_token_address=pool.base_token_address,
        dex=pool.dex,
        price_usd=pool.price_usd,
        reserve_in_usd=pool.reserve_in_usd,
        fdv_usd=pool.fdv_usd,
        volume_h1_usd=pool.volume_h1_usd,
        volume_h24_usd=pool.volume_h24_usd,
        unique_traders_h1=pool.unique_traders_h1,
        tx_per_trader_h1=round(tx_per_trader, 3),
        liquidity_score=liq,
        flow_score=flow,
        clone_score=clone,
        stability_score=stability,
        truth_score=score,
        verdict=verdict,
        expected_direction=direction,
        horizon_minutes=horizon_minutes,
        warnings=warnings,
        reasons=reasons,
        security_checked=sec_checked,
        mint_authority_disabled=mint_disabled,
        freeze_authority_disabled=freeze_disabled,
        rugcheck_score=rc_score,
        security_penalty=sec_penalty,
        rugcheck_risks=rc_risks,
    )
