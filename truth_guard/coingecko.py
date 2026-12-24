# -*- coding: utf-8 -*-
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Клиент CoinGecko Analyst / Onchain DEX API для сети Solana (с поддержкой публичного GeckoTerminal fallback)."""
from __future__ import annotations

import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx

from .cache import TTLCache

PRO_ONCHAIN_BASE = "https://pro-api.coingecko.com/api/v3/onchain"
PUBLIC_ONCHAIN_BASE = "https://api.geckoterminal.com/api/v2"


def _to_float(val: Any, default: float = 0.0) -> float:
    if val is None or val == "":
        return default
    try:
        num = float(val)
        return num if num == num else default
    except (TypeError, ValueError):
        return default


def _to_int(val: Any, default: int = 0) -> int:
    if val is None or val == "":
        return default
    try:
        return int(val)
    except (TypeError, ValueError):
        return default


@dataclass(slots=True)
class PoolSnapshot:
    """Снимок состояния пула ликвидности Solana из CoinGecko Onchain API."""

    pool_address: str
    name: str
    dex: str
    base_token_address: str
    quote_token_address: str
    pool_created_at: str | None
    price_usd: float
    fdv_usd: float
    market_cap_usd: float
    reserve_in_usd: float
    volume_m5_usd: float
    volume_h1_usd: float
    volume_h6_usd: float
    volume_h24_usd: float
    change_m5_pct: float
    change_h1_pct: float
    change_h6_pct: float
    change_h24_pct: float
    buys_h1: int
    sells_h1: int
    buyers_h1: int
    sellers_h1: int
    unique_traders_h1: int
    buys_h24: int
    sells_h24: int
    unique_traders_h24: int
    source: str = "coingecko_onchain"

    @classmethod
    def from_api_item(cls, item: dict[str, Any], *, source: str = "coingecko_onchain") -> "PoolSnapshot":
        attrs = item.get("attributes") or {}
        rels = item.get("relationships") or {}

        def _rel_id(key: str) -> str:
            raw = str((((rels.get(key) or {}).get("data")) or {}).get("id") or "")
            # Формат ID в API: "solana_<mint>"
            return raw.split("_", 1)[1] if "_" in raw else raw

        vol = attrs.get("volume_usd") or {}
        chg = attrs.get("price_change_percentage") or {}
        txs = attrs.get("transactions") or {}
        tx_h1 = txs.get("h1") or {}
        tx_h24 = txs.get("h24") or {}

        return cls(
            pool_address=str(attrs.get("address") or item.get("id") or "").split("_")[-1],
            name=str(attrs.get("name") or "UNKNOWN / SOL"),
            dex=_rel_id("dex"),
            base_token_address=_rel_id("base_token"),
            quote_token_address=_rel_id("quote_token"),
            pool_created_at=attrs.get("pool_created_at"),
            price_usd=_to_float(attrs.get("base_token_price_usd")),
            fdv_usd=_to_float(attrs.get("fdv_usd")),
            market_cap_usd=_to_float(attrs.get("market_cap_usd")),
            reserve_in_usd=_to_float(attrs.get("reserve_in_usd")),
            volume_m5_usd=_to_float(vol.get("m5")),
            volume_h1_usd=_to_float(vol.get("h1")),
            volume_h6_usd=_to_float(vol.get("h6")),
            volume_h24_usd=_to_float(vol.get("h24")),
            change_m5_pct=_to_float(chg.get("m5")),
            change_h1_pct=_to_float(chg.get("h1")),
            change_h6_pct=_to_float(chg.get("h6")),
            change_h24_pct=_to_float(chg.get("h24")),
            buys_h1=_to_int(tx_h1.get("buys")),
            sells_h1=_to_int(tx_h1.get("sells")),
            buyers_h1=_to_int(tx_h1.get("buyers")),
            sellers_h1=_to_int(tx_h1.get("sellers")),
            unique_traders_h1=_to_int(tx_h1.get("unique_traders")),
            buys_h24=_to_int(tx_h24.get("buys")),
            sells_h24=_to_int(tx_h24.get("sells")),
            unique_traders_h24=_to_int(tx_h24.get("unique_traders")),
            source=source,
        )


@dataclass(slots=True)
class OhlcvCandle:
    """Одна свеча OHLCV из CoinGecko Onchain API."""

    timestamp: int
    open: float
    high: float
    low: float
    close: float
    volume_usd: float


class CoinGeckoSolanaClient:
    """Унифицированный клиент CoinGecko Onchain API (Analyst Pro + публичный GeckoTerminal fallback)."""

    def __init__(
        self,
        api_key: str | None = None,
        *,
        network: str = "solana",
        timeout: float = 12.0,
        min_interval_sec: float = 0.25,
        cache_ttl_s: float = 60.0,
        use_cache: bool = True,
        cache_path: Path | None = None,
    ) -> None:
        self.api_key = (api_key if api_key is not None else os.environ.get("COINGECKO_API_KEY", "")).strip()
        self.network = network
        self.timeout = timeout
        self.min_interval_sec = min_interval_sec
        self.use_cache = use_cache
        disk_p = cache_path if cache_path is not None else (Path(os.environ.get("TRUTH_GUARD_CACHE", "data/.cg_cache.json")) if use_cache else None)
        self.cache = TTLCache(max_items=256, default_ttl_s=cache_ttl_s, disk_path=disk_p)
        self._last_req_ts = 0.0
        self.base_url = PRO_ONCHAIN_BASE if self.api_key else PUBLIC_ONCHAIN_BASE
        self.source_label = "coingecko_pro_onchain" if self.api_key else "geckoterminal_public_onchain"

    def cache_stats(self) -> dict[str, int]:
        return self.cache.stats()

    def _headers(self) -> dict[str, str]:
        hdrs = {
            "Accept": "application/json",
            "User-Agent": "LongTailTruthGuard/0.1 (Data by CoinGecko API)",
        }
        if self.api_key:
            hdrs["x-cg-pro-api-key"] = self.api_key
        return hdrs

    def _get_json(self, path: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        cache_key = f"{path}|{sorted((params or {}).items())}"
        if self.use_cache:
            cached = self.cache.get(cache_key)
            if cached is not None:
                return cached

        now = time.monotonic()
        wait = self.min_interval_sec - (now - self._last_req_ts)
        if wait > 0:
            time.sleep(wait)

        url = f"{self.base_url}/{path.lstrip('/')}"
        last_err: Exception | None = None
        for attempt in range(4):
            try:
                with httpx.Client(timeout=self.timeout) as client:
                    resp = client.get(url, params=params, headers=self._headers())
                self._last_req_ts = time.monotonic()
                if resp.status_code == 429 and attempt < 3:
                    retry_after = _to_float(resp.headers.get("Retry-After"), 2.0 * (attempt + 1))
                    time.sleep(min(10.0, max(1.0, retry_after)))
                    continue
                resp.raise_for_status()
                body = resp.json()
                if self.use_cache:
                    self.cache.set(cache_key, body)
                return body
            except Exception as exc:
                last_err = exc
                if attempt < 3:
                    time.sleep(1.0 * (attempt + 1))
        assert last_err is not None
        raise last_err

    def fetch_trending_pools(self, page: int = 1) -> list[PoolSnapshot]:
        data = self._get_json(f"networks/{self.network}/trending_pools", {"page": page})
        return [PoolSnapshot.from_api_item(x, source=self.source_label) for x in (data.get("data") or [])]

    def fetch_new_pools(self, page: int = 1) -> list[PoolSnapshot]:
        data = self._get_json(f"networks/{self.network}/new_pools", {"page": page})
        return [PoolSnapshot.from_api_item(x, source=self.source_label) for x in (data.get("data") or [])]

    def fetch_pool_details(self, pool_address: str) -> PoolSnapshot | None:
        data = self._get_json(f"networks/{self.network}/pools/{pool_address}")
        item = data.get("data")
        return PoolSnapshot.from_api_item(item, source=self.source_label) if item else None

    def fetch_token_pools(self, token_address: str, page: int = 1) -> list[PoolSnapshot]:
        """Получить пулы ликвидности Solana для конкретного mint-адреса токена."""
        data = self._get_json(f"networks/{self.network}/tokens/{token_address}/pools", {"page": page})
        return [PoolSnapshot.from_api_item(x, source=self.source_label) for x in (data.get("data") or [])]

    def fetch_token_info(self, token_address: str) -> dict[str, Any] | None:
        """Получить метаданные токена (symbol, name, fdv, gt_score, coingecko_coin_id)."""
        data = self._get_json(f"networks/{self.network}/tokens/{token_address}")
        item = data.get("data")
        return dict(item.get("attributes") or {}) if isinstance(item, dict) else None

    def search_pools(self, query: str, page: int = 1) -> list[PoolSnapshot]:
        """Поиск пулов по символу, названию или адресу на Solana."""
        data = self._get_json("search/pools", {"query": query.strip(), "network": self.network, "page": page})
        return [PoolSnapshot.from_api_item(x, source=self.source_label) for x in (data.get("data") or [])]

    def fetch_pool_ohlcv(
        self,
        pool_address: str,
        *,
        timeframe: str = "minute",
        aggregate: int = 5,
        limit: int = 60,
        before_timestamp: int | None = None,
    ) -> list[OhlcvCandle]:
        params: dict[str, Any] = {"aggregate": aggregate, "limit": limit, "currency": "usd"}
        if before_timestamp is not None:
            params["before_timestamp"] = int(before_timestamp)
        data = self._get_json(f"networks/{self.network}/pools/{pool_address}/ohlcv/{timeframe}", params)
        rows = (((data.get("data") or {}).get("attributes")) or {}).get("ohlcv_list") or []
        candles = [
            OhlcvCandle(
                timestamp=int(row[0]),
                open=_to_float(row[1]),
                high=_to_float(row[2]),
                low=_to_float(row[3]),
                close=_to_float(row[4]),
                volume_usd=_to_float(row[5]),
            )
            for row in rows
            if isinstance(row, (list, tuple)) and len(row) >= 6
        ]
        candles.sort(key=lambda c: c.timestamp)
        return candles
