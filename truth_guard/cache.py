# -*- coding: utf-8 -*-
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Потокобезопасный in-memory кеш с TTL и подсчётом статистики для API-клиентов."""
from __future__ import annotations

import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
import json
from pathlib import Path
from typing import Any


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, val in pairs:
        if key in obj:
            raise ValueError(f"Duplicate JSON key: {key!r}")
        obj[key] = val
    return obj


def _reject_nonfinite(token: str) -> Any:
    raise ValueError(f"Non-finite JSON constant: {token!r}")


def decode_json_strict(raw: str | bytes) -> Any:
    text = raw.decode("utf-8") if isinstance(raw, (bytes, bytearray)) else raw
    return json.loads(text, object_pairs_hook=_reject_duplicate_keys, parse_constant=_reject_nonfinite)


@dataclass(slots=True)
class CacheEntry:
    value: Any
    expires_at: float


class TTLCache:
    """LRU-кеш с TTL и опциональным сохранением на диск для снижения 429 rate-limit между CLI вызовами."""

    def __init__(self, max_items: int = 256, default_ttl_s: float = 45.0, disk_path: Path | None = None) -> None:
        self.max_items = max(1, int(max_items))
        self.default_ttl_s = max(0.5, float(default_ttl_s))
        self.disk_path = disk_path
        self._lock = threading.Lock()
        self._items: OrderedDict[str, CacheEntry] = OrderedDict()
        self.hits = 0
        self.misses = 0
        if self.disk_path is not None:
            self._load_disk()

    def _load_disk(self) -> None:
        if self.disk_path is None or not self.disk_path.exists():
            return
        try:
            wall_now = time.time()
            mono_now = time.monotonic()
            raw = decode_json_strict(self.disk_path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                for k, v in raw.items():
                    if isinstance(v, dict) and float(v.get("exp_wall", 0)) > wall_now:
                        rem = float(v["exp_wall"]) - wall_now
                        self._items[str(k)] = CacheEntry(value=v.get("val"), expires_at=mono_now + rem)
        except Exception:
            pass

    def _save_disk(self) -> None:
        if self.disk_path is None:
            return
        try:
            wall_now = time.time()
            mono_now = time.monotonic()
            out = {}
            for k, entry in self._items.items():
                rem = entry.expires_at - mono_now
                if rem > 0.5:
                    out[k] = {"exp_wall": wall_now + rem, "val": entry.value}
            self.disk_path.parent.mkdir(parents=True, exist_ok=True)
            self.disk_path.write_text(json.dumps(out, ensure_ascii=False), encoding="utf-8")
        except Exception:
            pass

    def get(self, key: str) -> Any | None:
        now = time.monotonic()
        with self._lock:
            entry = self._items.get(key)
            if entry is None:
                self.misses += 1
                return None
            if entry.expires_at <= now:
                self._items.pop(key, None)
                self.misses += 1
                return None
            self._items.move_to_end(key)
            self.hits += 1
            return entry.value

    def set(self, key: str, value: Any, ttl_s: float | None = None) -> None:
        ttl = self.default_ttl_s if ttl_s is None else max(0.5, float(ttl_s))
        expires_at = time.monotonic() + ttl
        with self._lock:
            self._items[key] = CacheEntry(value=value, expires_at=expires_at)
            self._items.move_to_end(key)
            while len(self._items) > self.max_items:
                self._items.popitem(last=False)
            self._save_disk()

    def clear(self) -> None:
        with self._lock:
            self._items.clear()
            self.hits = 0
            self.misses = 0

    def stats(self) -> dict[str, int]:
        with self._lock:
            total = self.hits + self.misses
            return {
                "size": len(self._items),
                "hits": self.hits,
                "misses": self.misses,
                "hit_rate_pct": round((self.hits / total) * 100.0) if total else 0,
            }
