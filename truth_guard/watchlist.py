# -*- coding: utf-8 -*-
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Watchlist и детектор аномалий (внезапное включение Mint/Freeze, сброс ликвидности, падение Truth Score) + Webhook."""
from __future__ import annotations

import contextlib
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx


class WatchlistStore:
    """Хранит наблюдаемые адреса Solana и журнал сработавших алертов."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> contextlib.closing[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return contextlib.closing(conn)

    def _init_db(self) -> None:
        with self._connect() as conn:
            with conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS watchlist (
                        target TEXT PRIMARY KEY,
                        label TEXT NOT NULL DEFAULT '',
                        last_score INTEGER,
                        last_liquidity_usd REAL,
                        last_verdict TEXT,
                        last_mint_disabled INTEGER,
                        last_freeze_disabled INTEGER,
                        updated_at_utc TEXT NOT NULL
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS watchlist_alerts (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        target TEXT NOT NULL,
                        severity TEXT NOT NULL,
                        message TEXT NOT NULL,
                        details_json TEXT NOT NULL,
                        created_at_utc TEXT NOT NULL
                    )
                    """
                )

    def add_target(self, target: str, label: str = "") -> dict[str, Any]:
        tgt = str(target or "").strip()
        if not tgt:
            raise ValueError("empty watchlist target")
        now_s = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            with conn:
                conn.execute(
                    """
                    INSERT INTO watchlist (target, label, updated_at_utc) VALUES (?, ?, ?)
                    ON CONFLICT(target) DO UPDATE SET label = CASE WHEN excluded.label != '' THEN excluded.label ELSE watchlist.label END
                    """,
                    (tgt, label.strip(), now_s),
                )
        return {"target": tgt, "label": label.strip(), "updated_at_utc": now_s}

    def remove_target(self, target: str) -> bool:
        with self._connect() as conn:
            with conn:
                cur = conn.execute("DELETE FROM watchlist WHERE target = ?", (target.strip(),))
                return cur.rowcount > 0

    def list_targets(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM watchlist ORDER BY updated_at_utc DESC").fetchall()
            return [dict(r) for r in rows]

    def list_alerts(self, limit: int = 40) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM watchlist_alerts ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
            return [dict(r) for r in rows]

    def evaluate_snapshot(
        self,
        target: str,
        report: dict[str, Any],
        *,
        webhook_url: str | None = None,
    ) -> list[dict[str, Any]]:
        """Сравнивает свежий скан цели с прошлым снимком и фиксирует аномалии."""
        score = int(report.get("truth_score") or 0)
        liq = float(report.get("reserve_in_usd") or 0.0)
        verdict = str(report.get("verdict") or "")
        mint_off = report.get("mint_authority_disabled")
        freeze_off = report.get("freeze_authority_disabled")
        now_s = datetime.now(timezone.utc).isoformat()

        alerts: list[dict[str, Any]] = []
        with self._connect() as conn:
            prev = conn.execute("SELECT * FROM watchlist WHERE target = ?", (target,)).fetchone()
            if prev and prev["last_score"] is not None:
                prev_score = int(prev["last_score"])
                prev_liq = float(prev["last_liquidity_usd"] or 0.0)
                if prev_score - score >= 15:
                    alerts.append({
                        "severity": "HIGH",
                        "message": f"{target}: Truth Score упал с {prev_score} до {score}",
                    })
                if prev_liq > 0 and liq <= prev_liq * 0.70:
                    drop_pct = round((1.0 - (liq / prev_liq)) * 100.0, 1)
                    alerts.append({
                        "severity": "CRITICAL",
                        "message": f"{target}: Отток ликвидности -{drop_pct}% (${prev_liq:,.0f} -> ${liq:,.0f})",
                    })
                if prev["last_mint_disabled"] == 1 and mint_off is False:
                    alerts.append({"severity": "CRITICAL", "message": f"{target}: ВНИМАНИЕ! Активирована Mint Authority"})
                if prev["last_freeze_disabled"] == 1 and freeze_off is False:
                    alerts.append({"severity": "CRITICAL", "message": f"{target}: ВНИМАНИЕ! Активирована Freeze Authority"})
            elif mint_off is False or freeze_off is False:
                alerts.append({
                    "severity": "HIGH",
                    "message": f"{target}: Наблюдаемый токен имеет активные права Mint/Freeze",
                })

            with conn:
                conn.execute(
                    """
                    INSERT INTO watchlist (target, label, last_score, last_liquidity_usd, last_verdict, last_mint_disabled, last_freeze_disabled, updated_at_utc)
                    VALUES (?, '', ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(target) DO UPDATE SET
                        last_score = excluded.last_score,
                        last_liquidity_usd = excluded.last_liquidity_usd,
                        last_verdict = excluded.last_verdict,
                        last_mint_disabled = excluded.last_mint_disabled,
                        last_freeze_disabled = excluded.last_freeze_disabled,
                        updated_at_utc = excluded.updated_at_utc
                    """,
                    (
                        target,
                        score,
                        liq,
                        verdict,
                        None if mint_off is None else (1 if mint_off else 0),
                        None if freeze_off is None else (1 if freeze_off else 0),
                        now_s,
                    ),
                )
                for a in alerts:
                    conn.execute(
                        "INSERT INTO watchlist_alerts (target, severity, message, details_json, created_at_utc) VALUES (?, ?, ?, ?, ?)",
                        (target, a["severity"], a["message"], json.dumps(report, ensure_ascii=False), now_s),
                    )

        if alerts and webhook_url and webhook_url.startswith(("http://", "https://")):
            try:
                with httpx.Client(timeout=6.0) as client:
                    client.post(webhook_url, json={"source": "LongTailTruthGuard", "target": target, "alerts": alerts})
            except Exception:
                pass
        return alerts
