# -*- coding: utf-8 -*-
"""Криптографический журнал прогнозов (Ed25519 + опциональный якорь Solana Memo) и сверка с фактом."""
from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import os
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx
from solders.hash import Hash
from solders.instruction import AccountMeta, Instruction
from solders.keypair import Keypair
from solders.message import MessageV0
from solders.pubkey import Pubkey
from solders.transaction import VersionedTransaction

from .analyzer import TruthReport
from .coingecko import CoinGeckoSolanaClient

MEMO_PROGRAM_ID = Pubkey.from_string("MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr")


def canonical_json(obj: dict[str, Any]) -> str:
    """Детерминированная JSON-строка для однозначного SHA-256 и подписи."""
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def load_or_create_keypair(key_path: Path) -> Keypair:
    """Загрузить или создать локальный Ed25519 Keypair агента (32-байтный seed JSON)."""
    key_path.parent.mkdir(parents=True, exist_ok=True)
    if key_path.exists():
        raw = json.loads(key_path.read_text(encoding="utf-8"))
        return Keypair.from_bytes(bytes(raw))
    kp = Keypair()
    key_path.write_text(json.dumps(list(bytes(kp))), encoding="utf-8")
    return kp


def build_solana_memo_tx(kp: Keypair, memo_text: str, recent_blockhash_b58: str) -> VersionedTransaction:
    """Собрать и подписать транзакцию Solana Memo v0 для якорения прогноза ДО движения цены."""
    ix = Instruction(
        program_id=MEMO_PROGRAM_ID,
        accounts=[AccountMeta(pubkey=kp.pubkey(), is_signer=True, is_writable=False)],
        data=memo_text.encode("utf-8"),
    )
    msg = MessageV0.try_compile(
        payer=kp.pubkey(),
        instructions=[ix],
        address_lookup_table_accounts=[],
        recent_blockhash=Hash.from_string(recent_blockhash_b58),
    )
    return VersionedTransaction(msg, [kp])


def send_solana_memo(kp: Keypair, memo_text: str, rpc_url: str) -> str:
    """Отправить Memo-транзакцию в Solana RPC и вернуть подпись транзакции."""
    with httpx.Client(timeout=12.0) as client:
        bh_resp = client.post(
            rpc_url,
            json={"jsonrpc": "2.0", "id": 1, "method": "getLatestBlockhash", "params": [{"commitment": "confirmed"}]},
        )
        bh_resp.raise_for_status()
        blockhash = bh_resp.json()["result"]["value"]["blockhash"]
        tx = build_solana_memo_tx(kp, memo_text, blockhash)
        tx_b64 = base64.b64encode(bytes(tx)).decode("ascii")
        send_resp = client.post(
            rpc_url,
            json={
                "jsonrpc": "2.0",
                "id": 2,
                "method": "sendTransaction",
                "params": [tx_b64, {"encoding": "base64", "preflightCommitment": "confirmed"}],
            },
        )
        send_resp.raise_for_status()
        body = send_resp.json()
        if "error" in body:
            raise RuntimeError(f"Solana RPC error: {body['error']}")
        return str(body["result"])


@dataclass(slots=True)
class ForecastRecord:
    forecast_sha256: str
    pool_address: str
    pool_name: str
    verdict: str
    expected_direction: str
    truth_score: int
    entry_price_usd: float
    issued_at_utc: str
    deadline_utc: str
    signer_pubkey: str
    signature_b58: str
    solana_tx: str | None
    status: str
    actual_close_usd: float | None = None
    actual_return_pct: float | None = None
    outcome: str | None = None


class TruthLedger:
    """SQLite-реестр криптографически подписанных прогнозов и их постфактум-проверок."""

    def __init__(self, db_path: str | Path, key_path: str | Path | None = None) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.key_path = Path(key_path) if key_path else self.db_path.with_suffix(".key.json")
        self.keypair = load_or_create_keypair(self.key_path)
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
                CREATE TABLE IF NOT EXISTS forecasts (
                    forecast_sha256 TEXT PRIMARY KEY,
                    pool_address TEXT NOT NULL,
                    pool_name TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    expected_direction TEXT NOT NULL,
                    truth_score INTEGER NOT NULL,
                    entry_price_usd REAL NOT NULL,
                    horizon_minutes INTEGER NOT NULL,
                    issued_at_utc TEXT NOT NULL,
                    deadline_utc TEXT NOT NULL,
                    canonical_json TEXT NOT NULL,
                    signer_pubkey TEXT NOT NULL,
                    signature_b58 TEXT NOT NULL,
                    solana_tx TEXT,
                    status TEXT NOT NULL DEFAULT 'PENDING',
                    actual_close_usd REAL,
                    actual_return_pct REAL,
                    outcome TEXT,
                    resolved_at_utc TEXT
                )
                """
            )

    def commit_forecast(
        self,
        report: TruthReport,
        *,
        issued_at: datetime | None = None,
        anchor_solana: bool = False,
        rpc_url: str | None = None,
    ) -> ForecastRecord:
        """Подписать прогноз до движения цены и сохранить (при флаге — заякорить в Solana Memo)."""
        now = issued_at or datetime.now(timezone.utc)
        deadline = now + timedelta(minutes=report.horizon_minutes)
        payload = {
            "protocol": "LONGTAIL-TRUTH-GUARD-V1",
            "pool_address": report.pool_address,
            "pool_name": report.pool_name,
            "base_token_address": report.base_token_address,
            "verdict": report.verdict,
            "expected_direction": report.expected_direction,
            "truth_score": report.truth_score,
            "entry_price_usd": report.price_usd,
            "reserve_in_usd": report.reserve_in_usd,
            "horizon_minutes": report.horizon_minutes,
            "issued_at_utc": now.isoformat(),
            "deadline_utc": deadline.isoformat(),
            "data_attribution": "Data by CoinGecko API",
        }
        canon = canonical_json(payload)
        digest = hashlib.sha256(canon.encode("utf-8")).hexdigest()
        sig = str(self.keypair.sign_message(canon.encode("utf-8")))

        solana_tx: str | None = None
        if anchor_solana:
            url = rpc_url or os.environ.get("SOLANA_RPC_URL", "https://api.devnet.solana.com")
            memo = f"LTTG:v1:{digest}:{int(deadline.timestamp())}"
            solana_tx = send_solana_memo(self.keypair, memo, url)

        with self._connect() as conn:
            with conn:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO forecasts (
                    forecast_sha256, pool_address, pool_name, verdict, expected_direction,
                    truth_score, entry_price_usd, horizon_minutes, issued_at_utc, deadline_utc,
                    canonical_json, signer_pubkey, signature_b58, solana_tx, status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'PENDING')
                """,
                (
                    digest,
                    report.pool_address,
                    report.pool_name,
                    report.verdict,
                    report.expected_direction,
                    report.truth_score,
                    report.price_usd,
                    report.horizon_minutes,
                    payload["issued_at_utc"],
                    payload["deadline_utc"],
                    canon,
                    str(self.keypair.pubkey()),
                    sig,
                    solana_tx,
                ),
            )
        return ForecastRecord(
            forecast_sha256=digest,
            pool_address=report.pool_address,
            pool_name=report.pool_name,
            verdict=report.verdict,
            expected_direction=report.expected_direction,
            truth_score=report.truth_score,
            entry_price_usd=report.price_usd,
            issued_at_utc=payload["issued_at_utc"],
            deadline_utc=payload["deadline_utc"],
            signer_pubkey=str(self.keypair.pubkey()),
            signature_b58=sig,
            solana_tx=solana_tx,
            status="PENDING",
        )

    def resolve_due_forecasts(
        self,
        cg_client: CoinGeckoSolanaClient,
        *,
        now_utc: datetime | None = None,
    ) -> list[ForecastRecord]:
        """Сверить созревшие прогнозы с фактическими свечами OHLCV CoinGecko."""
        now = now_utc or datetime.now(timezone.utc)
        resolved: list[ForecastRecord] = []
        with self._connect() as conn:
            with conn:
                rows = conn.execute("SELECT * FROM forecasts WHERE status = 'PENDING'").fetchall()
                for r in rows:
                    deadline = datetime.fromisoformat(r["deadline_utc"])
                    if deadline > now:
                        continue
                    candles = cg_client.fetch_pool_ohlcv(
                        r["pool_address"],
                        timeframe="minute",
                        aggregate=5,
                        limit=36,
                        before_timestamp=int(deadline.timestamp()) + 300,
                    )
                    if not candles:
                        continue
                    # Берём ближайшую свечу к deadline_utc
                    target_ts = int(deadline.timestamp())
                    closest = min(candles, key=lambda c: abs(c.timestamp - target_ts))
                    entry = float(r["entry_price_usd"])
                    close_px = float(closest.close)
                    ret_pct = ((close_px - entry) / entry * 100.0) if entry > 0 else 0.0

                    exp_dir = r["expected_direction"]
                    if exp_dir == "UP":
                        outcome = "HIT" if ret_pct > 1.0 else "MISS"
                    elif exp_dir == "DOWN_OR_AVOID":
                        outcome = "HIT" if ret_pct <= 1.0 else "MISS"
                    else:
                        outcome = "HIT" if abs(ret_pct) <= 8.0 else "MISS"

                    conn.execute(
                        """
                        UPDATE forecasts
                           SET status = 'RESOLVED', actual_close_usd = ?, actual_return_pct = ?,
                               outcome = ?, resolved_at_utc = ?
                         WHERE forecast_sha256 = ?
                        """,
                        (close_px, round(ret_pct, 3), outcome, now.isoformat(), r["forecast_sha256"]),
                    )
                    resolved.append(
                        ForecastRecord(
                            forecast_sha256=r["forecast_sha256"],
                            pool_address=r["pool_address"],
                            pool_name=r["pool_name"],
                            verdict=r["verdict"],
                            expected_direction=exp_dir,
                            truth_score=int(r["truth_score"]),
                            entry_price_usd=entry,
                            issued_at_utc=r["issued_at_utc"],
                            deadline_utc=r["deadline_utc"],
                            signer_pubkey=r["signer_pubkey"],
                            signature_b58=r["signature_b58"],
                            solana_tx=r["solana_tx"],
                            status="RESOLVED",
                            actual_close_usd=close_px,
                            actual_return_pct=round(ret_pct, 3),
                            outcome=outcome,
                        )
                    )
        return resolved

    def list_forecasts(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM forecasts ORDER BY issued_at_utc DESC LIMIT ?", (limit,)
            ).fetchall()
            return [dict(r) for r in rows]

    def summary_stats(self) -> dict[str, Any]:
        with self._connect() as conn:
            total = conn.execute("SELECT COUNT(*) FROM forecasts").fetchone()[0]
            pending = conn.execute("SELECT COUNT(*) FROM forecasts WHERE status = 'PENDING'").fetchone()[0]
            hits = conn.execute("SELECT COUNT(*) FROM forecasts WHERE status = 'RESOLVED' AND outcome = 'HIT'").fetchone()[0]
            misses = conn.execute("SELECT COUNT(*) FROM forecasts WHERE status = 'RESOLVED' AND outcome = 'MISS'").fetchone()[0]
            resolved = hits + misses
            return {
                "total": total,
                "pending": pending,
                "resolved": resolved,
                "hits": hits,
                "misses": misses,
                "accuracy_pct": round((hits / resolved) * 100.0, 2) if resolved else None,
                "signer_pubkey": str(self.keypair.pubkey()),
            }
