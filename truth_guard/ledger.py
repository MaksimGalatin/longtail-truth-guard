# -*- coding: utf-8 -*-
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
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
from .cache import decode_json_strict
from .coingecko import CoinGeckoSolanaClient
from .proofs import build_merkle_tree, canonical_json, sha256_hex

DEVNET_RPC = "https://api.devnet.solana.com"
MEMO_PROGRAM_ID = Pubkey.from_string("MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr")


def load_or_create_keypair(key_path: Path) -> Keypair:
    """Загрузить или создать локальный Ed25519 Keypair агента (32-байтный seed JSON)."""
    key_path.parent.mkdir(parents=True, exist_ok=True)
    if key_path.exists():
        if os.name == "posix" and key_path.stat().st_mode & 0o077:  # ключ старой версии открыт другим — закрываем
            os.chmod(key_path, 0o600)
        raw = decode_json_strict(key_path.read_text(encoding="utf-8"))
        return Keypair.from_bytes(bytes(raw))
    kp = Keypair()
    # Права «только владелец» ставятся в момент создания: раньше ключ ложился с обычными правами и его читал любой.
    try:
        fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:  # второй процесс создал ключ раньше — подписываем одним и тем же
        return load_or_create_keypair(key_path)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(json.dumps(list(bytes(kp))))
    return kp


def anchor_daily_limit() -> int:
    """Сколько якорей в сутки можно отправить в Solana: каждый стоит комиссию (TRUTH_GUARD_ANCHOR_DAILY_LIMIT, обычно 10)."""
    try:
        return max(0, int(os.environ.get("TRUTH_GUARD_ANCHOR_DAILY_LIMIT", "10")))
    except ValueError:
        return 0


def anchoring_allowed() -> bool:
    """Якорь тратит деньги кошелька, поэтому для страницы и агентов он выключен, пока владелец не включит его сам."""
    return os.environ.get("TRUTH_GUARD_ALLOW_ANCHOR", "").strip() == "1"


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
    confidence_prob: float = 0.5
    prev_record_sha256: str = ""
    post_mortem: str | None = None


def check_memo_transaction(result: Any, expected_memo: str, signer: str) -> dict[str, Any]:
    """Разбирает ответ getTransaction (jsonParsed). Якорь верен, только если транзакция успешна, подписана нашим
    ключом и в ней есть команда программы Memo с точно этим текстом.

    Раньше хватало, чтобы строка встретилась где угодно в ответе: подошла бы и неудавшаяся транзакция, и чужая."""
    if not isinstance(result, dict):
        return {"verified": False, "error": "Transaction not found or unconfirmed"}
    meta = result.get("meta")
    if not isinstance(meta, dict) or "err" not in meta or meta["err"] is not None:
        return {"verified": False, "error": "Transaction failed or its status is unknown"}
    message = (result.get("transaction") or {}).get("message") or {}
    signers = {str(k.get("pubkey")) for k in message.get("accountKeys") or [] if isinstance(k, dict) and k.get("signer") is True}
    if not signer or signer not in signers:
        return {"verified": False, "error": "Transaction is not signed by the forecast key"}
    memos = [ix.get("parsed") for ix in message.get("instructions") or [] if isinstance(ix, dict) and ix.get("programId") == str(MEMO_PROGRAM_ID)]
    if expected_memo not in memos:
        return {"verified": False, "error": "No Memo instruction with exactly this text"}
    return {"verified": True, "slot": result.get("slot"), "block_time": result.get("blockTime")}


def verify_solana_memo_tx(tx_sig: str, expected_memo: str, signer: str, rpc_url: str | None = None) -> dict[str, Any]:
    """Спрашивает у Solana RPC окончательную (finalized) транзакцию и проверяет статус, подписанта и текст Memo."""
    rpc = (rpc_url or os.environ.get("SOLANA_RPC_URL", DEVNET_RPC)).strip()
    try:
        with httpx.Client(timeout=10.0) as client:
            resp = client.post(
                rpc,
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "getTransaction",
                    "params": [tx_sig, {"encoding": "jsonParsed", "commitment": "finalized", "maxSupportedTransactionVersion": 0}],
                },
            )
            if resp.status_code != 200:
                return {"verified": False, "tx_sig": tx_sig, "error": f"RPC HTTP {resp.status_code}"}
            return {**check_memo_transaction((resp.json() or {}).get("result"), expected_memo, signer), "tx_sig": tx_sig}
    except Exception as exc:
        return {"verified": False, "tx_sig": tx_sig, "error": str(exc)}


def forecast_memo(digest: str, deadline: datetime) -> str:
    """Текст якоря прогноза: один и тот же при отправке и при проверке."""
    return f"LTTG:v1:{digest}:{int(deadline.timestamp())}"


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
                    seq_id INTEGER,
                    forecast_sha256 TEXT PRIMARY KEY,
                    pool_address TEXT NOT NULL,
                    pool_name TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    expected_direction TEXT NOT NULL,
                    truth_score INTEGER NOT NULL,
                    confidence_prob REAL NOT NULL DEFAULT 0.5,
                    prev_record_sha256 TEXT NOT NULL DEFAULT '',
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
                    post_mortem TEXT,
                    resolved_at_utc TEXT
                )
                """
            )
                conn.execute(
                """
                CREATE TABLE IF NOT EXISTS merkle_batches (
                    batch_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    merkle_root TEXT NOT NULL,
                    leaves_count INTEGER NOT NULL,
                    leaves_json TEXT NOT NULL,
                    solana_tx TEXT,
                    created_at_utc TEXT NOT NULL
                )
                """
            )
                conn.execute(
                    "CREATE TABLE IF NOT EXISTS anchor_spend (id INTEGER PRIMARY KEY AUTOINCREMENT, memo TEXT NOT NULL, created_at_utc TEXT NOT NULL, solana_tx TEXT)"
                )
                # Миграция старых БД v0.1 без потери данных (статические DDL без f-string)
                cols = {r[1] for r in conn.execute("PRAGMA table_info(forecasts)").fetchall()}
                if "seq_id" not in cols:
                    conn.execute("ALTER TABLE forecasts ADD COLUMN seq_id INTEGER")
                if "confidence_prob" not in cols:
                    conn.execute("ALTER TABLE forecasts ADD COLUMN confidence_prob REAL NOT NULL DEFAULT 0.5")
                if "prev_record_sha256" not in cols:
                    conn.execute("ALTER TABLE forecasts ADD COLUMN prev_record_sha256 TEXT NOT NULL DEFAULT ''")
                if "post_mortem" not in cols:
                    conn.execute("ALTER TABLE forecasts ADD COLUMN post_mortem TEXT")

    @contextlib.contextmanager
    def _exclusive(self):
        """Прочитать и записать под одним замком: два запроса сразу больше не получают одно и то же «предыдущее звено»."""
        with self._connect() as conn:
            conn.isolation_level = None
            conn.execute("BEGIN IMMEDIATE")
            try:
                yield conn
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            conn.execute("COMMIT")

    def _anchor(self, memo: str, rpc_url: str | None) -> str:
        """Отправляет якорь в пределах суточного лимита. Место занимается ДО отправки: неудачная попытка тоже могла
        стоить комиссии, поэтому назад оно не возвращается."""
        limit = anchor_daily_limit()
        since = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
        with self._exclusive() as conn:
            used = conn.execute("SELECT COUNT(*) FROM anchor_spend WHERE created_at_utc > ?", (since,)).fetchone()[0]
            if used >= limit:
                raise PermissionError(f"Solana anchor limit reached: {used} of {limit} in 24 hours (TRUTH_GUARD_ANCHOR_DAILY_LIMIT)")
            slot = conn.execute("INSERT INTO anchor_spend (memo, created_at_utc) VALUES (?, ?)", (memo, datetime.now(timezone.utc).isoformat())).lastrowid
        tx = send_solana_memo(self.keypair, memo, rpc_url or os.environ.get("SOLANA_RPC_URL", DEVNET_RPC))
        with self._exclusive() as conn:
            conn.execute("UPDATE anchor_spend SET solana_tx = ? WHERE id = ?", (tx, slot))
        return tx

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
        # Сначала запись в журнал, потом якорь: сбой сети Solana больше не теряет подписанный прогноз.
        with self._exclusive() as conn:
            last_row = conn.execute(
                "SELECT seq_id, forecast_sha256 FROM forecasts ORDER BY COALESCE(seq_id, rowid) DESC LIMIT 1"
            ).fetchone()
            next_seq = (int(last_row["seq_id"] or 0) + 1) if last_row else 1
            prev_sha = str(last_row["forecast_sha256"]) if last_row else ("0" * 64)

            # Включаем prev_record_sha256 в подписываемый канонический JSON (tamper-evident цепочка!)
            payload["prev_record_sha256"] = prev_sha
            payload["confidence_prob"] = report.confidence_prob
            canon = canonical_json(payload)
            digest = hashlib.sha256(canon.encode("utf-8")).hexdigest()
            sig = str(self.keypair.sign_message(canon.encode("utf-8")))

            conn.execute(
                """
                INSERT OR IGNORE INTO forecasts (
                seq_id, forecast_sha256, pool_address, pool_name, verdict, expected_direction,
                truth_score, confidence_prob, prev_record_sha256, entry_price_usd, horizon_minutes,
                issued_at_utc, deadline_utc, canonical_json, signer_pubkey, signature_b58, solana_tx, status
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'PENDING')
            """,
            (
                next_seq,
                digest,
                report.pool_address,
                report.pool_name,
                report.verdict,
                report.expected_direction,
                report.truth_score,
                float(report.confidence_prob),
                prev_sha,
                report.price_usd,
                report.horizon_minutes,
                payload["issued_at_utc"],
                payload["deadline_utc"],
                canon,
                str(self.keypair.pubkey()),
                sig,
                None,
            ),
            )
        solana_tx: str | None = None
        if anchor_solana:
            solana_tx = self._anchor(forecast_memo(digest, deadline), rpc_url)
            with self._exclusive() as conn:
                conn.execute("UPDATE forecasts SET solana_tx = ? WHERE forecast_sha256 = ?", (solana_tx, digest))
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
            confidence_prob=float(report.confidence_prob),
            prev_record_sha256=prev_sha,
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

                    post_mortem = None
                    if outcome == "MISS":
                        if exp_dir == "UP" and ret_pct <= -15.0:
                            post_mortem = f"Post-mortem: резкий слив импульса ({ret_pct:+.2f}%) несмотря на входные метрики"
                        elif exp_dir == "UP":
                            post_mortem = f"Post-mortem: цель +1% не достигнута за горизонт ({ret_pct:+.2f}%)"
                        elif exp_dir == "DOWN_OR_AVOID":
                            post_mortem = f"Post-mortem: рисковый/шумовой пул кратковременно вырос ({ret_pct:+.2f}%) — сквиз против риска"
                        else:
                            post_mortem = f"Post-mortem: выход из нейтрального коридора ({ret_pct:+.2f}%)"

                    conn.execute(
                        """
                        UPDATE forecasts
                           SET status = 'RESOLVED', actual_close_usd = ?, actual_return_pct = ?,
                               outcome = ?, post_mortem = ?, resolved_at_utc = ?
                         WHERE forecast_sha256 = ?
                        """,
                        (close_px, round(ret_pct, 3), outcome, post_mortem, now.isoformat(), r["forecast_sha256"]),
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
                            confidence_prob=float(r["confidence_prob"] or 0.5),
                            prev_record_sha256=str(r["prev_record_sha256"] or ""),
                            post_mortem=post_mortem,
                        )
                    )
        return resolved

    def verify_chain_integrity(self) -> dict[str, Any]:
        """Проверяет целостность хеш-цепочки prev_record_sha256 и SHA-256 всех записей журнала."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT seq_id, forecast_sha256, canonical_json, prev_record_sha256 FROM forecasts ORDER BY COALESCE(seq_id, rowid) ASC"
            ).fetchall()
        expected_prev = "0" * 64
        broken: list[dict[str, str]] = []
        for idx, r in enumerate(rows):
            sha = str(r["forecast_sha256"])
            actual_sha = sha256_hex(str(r["canonical_json"]))
            if actual_sha != sha:
                broken.append({"index": str(idx), "sha256": sha, "reason": "canonical_json_tampered"})
            prev = str(r["prev_record_sha256"] or "")
            if prev and prev != expected_prev and idx > 0:
                broken.append({"index": str(idx), "sha256": sha, "reason": "prev_link_mismatch"})
            expected_prev = sha
        return {"intact": len(broken) == 0, "checked_records": len(rows), "broken": broken}

    def commit_merkle_batch(self, *, anchor_solana: bool = False, rpc_url: str | None = None) -> dict[str, Any]:
        """Формирует корень Меркла по всем прогнозам и опционально якорит в одной транзакции Solana Memo."""
        with self._connect() as conn:
            rows = conn.execute("SELECT forecast_sha256 FROM forecasts ORDER BY COALESCE(seq_id, rowid) ASC").fetchall()
            leaves = [str(r["forecast_sha256"]) for r in rows]
            root, proofs = build_merkle_tree(leaves)
            solana_tx: str | None = None
            if anchor_solana and leaves:
                solana_tx = self._anchor(f"LTTG:MERKLE:{root}:{len(leaves)}", rpc_url)
            now_s = datetime.now(timezone.utc).isoformat()
            with conn:
                cur = conn.execute(
                    "INSERT INTO merkle_batches (merkle_root, leaves_count, leaves_json, solana_tx, created_at_utc) VALUES (?, ?, ?, ?, ?)",
                    (root, len(leaves), json.dumps(leaves), solana_tx, now_s),
                )
                batch_id = cur.lastrowid
        return {
            "batch_id": batch_id,
            "merkle_root": root,
            "leaves_count": len(leaves),
            "proofs": proofs,
            "solana_tx": solana_tx,
            "created_at_utc": now_s,
        }

    def get_merkle_proof(self, forecast_sha256: str) -> dict[str, Any] | None:
        """Возвращает последний батч Меркла, включающий указанный прогноз."""
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM merkle_batches ORDER BY batch_id DESC LIMIT 1").fetchone()
        if not row:
            return None
        leaves = decode_json_strict(row["leaves_json"] or "[]")
        if forecast_sha256 not in leaves:
            return None
        root, proofs = build_merkle_tree(leaves)
        return {
            "batch_id": row["batch_id"],
            "merkle_root": root,
            "merkle_proof": proofs.get(forecast_sha256, []),
            "solana_tx": row["solana_tx"],
        }

    def list_forecasts(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM forecasts ORDER BY COALESCE(seq_id, rowid) DESC LIMIT ?", (limit,)
            ).fetchall()
            return [dict(r) for r in rows]

    def summary_stats(self) -> dict[str, Any]:
        with self._connect() as conn:
            total = conn.execute("SELECT COUNT(*) FROM forecasts").fetchone()[0]
            pending = conn.execute("SELECT COUNT(*) FROM forecasts WHERE status = 'PENDING'").fetchone()[0]
            resolved_rows = conn.execute(
                "SELECT outcome, confidence_prob FROM forecasts WHERE status = 'RESOLVED'"
            ).fetchall()
            hits = sum(1 for r in resolved_rows if r["outcome"] == "HIT")
            misses = sum(1 for r in resolved_rows if r["outcome"] == "MISS")
            resolved = hits + misses
            brier: float | None = None
            if resolved:
                sq_sum = 0.0
                for r in resolved_rows:
                    p = float(r["confidence_prob"] if r["confidence_prob"] is not None else 0.5)
                    y = 1.0 if r["outcome"] == "HIT" else 0.0
                    sq_sum += (p - y) ** 2
                brier = round(sq_sum / resolved, 4)
            chain = self.verify_chain_integrity()
            return {
                "total": total,
                "pending": pending,
                "resolved": resolved,
                "hits": hits,
                "misses": misses,
                "accuracy_pct": round((hits / resolved) * 100.0, 2) if resolved else None,
                "brier_score": brier,
                "chain_intact": chain["intact"],
                "signer_pubkey": str(self.keypair.pubkey()),
            }
