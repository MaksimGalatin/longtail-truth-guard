# -*- coding: utf-8 -*-
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Якорь в Solana: кто может его заказать, сколько в сутки и что считается доказательством."""
from __future__ import annotations

import os
import stat
import subprocess
import sys
import threading
from pathlib import Path

import pytest

import truth_guard.ledger as L
from truth_guard.analyzer import analyze_pool
from truth_guard.mcp_server import handle_rpc
from truth_guard.proofs import verify_receipt_offline
from truth_guard.service import export_proof_bundle, verify_forecast_proof

sys.path.insert(0, str(Path(__file__).parent))
from test_v02_features import _pool  # noqa: E402


def _report():
    return analyze_pool(_pool())


def test_failed_foreign_or_lookalike_transaction_is_not_an_anchor() -> None:
    memo, me, other = "LTTG:v1:abc:1", "MyKey", "Stranger"

    def tx(err=None, signer=me, program=str(L.MEMO_PROGRAM_ID), text=memo, logs=()):
        return {"slot": 5, "meta": {"err": err, "logMessages": list(logs)},
                "transaction": {"message": {"accountKeys": [{"pubkey": signer, "signer": True}, {"pubkey": me, "signer": False}],
                                            "instructions": [{"programId": program, "parsed": text}]}}}
    assert L.check_memo_transaction(tx(), memo, me)["verified"] is True
    for bad in (tx(err={"InstructionError": [0, "Custom"]}), tx(signer=other), tx(program=other), tx(text="see " + memo),
                tx(text="hi", logs=[f"Program log: {memo}"]), {"slot": 1}, None, {"meta": {}}):
        assert L.check_memo_transaction(bad, memo, me)["verified"] is False


def test_agent_cannot_spend_until_owner_allows_and_daily_limit_holds(tmp_path: Path, monkeypatch) -> None:
    sent: list[str] = []
    monkeypatch.setattr(L, "send_solana_memo", lambda kp, memo, url: sent.append(memo) or f"tx{len(sent)}")
    monkeypatch.delenv("TRUTH_GUARD_ALLOW_ANCHOR", raising=False)
    monkeypatch.setenv("TRUTH_GUARD_ANCHOR_DAILY_LIMIT", "2")
    lg = L.TruthLedger(tmp_path / "a.db")
    rec = lg.commit_forecast(_report())
    call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "lttg_merkle_anchor", "arguments": {"anchor_solana": True}}}
    assert "ALLOW_ANCHOR" in str(handle_rpc(call, ledger=lg)) and sent == []
    monkeypatch.setenv("TRUTH_GUARD_ALLOW_ANCHOR", "1")
    handle_rpc(call, ledger=lg); handle_rpc(call, ledger=lg)
    assert len(sent) == 2 and "limit reached" in str(handle_rpc(call, ledger=lg)) and len(sent) == 2
    with pytest.raises(PermissionError):      # тот же предел и для прогнозов
        lg.commit_forecast(_report(), anchor_solana=True)
    assert verify_forecast_proof(lg, rec.forecast_sha256)["ok"] is True
    assert verify_forecast_proof(lg, rec.forecast_sha256, on_chain=True)["ok"] is False   # якоря у него нет


def test_failed_send_keeps_the_signed_forecast(tmp_path: Path, monkeypatch) -> None:
    def down(*_a):
        raise RuntimeError("rpc is down")
    monkeypatch.setattr(L, "send_solana_memo", down)
    lg = L.TruthLedger(tmp_path / "b.db")
    with pytest.raises(RuntimeError):
        lg.commit_forecast(_report(), anchor_solana=True)
    rows = lg.list_forecasts()
    assert len(rows) == 1 and rows[0]["solana_tx"] is None and lg.verify_chain_integrity()["intact"]


def test_parallel_commits_do_not_fork_the_chain(tmp_path: Path) -> None:
    lg = L.TruthLedger(tmp_path / "c.db")
    pool = [threading.Thread(target=lambda n=n: lg.commit_forecast(analyze_pool(_pool(addr=f"Pool{n}")))) for n in range(12)]
    [t.start() for t in pool]; [t.join() for t in pool]
    rows = lg.list_forecasts()
    assert len(rows) == 12 and len({r["prev_record_sha256"] for r in rows}) == 12 and lg.verify_chain_integrity()["intact"]


def test_receipt_signed_by_someone_else_is_named_so(tmp_path: Path) -> None:
    mine, theirs = L.TruthLedger(tmp_path / "m.db"), L.TruthLedger(tmp_path / "t.db")
    bundle = export_proof_bundle(theirs, theirs.commit_forecast(_report()).forecast_sha256)
    r = verify_receipt_offline(bundle)
    assert r["valid"] and r["signer_trusted"] is None and "not confirmed" in r["note"]
    assert verify_receipt_offline(bundle, str(mine.keypair.pubkey()))["valid"] is False
    assert verify_receipt_offline(bundle, str(theirs.keypair.pubkey()))["signer_trusted"] is True


def test_key_file_is_private_and_shared_by_two_starts(tmp_path: Path) -> None:
    code = "import sys;from pathlib import Path;from truth_guard.ledger import load_or_create_keypair as f;print(f(Path(sys.argv[1])).pubkey())"
    p = tmp_path / "k.json"
    run = [subprocess.Popen([sys.executable, "-c", code, str(p)], stdout=subprocess.PIPE, text=True, cwd=Path(__file__).resolve().parents[1]) for _ in range(4)]
    assert len({x.communicate(timeout=60)[0].strip() for x in run}) == 1
    if os.name == "posix":
        assert stat.S_IMODE(p.stat().st_mode) == 0o600
        os.chmod(p, 0o644); L.load_or_create_keypair(p)
        assert stat.S_IMODE(p.stat().st_mode) == 0o600
