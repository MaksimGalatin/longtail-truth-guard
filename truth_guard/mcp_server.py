# -*- coding: utf-8 -*-
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Stdio MCP-сервер LongTail Truth Guard (JSON-RPC 2.0, Data by CoinGecko API)."""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

from .coingecko import CoinGeckoSolanaClient
from .demo import run_demo_showcase
from .ledger import TruthLedger, anchoring_allowed
from .service import (
    backtest_target,
    compare_dex_target,
    inspect_target,
    run_watchlist_check,
    scan_pools,
    verify_forecast_proof,
)
from .watchlist import WatchlistStore

PROTOCOL_VERSION = "2025-06-18"
SERVER_INFO = {"name": "longtail-truth-guard", "version": "0.2.0"}

RESOURCES: list[dict[str, Any]] = [
    {
        "uri": "truthguard://stats",
        "name": "Forecast Accuracy & Brier Score",
        "description": "Live Ed25519 ledger calibration, hash-chain status, and recent forecasts.",
        "mimeType": "application/json",
    },
    {
        "uri": "truthguard://demo",
        "name": "Deterministic Showcase Dataset",
        "description": "4 canonical Solana demo cases (organic, homoglyph clone, active mint, honeypot).",
        "mimeType": "application/json",
    },
]

TOOLS: list[dict[str, Any]] = [
    {
        "name": "lttg_scan_pools",
        "description": "Scan trending or new Solana pools via CoinGecko Onchain API, score liquidity/wash-trading/clones, optionally verify mint authorities & sign Ed25519 forecasts (Data by CoinGecko API).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {"type": "string", "enum": ["trending", "new"], "default": "trending"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 30, "default": 10},
                "with_security": {"type": "boolean", "default": False},
                "commit": {"type": "boolean", "default": False},
                "horizon_minutes": {"type": "integer", "minimum": 5, "maximum": 1440, "default": 60},
            },
        },
        "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": True},
    },
    {
        "name": "lttg_inspect_token",
        "description": "Inspect a specific Solana token mint, pool address, or ticker with CoinGecko Onchain API + on-chain RPC Mint/Freeze Authority & RugCheck security checks.",
        "inputSchema": {
            "type": "object",
            "required": ["query"],
            "properties": {
                "query": {"type": "string", "minLength": 1},
                "with_security": {"type": "boolean", "default": True},
                "commit": {"type": "boolean", "default": False},
                "limit": {"type": "integer", "minimum": 1, "maximum": 15, "default": 5},
            },
        },
        "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": True},
    },
    {
        "name": "lttg_resolve_forecasts",
        "description": "Resolve matured pending pre-move forecasts against actual CoinGecko Onchain OHLCV candles and return updated hit-rate metrics.",
        "inputSchema": {"type": "object", "properties": {}},
        "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": True, "openWorldHint": True},
    },
    {
        "name": "lttg_verify_proof",
        "description": "Verify the SHA-256 hash and Ed25519 signature of a saved pre-move forecast or list accuracy stats when sha256 is omitted.",
        "inputSchema": {
            "type": "object",
            "properties": {"sha256": {"type": "string"}},
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "lttg_backtest_token",
        "description": "Run historical OHLCV backtest (win rate, alpha vs buy-and-hold, max drawdown) and microstructure analysis for a Solana pool or token.",
        "inputSchema": {
            "type": "object",
            "required": ["query"],
            "properties": {
                "query": {"type": "string", "minLength": 1},
                "timeframe": {"type": "string", "enum": ["minute", "hour", "day"], "default": "hour"},
                "limit": {"type": "integer", "minimum": 12, "maximum": 120, "default": 48},
            },
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": True},
    },
    {
        "name": "lttg_compare_dex_pools",
        "description": "Rank all DEX pools for a Solana token (Raydium/Orca/Meteora), report cross-DEX price spread, and pick best execution.",
        "inputSchema": {
            "type": "object",
            "required": ["query"],
            "properties": {
                "query": {"type": "string", "minLength": 1},
                "profile": {"type": "string", "enum": ["BALANCED", "CONSERVATIVE", "DEGEN_GUARD"], "default": "BALANCED"},
            },
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": True},
    },
    {
        "name": "lttg_merkle_anchor",
        "description": "Build a Merkle root over committed pre-move forecasts (and optionally anchor on Solana Memo).",
        "inputSchema": {
            "type": "object",
            "properties": {"anchor_solana": {"type": "boolean", "default": False}},
        },
        "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False},
    },
    {
        "name": "lttg_watchlist",
        "description": "Add, remove, list, or check Solana tokens on the security anomaly watchlist (detects authority re-enable & liquidity drops).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["list", "add", "remove", "check", "alerts"], "default": "list"},
                "target": {"type": "string"},
                "label": {"type": "string", "default": ""},
            },
        },
        "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": True},
    },
]


def handle_rpc(
    req: dict[str, Any],
    *,
    client: CoinGeckoSolanaClient | None = None,
    ledger: TruthLedger | None = None,
) -> dict[str, Any] | None:
    """Обработка одного JSON-RPC 2.0 сообщения MCP."""
    if not isinstance(req, dict):
        return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}
    rid = req.get("id")
    method = req.get("method")
    params = req.get("params") or {}

    if method and method.startswith("notifications/"):
        return None
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": rid,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}, "resources": {"listChanged": False}},
                "serverInfo": SERVER_INFO,
            },
        }
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": rid, "result": {"tools": TOOLS}}
    if method == "resources/list":
        return {"jsonrpc": "2.0", "id": rid, "result": {"resources": RESOURCES}}
    if method == "resources/read":
        uri = str(params.get("uri") or "")
        lg = ledger or TruthLedger(Path(os.environ.get("TRUTH_GUARD_DB", "data/truth_guard.db")))
        if uri == "truthguard://stats":
            txt = json.dumps({"attribution": "Data by CoinGecko API", "stats": lg.summary_stats(), "recent": lg.list_forecasts(10)}, ensure_ascii=False, indent=2)
        elif uri == "truthguard://demo":
            txt = json.dumps(run_demo_showcase(), ensure_ascii=False, indent=2)
        else:
            return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32002, "message": f"Resource not found: {uri}"}}
        return {"jsonrpc": "2.0", "id": rid, "result": {"contents": [{"uri": uri, "mimeType": "application/json", "text": txt}]}}
    if method != "tools/call":
        return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": f"Method not found: {method}"}}

    name = str(params.get("name") or "")
    args = params.get("arguments") or {}
    cg = client or CoinGeckoSolanaClient()
    lg = ledger or TruthLedger(Path(os.environ.get("TRUTH_GUARD_DB", "data/truth_guard.db")))

    try:
        if name == "lttg_scan_pools":
            out = scan_pools(
                cg,
                lg,
                mode=str(args.get("mode") or "trending"),
                limit=int(args.get("limit") or 10),
                horizon_minutes=int(args.get("horizon_minutes") or 60),
                commit=bool(args.get("commit", False)),
                with_security=bool(args.get("with_security", False)),
                profile=str(args.get("profile") or "BALANCED"),
            )
        elif name == "lttg_inspect_token":
            out = inspect_target(
                str(args.get("query") or ""),
                cg,
                lg,
                with_security=bool(args.get("with_security", True)),
                commit=bool(args.get("commit", False)),
                limit=int(args.get("limit") or 5),
                profile=str(args.get("profile") or "BALANCED"),
            )
        elif name == "lttg_resolve_forecasts":
            res = lg.resolve_due_forecasts(cg)
            out = {"attribution": "Data by CoinGecko API", "resolved_count": len(res), "stats": lg.summary_stats()}
        elif name == "lttg_verify_proof":
            sha = str(args.get("sha256") or "").strip()
            out = verify_forecast_proof(lg, sha) if sha else {"attribution": "Data by CoinGecko API", "stats": lg.summary_stats(), "recent": lg.list_forecasts(10)}
        elif name == "lttg_backtest_token":
            out = backtest_target(
                str(args.get("query") or ""),
                cg,
                timeframe=str(args.get("timeframe") or "hour"),
                limit=int(args.get("limit") or 48),
            )
        elif name == "lttg_compare_dex_pools":
            out = compare_dex_target(
                str(args.get("query") or ""),
                cg,
                lg,
                profile=str(args.get("profile") or "BALANCED"),
            )
        elif name == "lttg_merkle_anchor":
            want_anchor = args.get("anchor_solana") is True
            if want_anchor and not anchoring_allowed():   # агент не решает за владельца, тратить ли его SOL
                raise PermissionError("Solana anchoring costs a fee and is off: the owner turns it on with TRUTH_GUARD_ALLOW_ANCHOR=1")
            out = lg.commit_merkle_batch(anchor_solana=want_anchor)
        elif name == "lttg_watchlist":
            ws = WatchlistStore(lg.db_path)
            act = str(args.get("action") or "list")
            if act == "add":
                out = ws.add_target(str(args.get("target") or ""), str(args.get("label") or ""))
            elif act == "remove":
                out = {"removed": ws.remove_target(str(args.get("target") or ""))}
            elif act == "check":
                out = run_watchlist_check(cg, lg, ws)
            elif act == "alerts":
                out = {"alerts": ws.list_alerts()}
            else:
                out = {"targets": ws.list_targets(), "alerts": ws.list_alerts(10)}
        else:
            return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32602, "message": f"Unknown tool: {name}"}}

        return {
            "jsonrpc": "2.0",
            "id": rid,
            "result": {
                "content": [{"type": "text", "text": json.dumps(out, ensure_ascii=False, indent=2)}],
                "structuredContent": out,
                "isError": False,
            },
        }
    except Exception as exc:
        return {
            "jsonrpc": "2.0",
            "id": rid,
            "result": {
                "content": [{"type": "text", "text": f"Error: {exc}"}],
                "isError": True,
            },
        }


def main() -> int:
    from .cache import decode_json_strict
    for line in sys.stdin:
        raw = line.strip()
        if not raw:
            continue
        try:
            req = decode_json_strict(raw)
        except Exception:
            resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
        else:
            resp = handle_rpc(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
