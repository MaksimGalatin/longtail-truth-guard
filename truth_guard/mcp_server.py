# -*- coding: utf-8 -*-
"""Stdio MCP-сервер LongTail Truth Guard (JSON-RPC 2.0, Data by CoinGecko API)."""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

from .coingecko import CoinGeckoSolanaClient
from .ledger import TruthLedger
from .service import inspect_target, scan_pools, verify_forecast_proof

PROTOCOL_VERSION = "2025-06-18"
SERVER_INFO = {"name": "longtail-truth-guard", "version": "0.1.0"}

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
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": SERVER_INFO,
            },
        }
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": rid, "result": {"tools": TOOLS}}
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
            )
        elif name == "lttg_inspect_token":
            out = inspect_target(
                str(args.get("query") or ""),
                cg,
                lg,
                with_security=bool(args.get("with_security", True)),
                commit=bool(args.get("commit", False)),
                limit=int(args.get("limit") or 5),
            )
        elif name == "lttg_resolve_forecasts":
            res = lg.resolve_due_forecasts(cg)
            out = {"attribution": "Data by CoinGecko API", "resolved_count": len(res), "stats": lg.summary_stats()}
        elif name == "lttg_verify_proof":
            sha = str(args.get("sha256") or "").strip()
            out = verify_forecast_proof(lg, sha) if sha else {"attribution": "Data by CoinGecko API", "stats": lg.summary_stats(), "recent": lg.list_forecasts(10)}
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
    for line in sys.stdin:
        raw = line.strip()
        if not raw:
            continue
        try:
            req = json.loads(raw)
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
