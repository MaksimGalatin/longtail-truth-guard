# LongTail Truth Guard

Verifiable Solana long-tail token intelligence, on-chain mint security verification, clone/wash-trading filter, and pre-move cryptographic prediction ledger built for the **Long Tail Hackathon (CoinGecko × Superteam, Trading & Financial Markets track)**.

**Data by CoinGecko API**

## What It Does
1. **CoinGecko Onchain / Analyst API Integration (`truth_guard/coingecko.py`)**:
   - Supports CoinGecko Analyst/Pro API (`https://pro-api.coingecko.com/api/v3/onchain/...` via `x-cg-pro-api-key`) and public GeckoTerminal fallback (`https://api.geckoterminal.com/api/v2/...`).
   - Supports live trending/new pool discovery, pool details, token pool lookup by mint address, ticker search, and historical OHLCV candles.
2. **Zero-Cost On-Chain Security Gate (`truth_guard/security.py`)**:
   - Directly queries **Solana RPC `getAccountInfo` (`jsonParsed`)** to verify `mintAuthority === null`, `freezeAuthority === null`, and Token-2022 dangerous extensions (`permanentDelegate`, `transferHook`).
   - Queries **RugCheck Summary API (`api.rugcheck.xyz`)** without an API key to flag unlocked LP, mutable metadata, or concentrated holder risks.
3. **Transparent Quality & Anti-Noise Engine (`truth_guard/analyzer.py`)**:
   - **Liquidity & Depth (0–25)**: Pool reserve depth and FDV/Liquidity distortion guard.
   - **Organic Flow vs. Wash-Trading (0–25)**: Analyzes `buys`, `sells`, `buyers`, `sellers`, and `unique_traders` per hour to catch single-bot wash loops.
   - **Clone & Impersonator Detector (0–25)**: Verifies mint addresses against canonical Solana tokens (`SOL`, `USDC`, `JUP`, `BONK`, `WIF`, `RAY`, etc.) and cross-checks duplicate tickers in the batch.
   - **Age & Momentum Stability (0–25)**: Pool maturity, 1h volatility, and 5-minute pump/dump spike guard.
   - **On-Chain Security Penalty (0..60)**: Active Mint/Freeze authorities immediately trigger `HIGH_RISK_NOISE` (`DOWN_OR_AVOID`).
4. **Pre-Move Ed25519 + Solana Memo Anchoring & Proof Bundles (`truth_guard/ledger.py`, `truth_guard/service.py`)**:
   - Canonicalizes every forecast before the price horizon, hashes with `SHA-256`, signs locally with `Ed25519` (`solders`), and optionally anchors `LTTG:v1:<sha256>:<deadline>` via Solana Memo (`MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr`).
   - Automatically resolves due forecasts against real **CoinGecko Onchain OHLCV** candles and exports standalone JSON Proof Bundles (`export`).
5. **MCP Stdio Server (`truth_guard/mcp_server.py`) + XSS-Hardened Web Dashboard (`truth_guard/server.py`)**:
   - Exposes `lttg_scan_pools`, `lttg_inspect_token`, `lttg_resolve_forecasts`, and `lttg_verify_proof` over JSON-RPC 2.0 `stdio` (`truth-guard-mcp`).

## Quickstart
```bash
# Scan live trending Solana pools with on-chain RPC + RugCheck audit
python -m truth_guard.cli scan --mode trending --limit 10 --with-security

# Inspect any Solana token mint, pool address, or ticker
python -m truth_guard.cli inspect JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN --commit

# Verify Ed25519 + SHA-256 proof and export a portable JSON Proof Bundle
python -m truth_guard.cli verify <sha256_prefix>
python -m truth_guard.cli export <sha256_prefix> --out proof_bundle.json

# Resolve due forecasts against CoinGecko OHLCV candles
python -m truth_guard.cli resolve

# Launch local dashboard (http://127.0.0.1:8787)
python -m truth_guard.cli serve --port 8787

# Run MCP stdio server for AI agents (Claude Code, Cursor, Antigravity)
python -m truth_guard.mcp_server

# Run automated test suite
python -m pytest -q
```

## Attribution & Rights
Built by Maksim Valentinovich Galatin / **CODE Eternal LLC** (`contact@codeofdigitaleternity.com`). Market and OHLCV data powered by **CoinGecko API**.
