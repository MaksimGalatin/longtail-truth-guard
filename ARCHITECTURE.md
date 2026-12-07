# Architecture — LongTail Truth Guard

`Data by CoinGecko API` · **CODE Eternal LLC**

```mermaid
flowchart TD
    A["CoinGecko Onchain / GeckoTerminal API"] --> C["TTLCache + 429 Retry-After"]
    B["Solana Mainnet RPC + RugCheck API"] --> S["Security Auditor (Mint/Freeze/Top-10/Metaplex isMutable/LP Lock/TransferFee)"]
    C --> AN["Quant Analytics & Truth Score Engine"]
    S --> AN
    AN -->|"Balanced / Conservative / Degen_Guard"| R["TruthReport (0..100 + Slippage xy=k + Confidence Prob)"]
    R --> L["Hash-Chained Ed25519 + Merkle Ledger (SQLite + Solana Memo)"]
    R --> W["Watchlist Anomaly Guard + Webhook"]
    AN --> BT["OHLCV Backtester (WinRate, Alpha, MaxDD, Noise Lift)"]
    L --> UI["HTTP Dashboard (SVG OHLCV + CSP + CSV Injection Safe)"]
    L --> MCP["MCP Stdio Server (8 Tools + 2 Resources)"]
    L --> CLI["CLI (table / json / markdown)"]
```

## Module Map

- `truth_guard/cache.py`: Thread-safe `TTLCache` with hit/miss tracking.
- `truth_guard/coingecko.py`: Unified CoinGecko Analyst Pro / GeckoTerminal public client with `429 Retry-After` backoff and OHLCV candles.
- `truth_guard/security.py`: Solana RPC `getAccountInfo` (Mint/Freeze + Token-2022 `PermanentDelegate`, `TransferHook`, `transferFeeConfig`), `getTokenLargestAccounts` (Top-1, Top-10, HHI), Metaplex Metadata PDA `isMutable` decoder, and RugCheck `lpLockedPct`.
- `truth_guard/analytics.py`: Unicode homoglyph / fuzzy typo-squat spoof detector, `xy=k` slippage curve (`$100 / $1,000 / $10,000`), sybil/honeypot flow detector, OHLCV microstructure (`wick_trap_ratio`, volatility, volume Z-score), Cross-DEX best-execution ranker, rolling OHLCV backtester, risk profiles, and noise-reduction lift.
- `truth_guard/analyzer.py`: 4-pillar scoring (`Liquidity / Flow / Clone / Stability`) + security penalties + calibrated `confidence_prob`.
- `truth_guard/proofs.py`: Deterministic canonical JSON, Merkle tree root & inclusion proofs, standalone offline receipt verifier (`verify_receipt_offline`).
- `truth_guard/ledger.py`: Hash-chained SQLite forecast ledger (`prev_record_sha256`), `verify_chain_integrity()`, Brier score calibration, automatic post-mortem failure diagnostics, Merkle batching, and Solana Memo `getTransaction` verification.
- `truth_guard/watchlist.py`: Anomaly detector for liquidity drops (`>= 30%`), score drops (`>= 15`), and newly activated authorities with Webhook alerts.
- `truth_guard/demo.py`: Deterministic `DEMO_REPLAY` showcase across 4 canonical cases.
- `truth_guard/service.py`, `cli.py`, `server.py`, `mcp_server.py`: Shared service orchestration, XSS/CSP-hardened HTML/SVG UI, safe CSV export, and JSON-RPC 2.0 MCP server (`8` tools, `2` resources).
