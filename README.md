# LongTail Truth Guard

Verifiable Solana long-tail token intelligence, clone/wash-trading filter, and pre-move cryptographic prediction ledger built from scratch for the Long Tail Hackathon (**Trading & Financial Markets** track).

**Data by CoinGecko API**

## What It Does
1. **CoinGecko Onchain / Analyst API Integration (`truth_guard/coingecko.py`)**:
   - Supports CoinGecko Analyst/Pro API (`https://pro-api.coingecko.com/api/v3/onchain/...` via `x-cg-pro-api-key`) and public GeckoTerminal fallback (`https://api.geckoterminal.com/api/v2/...`).
2. **Transparent Quality & Anti-Noise Engine (`truth_guard/analyzer.py`)**:
   - **Liquidity & Depth (0–25)**: Pool reserve depth and FDV/Liquidity distortion guard.
   - **Organic Flow vs. Wash-Trading (0–25)**: Analyzes `buys`, `sells`, `buyers`, `sellers`, and `unique_traders` per hour to catch single-bot wash loops.
   - **Clone & Impersonator Detector (0–25)**: Verifies mint addresses against canonical Solana tokens (`SOL`, `USDC`, `JUP`, `BONK`, `WIF`, `RAY`, etc.) and cross-checks duplicate tickers in the batch.
   - **Age & Momentum Stability (0–25)**: Weights pool maturity and short-term volatility into a `0–100` Truth Score.
3. **Pre-Move Ed25519 + Solana Memo Anchoring & OHLCV Resolution (`truth_guard/ledger.py`)**:
   - Canonicalizes every forecast before the price horizon, hashes with `SHA-256`, signs locally with `Ed25519` (`solders`), and optionally anchors `LTTG:v1:<sha256>:<deadline>` via Solana Memo (`MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr`).
   - Automatically verifies expired forecasts against real **CoinGecko Onchain OHLCV** candles and computes verifiable hit-rate statistics.

## Quickstart
```bash
# Scan live trending Solana pools
python -m truth_guard.cli scan --mode trending --limit 10

# Sign & store pre-move forecasts (add --anchor-solana with SOLANA_RPC_URL to anchor on-chain)
python -m truth_guard.cli scan --mode trending --limit 5 --commit

# Resolve due forecasts against CoinGecko OHLCV candles
python -m truth_guard.cli resolve

# Launch local dashboard
python -m truth_guard.cli serve --port 8787

# Run tests
python -m pytest -q
```

## License
TBD by project owner (CODE Eternal LLC).
