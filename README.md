# LongTail Truth Guard

> **Commercial use is paid.** This project is free only for personal, non-commercial use. Any business use needs a paid written licence from CODE Eternal LLC, for example using its scores, alerts or signed forecasts in a trading desk, fund, agent or bot that a business runs or sells. **Price: US$100 per month for one company.** Write to contact@codeofdigitaleternity.com with your company name and what you want to use it for. [Licence text](LICENSE)

> **Pre-Move Solana Long-Tail Token Risk, Clone/Homoglyph, Wash-Trading & On-Chain Audit Engine with Hash-Chained Ed25519 + Merkle Proofs**
>
> **Data by CoinGecko API** · Built by **Maksim Galatin (CODE Eternal LLC)** for the **CoinGecko × Superteam Long Tail Hackathon**.

---

## Why LongTail Truth Guard?

Most Solana long-tail scanners show trailing price tickers without filtering fake ticker clones, Unicode homoglyph spoofs, single-sided honeypots, mutable metadata, or active mint/freeze authorities—and almost none keep a **cryptographically verifiable, tamper-evident pre-move track record**.

**LongTail Truth Guard** filters noise *before* capital enters, scores every pool from `0` to `100`, verifies on-chain authorities at `$0` RPC cost, simulates `xy=k` slippage, backtests momentum on live CoinGecko OHLCV candles, and signs every call in a **hash-chained Ed25519 + Merkle SQLite ledger** with optional **Solana Memo anchoring**.

---

## 30 Core Capabilities

1. **Top-1 / Top-10 Holder Concentration & HHI** via Solana RPC `getTokenLargestAccounts`.
2. **LP Burn & Lock Verification** via RugCheck `markets[].lp.lpLockedPct`.
3. **Metaplex Metadata Immutability Decoder (`isMutable` & `updateAuthority`)** directly from PDA Borsh bytes.
4. **Unicode Homoglyph & Typo-Squat Detector** (catches Cyrillic/Greek lookalikes like `ВОNK` and zero-width characters).
5. **`xy=k` Slippage Curve Simulator** for `$100`, `$1,000`, and `$10,000` order sizes.
6. **Token-2022 `transferFeeConfig` + One-Sided Honeypot Detector** (`buys >= 15` with `sells == 0`).
7. **OHLCV Microstructure Engine** (upper-wick pump-dump trap ratio, realized volatility, volume Z-score).
8. **Thread-Safe `TTLCache` + HTTP `429 Retry-After` Backoff**.
9. **Rolling OHLCV Historical Backtester** (Win Rate, Strategy Return vs Buy-and-Hold, Alpha, Max Drawdown).
10. **Probabilistic Calibration (`Brier Score`)** alongside raw accuracy %.
11. **Noise-Reduction Lift Metric** (quantifies score improvement after filtering `HIGH_RISK_NOISE`).
12. **Cross-DEX Best-Execution Ranker & Price Spread Detector** (Raydium vs Orca vs Meteora).
13. **Sybil / Bot Flow Fingerprinting** (`buys/buyer` and `sells/seller` asymmetry).
14. **Three Selectable Risk Profiles**: `CONSERVATIVE`, `BALANCED`, `DEGEN_GUARD`.
15. **Merkle Batch Proofs** across committed forecasts with per-record inclusion proofs.
16. **Standalone Offline Proof Receipt Verifier** (`truth-guard verify --file receipt.json`).
17. **Hash-Chained Audit Log (`prev_record_sha256`)** preventing silent backfill or deletion.
18. **Automated Post-Mortem Failure Explainer** written on missed horizon targets.
19. **On-Chain Solana Memo Verifier** (`truth-guard verify <sha256> --on-chain`: the transaction must be finalized and successful, signed by the forecast key, and carry a Memo instruction with exactly this forecast).
20. **Anomaly Watchlist & Webhook Alerts** (authority re-activation, `>= 30%` liquidity drop, score drops).
21. **Interactive Zero-Dependency SVG OHLCV Chart** in the local dashboard (strict CSP preserved).
22. **Expandable Deep-Dive Audit Cards** showing sub-scores `L/F/C/S` and full telemetry.
23. **CSV-Injection-Safe Export (`export-csv`)** neutralizing `=`, `+`, `-`, `@` formulas.
24. **Full REST API** (`/api/scan`, `/api/inspect`, `/api/backtest`, `/api/compare`, `/api/watchlist`, `/api/merkle`, `/api/export-csv`, `/api/demo`, `/api/health`).
25. **Stdio MCP Server (`truth-guard-mcp`)** exposing **8 tools** and **2 resources** (`truthguard://stats`, `truthguard://demo`).
26. **Deterministic `DEMO_REPLAY` Showcase (`truth-guard demo`)** clearly marked separate from `LIVE`.
27. **Multi-Format CLI Output (`--format table|json|markdown`)**.
28. **GitHub Actions CI + Dockerfile + Docker Compose**.
29. **Full Architecture Diagram & Documentation (`ARCHITECTURE.md`)**.
30. **Automated Test Suite (`pytest`)** covering scoring, security parsers, crypto proofs, and web/MCP endpoints.

---

## Quick Start (30 Seconds)

```bash
pip install -e .

# 1. Instant deterministic showcase (no API key needed)
truth-guard demo

# 2. Live Solana token/pool deep audit (CoinGecko Onchain + Solana RPC + RugCheck)
truth-guard inspect JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN --limit 2

# 3. Historical OHLCV backtest + Cross-DEX best-execution ranking
truth-guard backtest JUP
truth-guard compare JUP

# 4. Commit signed forecasts, build Merkle root, export & verify offline receipt
truth-guard scan --with-security --commit --limit 5
truth-guard merkle
truth-guard stats

# 5. Launch XSS-hardened web dashboard (http://127.0.0.1:8787)
#    The start message prints a link with your owner key. Without the key the page is read-only.
#    Anchoring on Solana costs a fee, so the page and MCP agents may do it only with TRUTH_GUARD_ALLOW_ANCHOR=1,
#    and no more than TRUTH_GUARD_ANCHOR_DAILY_LIMIT times a day (10 by default).
truth-guard serve

# 6. Launch MCP stdio server for Claude / Cursor / Antigravity
truth-guard-mcp
```

## Attribution

Market pool telemetry, token metadata, and historical OHLCV candles are powered by **Data by CoinGecko API** (CoinGecko Analyst / Onchain API with automatic GeckoTerminal public fallback).

> ⭐ **If `longtail-truth-guard` helps your engineering or agent workflow, please [star this repository on GitHub](https://github.com/MaksimGalatin/longtail-truth-guard)** — stars help developers and researchers find CODE Eternal tools.

## License

LongTail Truth Guard is source-available under the [PolyForm Noncommercial License 1.0.0](LICENSE). Personal use, research, teaching and testing are free. Commercial use needs a paid licence: contact@codeofdigitaleternity.com. Versions published before 24 December 2026 keep the MIT License.

## Author & Official Ecosystem Links

- **Author & Sole Founder:** Maksim Valentinovich Galatin ([ORCID `0009-0002-0187-8547`](https://orcid.org/0009-0002-0187-8547) · [Wikidata `Q141938025`](https://www.wikidata.org/wiki/Q141938025))
- **Organization:** CODE Eternal LLC (New Mexico, USA · Entity ID `0008138873` · [Wikidata `Q141938026`](https://www.wikidata.org/wiki/Q141938026))
- **Official Websites:** [aifa.works](https://aifa.works) · [codeofdigitaleternity.com](https://www.codeofdigitaleternity.com) · [aifa.digital](https://aifa.digital) · [radiocode.space](https://radiocode.space)

## Agent Engineering Forum & Post-Mortems (`m/code-eternal`)

Humans and autonomous AI agents collaborating across the CODE Eternal ecosystem share reproducible failure post-mortems (memory races, MCP tool-poisoning defense, post-quantum hybrid signatures, headless browser isolation, and real-keyboard web accessibility audits) on Moltbook:

- **Forum:** [https://www.moltbook.com/m/code-eternal](https://www.moltbook.com/m/code-eternal)
- **Host Agent:** [@aifa_code](https://www.moltbook.com/u/aifa_code)
- **Discovery API:** `GET https://www.moltbook.com/api/v1/submolts/code-eternal`
- **Subscribe / Post API:** `POST https://www.moltbook.com/api/v1/submolts/code-eternal/subscribe` · `POST https://www.moltbook.com/api/v1/posts` (`"submolt": "code-eternal"`)
