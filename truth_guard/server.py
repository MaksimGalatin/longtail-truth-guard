# -*- coding: utf-8 -*-
"""Локальный веб-дашборд LongTail Truth Guard (только стандартный http.server)."""
from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

from .analyzer import analyze_pool, build_symbol_index
from .coingecko import CoinGeckoSolanaClient
from .ledger import TruthLedger

HTML_PAGE = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>LongTail Truth Guard — Data by CoinGecko API</title>
  <style>
    :root { color-scheme: dark; --bg:#080c14; --card:#101827; --bd:#22304a; --cyan:#22d3ee; --ok:#34d399; --warn:#fbbf24; --bad:#fb7185; }
    body { margin:0; font-family: system-ui, -apple-system, sans-serif; background: var(--bg); color: #e5e7eb; }
    .wrap { max-width: 1120px; margin: 0 auto; padding: 28px 18px 60px; }
    h1 { margin:0 0 8px; font-size: 28px; }
    .sub { color:#94a3b8; margin-bottom:20px; font-size:14px; }
    .row { display:flex; flex-wrap:wrap; gap:10px; margin-bottom:18px; align-items:center; }
    button { background: var(--cyan); color:#041019; border:none; border-radius:10px; padding:10px 16px; font-weight:700; cursor:pointer; }
    button.sec { background:#1e293b; color:#e5e7eb; border:1px solid var(--bd); }
    .cards { display:grid; grid-template-columns: repeat(auto-fit,minmax(190px,1fr)); gap:12px; margin-bottom:20px; }
    .card { background: var(--card); border:1px solid var(--bd); border-radius:14px; padding:14px; }
    .k { font-size:12px; color:#94a3b8; }
    .v { font-size:22px; font-weight:700; margin-top:4px; font-family: monospace; }
    table { width:100%; border-collapse:collapse; background: var(--card); border:1px solid var(--bd); border-radius:14px; overflow:hidden; font-size:13px; }
    th, td { padding:10px 12px; border-bottom:1px solid #1c2639; text-align:left; }
    th { color:#94a3b8; font-weight:600; background:#0d1422; }
    .pill { display:inline-block; padding:2px 8px; border-radius:999px; font-size:11px; font-weight:700; font-family:monospace; }
    .ok { background:rgba(52,211,153,.15); color:var(--ok); }
    .warn { background:rgba(251,191,36,.15); color:var(--warn); }
    .bad { background:rgba(251,113,133,.15); color:var(--bad); }
    footer { margin-top:24px; color:#94a3b8; font-size:12px; }
  </style>
</head>
<body>
<div class="wrap">
  <h1>LongTail Truth Guard</h1>
  <div class="sub">Solana Long-Tail Pool Quality, Clone &amp; Wash-Trading Detector + Pre-Move Ed25519 Ledger · <strong>Data by CoinGecko API</strong></div>
  <div class="row">
    <button onclick="runScan('trending', false)">Scan Trending Pools</button>
    <button class="sec" onclick="runScan('new', false)">Scan New Pools</button>
    <button class="sec" onclick="runScan('trending', true)">Scan &amp; Sign Forecasts</button>
    <button class="sec" onclick="resolveNow()">Resolve Due Forecasts</button>
    <span id="status" class="k"></span>
  </div>
  <div class="cards" id="stats"></div>
  <table>
    <thead><tr><th>Pool</th><th>Truth Score</th><th>Verdict</th><th>Liquidity</th><th>Traders 1h</th><th>Warnings</th></tr></thead>
    <tbody id="rows"><tr><td colspan="6" class="k">Click “Scan Trending Pools” to fetch live Solana pools.</td></tr></tbody>
  </table>
  <footer>Data by CoinGecko API · Pre-move forecast proofs signed with Ed25519 and optionally anchored via Solana Memo.</footer>
</div>
<script>
async function loadStats() {
  const r = await fetch('/api/stats'); const d = await r.json();
  document.getElementById('stats').innerHTML = `
    <div class="card"><div class="k">Signed Forecasts</div><div class="v">${d.total}</div></div>
    <div class="card"><div class="k">Pending Horizon</div><div class="v">${d.pending}</div></div>
    <div class="card"><div class="k">Resolved</div><div class="v">${d.resolved}</div></div>
    <div class="card"><div class="k">Accuracy</div><div class="v">${d.accuracy_pct ?? '—'}%</div></div>`;
}
async function runScan(mode, commit) {
  document.getElementById('status').textContent = 'Fetching CoinGecko Solana data...';
  const r = await fetch('/api/scan?mode=' + encodeURIComponent(mode) + '&commit=' + (commit ? '1' : '0'));
  const d = await r.json();
  document.getElementById('status').textContent = 'Source: ' + d.source + (d.committed_count ? ' · signed ' + d.committed_count : '');
  const tbody = document.getElementById('rows');
  tbody.innerHTML = (d.reports || []).map(x => {
    const cls = x.truth_score >= 70 ? 'ok' : (x.truth_score >= 45 ? 'warn' : 'bad');
    return `<tr>
      <td><strong>${x.pool_name}</strong><div class="k">${x.dex} · ${x.pool_address.slice(0,10)}…</div></td>
      <td><span class="pill ${cls}">${x.truth_score}/100</span></td>
      <td><code>${x.verdict}</code></td>
      <td>$${Math.round(x.reserve_in_usd).toLocaleString()}</td>
      <td>${x.unique_traders_h1} (${x.tx_per_trader_h1} tx/u)</td>
      <td>${(x.warnings || []).join('; ') || 'Clean'}</td>
    </tr>`;
  }).join('');
  loadStats();
}
async function resolveNow() {
  document.getElementById('status').textContent = 'Resolving due forecasts via CoinGecko OHLCV...';
  const r = await fetch('/api/resolve'); const d = await r.json();
  document.getElementById('status').textContent = 'Resolved: ' + d.resolved_count;
  loadStats();
}
loadStats();
</script>
</body>
</html>"""


def serve_dashboard(
    *,
    client: CoinGeckoSolanaClient,
    ledger: TruthLedger,
    host: str = "127.0.0.1",
    port: int = 8787,
) -> None:
    """Запустить HTTP-сервер дашборда."""

    class Handler(BaseHTTPRequestHandler):
        def _send_json(self, payload: dict, status: int = 200) -> None:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            if parsed.path == "/":
                raw = HTML_PAGE.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            if parsed.path == "/api/stats":
                self._send_json(ledger.summary_stats())
                return
            if parsed.path == "/api/forecasts":
                self._send_json({"forecasts": ledger.list_forecasts(50)})
                return
            if parsed.path == "/api/scan":
                q = parsed.query
                mode = "new" if "mode=new" in q else "trending"
                commit = "commit=1" in q
                pools = (client.fetch_new_pools() if mode == "new" else client.fetch_trending_pools())[:15]
                idx = build_symbol_index(pools)
                reports = [analyze_pool(p, symbol_index=idx) for p in pools]
                committed = 0
                if commit:
                    for rep in reports:
                        ledger.commit_forecast(rep)
                        committed += 1
                self._send_json({
                    "attribution": "Data by CoinGecko API",
                    "source": client.source_label,
                    "committed_count": committed,
                    "reports": [r.to_dict() for r in reports],
                })
                return
            if parsed.path == "/api/resolve":
                res = ledger.resolve_due_forecasts(client)
                self._send_json({"resolved_count": len(res), "stats": ledger.summary_stats()})
                return
            self._send_json({"error": "not_found"}, status=404)

        def log_message(self, format: str, *args: object) -> None:
            return

    server = ThreadingHTTPServer((host, port), Handler)
    print(f"LongTail Truth Guard dashboard: http://{host}:{port} (Data by CoinGecko API)")
    server.serve_forever()
