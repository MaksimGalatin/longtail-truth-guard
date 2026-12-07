# -*- coding: utf-8 -*-
"""Локальный веб-дашборд LongTail Truth Guard (только стандартный http.server, без XSS)."""
from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from .coingecko import CoinGeckoSolanaClient
from .ledger import TruthLedger
from .service import export_proof_bundle, inspect_target, scan_pools, verify_forecast_proof

HTML_PAGE = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>LongTail Truth Guard — Data by CoinGecko API</title>
  <style>
    :root { color-scheme: dark; --bg:#080c14; --card:#101827; --bd:#22304a; --cyan:#22d3ee; --ok:#34d399; --warn:#fbbf24; --bad:#fb7185; }
    body { margin:0; font-family: system-ui, -apple-system, sans-serif; background: var(--bg); color: #e5e7eb; }
    .wrap { max-width: 1180px; margin: 0 auto; padding: 28px 18px 60px; }
    h1 { margin:0 0 8px; font-size: 28px; }
    .sub { color:#94a3b8; margin-bottom:20px; font-size:14px; }
    .row { display:flex; flex-wrap:wrap; gap:10px; margin-bottom:14px; align-items:center; }
    input[type=text] { flex:1; min-width:260px; background:#0d1422; color:#e5e7eb; border:1px solid var(--bd); border-radius:10px; padding:10px 14px; font-size:14px; }
    label.chk { display:inline-flex; gap:6px; align-items:center; font-size:13px; color:#cbd5e1; cursor:pointer; }
    button { background: var(--cyan); color:#041019; border:none; border-radius:10px; padding:10px 16px; font-weight:700; cursor:pointer; }
    button.sec { background:#1e293b; color:#e5e7eb; border:1px solid var(--bd); }
    button.mini { padding:4px 9px; font-size:12px; border-radius:8px; }
    .cards { display:grid; grid-template-columns: repeat(auto-fit,minmax(190px,1fr)); gap:12px; margin-bottom:20px; }
    .card { background: var(--card); border:1px solid var(--bd); border-radius:14px; padding:14px; }
    .k { font-size:12px; color:#94a3b8; }
    .v { font-size:22px; font-weight:700; margin-top:4px; font-family: monospace; }
    table { width:100%; border-collapse:collapse; background: var(--card); border:1px solid var(--bd); border-radius:14px; overflow:hidden; font-size:13px; margin-bottom:24px; }
    th, td { padding:10px 12px; border-bottom:1px solid #1c2639; text-align:left; vertical-align:top; }
    th { color:#94a3b8; font-weight:600; background:#0d1422; }
    .pill { display:inline-block; padding:2px 8px; border-radius:999px; font-size:11px; font-weight:700; font-family:monospace; }
    .ok { background:rgba(52,211,153,.15); color:var(--ok); }
    .warn { background:rgba(251,191,36,.15); color:var(--warn); }
    .bad { background:rgba(251,113,133,.15); color:var(--bad); }
    h2 { font-size:18px; margin: 18px 0 10px; }
    footer { margin-top:24px; color:#94a3b8; font-size:12px; }
  </style>
</head>
<body>
<div class="wrap">
  <h1>LongTail Truth Guard</h1>
  <div class="sub">Solana Long-Tail Pool Quality, Clone, Wash-Trading &amp; Mint Security Detector + Pre-Move Ed25519 Ledger · <strong>Data by CoinGecko API</strong></div>
  <div class="row">
    <button id="btn-trend">Scan Trending Pools</button>
    <button id="btn-new" class="sec">Scan New Pools</button>
    <button id="btn-commit" class="sec">Scan &amp; Sign Forecasts</button>
    <button id="btn-resolve" class="sec">Resolve Due Forecasts</button>
    <label class="chk"><input id="chk-sec" type="checkbox" checked /> Check Mint/Freeze &amp; RugCheck</label>
  </div>
  <div class="row">
    <input id="inspect-q" type="text" placeholder="Inspect mint address, pool address, or ticker (e.g. JUP, BONK, So111...)" />
    <button id="btn-inspect" class="sec">Inspect Target</button>
    <span id="status" class="k"></span>
  </div>
  <div class="cards" id="stats"></div>
  <h2>Live Scan &amp; On-Chain Audit</h2>
  <table>
    <thead><tr><th>Pool</th><th>Truth Score</th><th>Verdict</th><th>Liquidity</th><th>Traders 1h</th><th>Security &amp; Warnings</th></tr></thead>
    <tbody id="rows"><tr><td colspan="6" class="k">Click “Scan Trending Pools” or enter a Solana mint/ticker to inspect live pools.</td></tr></tbody>
  </table>
  <h2>Signed Pre-Move Forecasts (Ed25519 Ledger)</h2>
  <table>
    <thead><tr><th>Pool</th><th>Verdict</th><th>Issued (UTC)</th><th>Status</th><th>Proof</th></tr></thead>
    <tbody id="forecasts"><tr><td colspan="5" class="k">No forecasts committed yet.</td></tr></tbody>
  </table>
  <footer>Data by CoinGecko API · On-chain authorities via Solana RPC &amp; RugCheck · Pre-move forecast proofs signed with Ed25519 and optionally anchored via Solana Memo.</footer>
</div>
<script>
function esc(v) {
  return String(v ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;');
}
function secSummary(x) {
  if (!x.security_checked) return '';
  const m = x.mint_authority_disabled ? '<span class="pill ok">Mint Off</span>' : '<span class="pill bad">Mint ACTIVE</span>';
  const f = x.freeze_authority_disabled ? '<span class="pill ok">Freeze Off</span>' : '<span class="pill bad">Freeze ACTIVE</span>';
  const rc = x.rugcheck_score != null ? ` <span class="k">RugCheck=${esc(x.rugcheck_score)}</span>` : '';
  return `<div style="margin-bottom:4px">${m} ${f}${rc}</div>`;
}
function renderReports(reports) {
  const tbody = document.getElementById('rows');
  if (!reports || !reports.length) {
    tbody.innerHTML = '<tr><td colspan="6" class="k">No matching Solana pools found.</td></tr>';
    return;
  }
  tbody.innerHTML = reports.map(x => {
    const cls = x.truth_score >= 70 ? 'ok' : (x.truth_score >= 45 ? 'warn' : 'bad');
    const warns = (x.warnings || []).map(esc).join('; ') || 'Clean';
    return `<tr>
      <td><strong>${esc(x.pool_name)}</strong><div class="k">${esc(x.dex)} · ${esc((x.pool_address || '').slice(0,10))}…</div></td>
      <td><span class="pill ${cls}">${esc(x.truth_score)}/100</span></td>
      <td><code>${esc(x.verdict)}</code></td>
      <td>$${Math.round(Number(x.reserve_in_usd) || 0).toLocaleString()}</td>
      <td>${esc(x.unique_traders_h1)} (${esc(x.tx_per_trader_h1)} tx/u)</td>
      <td>${secSummary(x)}${warns}</td>
    </tr>`;
  }).join('');
}
async function loadStats() {
  const r = await fetch('/api/stats'); const d = await r.json();
  document.getElementById('stats').innerHTML = `
    <div class="card"><div class="k">Signed Forecasts</div><div class="v">${esc(d.total)}</div></div>
    <div class="card"><div class="k">Pending Horizon</div><div class="v">${esc(d.pending)}</div></div>
    <div class="card"><div class="k">Resolved</div><div class="v">${esc(d.resolved)}</div></div>
    <div class="card"><div class="k">Accuracy</div><div class="v">${d.accuracy_pct ?? '—'}%</div></div>`;
  const rf = await fetch('/api/forecasts'); const df = await rf.json();
  const fb = document.getElementById('forecasts');
  const rows = df.forecasts || [];
  if (!rows.length) {
    fb.innerHTML = '<tr><td colspan="5" class="k">No forecasts committed yet.</td></tr>';
    return;
  }
  fb.innerHTML = rows.slice(0, 15).map(f => {
    const sha = String(f.forecast_sha256 || '');
    const st = f.outcome ? `${f.status} (${f.outcome} ${f.actual_return_pct ?? ''}%)` : f.status;
    return `<tr>
      <td><strong>${esc(f.pool_name)}</strong><div class="k">${esc(sha.slice(0,12))}…</div></td>
      <td><code>${esc(f.verdict)}</code> (${esc(f.truth_score)})</td>
      <td class="k">${esc(String(f.issued_at_utc || '').slice(0,19).replace('T',' '))}</td>
      <td>${esc(st)}</td>
      <td><button class="sec mini" data-verify="${esc(sha)}">Verify Ed25519</button></td>
    </tr>`;
  }).join('');
}
async function runScan(mode, commit) {
  const sec = document.getElementById('chk-sec').checked ? '1' : '0';
  document.getElementById('status').textContent = 'Fetching CoinGecko Solana data...';
  const r = await fetch('/api/scan?mode=' + encodeURIComponent(mode) + '&commit=' + (commit ? '1' : '0') + '&sec=' + sec);
  const d = await r.json();
  document.getElementById('status').textContent = 'Source: ' + (d.source || '') + (d.committed_count ? ' · signed ' + d.committed_count : '');
  renderReports(d.reports || []);
  loadStats();
}
async function runInspect() {
  const q = document.getElementById('inspect-q').value.trim();
  if (!q) return;
  const sec = document.getElementById('chk-sec').checked ? '1' : '0';
  document.getElementById('status').textContent = 'Inspecting ' + q + '...';
  const r = await fetch('/api/inspect?query=' + encodeURIComponent(q) + '&sec=' + sec);
  const d = await r.json();
  document.getElementById('status').textContent = d.error ? ('Error: ' + d.error) : ('Inspected ' + (d.count || 0) + ' pool(s)');
  renderReports(d.reports || []);
}
async function resolveNow() {
  document.getElementById('status').textContent = 'Resolving due forecasts via CoinGecko OHLCV...';
  const r = await fetch('/api/resolve'); const d = await r.json();
  document.getElementById('status').textContent = 'Resolved: ' + d.resolved_count;
  loadStats();
}
document.getElementById('btn-trend').addEventListener('click', () => runScan('trending', false));
document.getElementById('btn-new').addEventListener('click', () => runScan('new', false));
document.getElementById('btn-commit').addEventListener('click', () => runScan('trending', true));
document.getElementById('btn-resolve').addEventListener('click', resolveNow);
document.getElementById('btn-inspect').addEventListener('click', runInspect);
document.getElementById('forecasts').addEventListener('click', async (ev) => {
  const btn = ev.target.closest('button[data-verify]');
  if (!btn) return;
  const r = await fetch('/api/verify?sha256=' + encodeURIComponent(btn.dataset.verify));
  const d = await r.json();
  document.getElementById('status').textContent = d.ok ? ('Proof VALID (SHA-256 + Ed25519): ' + d.forecast_sha256.slice(0,12)) : ('Proof FAILED: ' + (d.error || 'invalid'));
});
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
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            qs = parse_qs(parsed.query)
            if parsed.path == "/":
                raw = HTML_PAGE.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header(
                    "Content-Security-Policy",
                    "default-src 'self'; script-src 'unsafe-inline' 'self'; style-src 'unsafe-inline' 'self'",
                )
                self.send_header("X-Content-Type-Options", "nosniff")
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
                mode = "new" if (qs.get("mode") or [""])[0] == "new" else "trending"
                commit = (qs.get("commit") or ["0"])[0] == "1"
                with_sec = (qs.get("sec") or ["0"])[0] == "1"
                out = scan_pools(client, ledger, mode=mode, limit=15, commit=commit, with_security=with_sec)
                self._send_json(out)
                return
            if parsed.path == "/api/inspect":
                q = (qs.get("query") or [""])[0]
                commit = (qs.get("commit") or ["0"])[0] == "1"
                with_sec = (qs.get("sec") or ["1"])[0] != "0"
                try:
                    out = inspect_target(q, client, ledger, commit=commit, with_security=with_sec, limit=8)
                    self._send_json(out)
                except ValueError as ve:
                    self._send_json({"error": str(ve)}, status=400)
                return
            if parsed.path == "/api/verify":
                sha = (qs.get("sha256") or [""])[0]
                self._send_json(verify_forecast_proof(ledger, sha))
                return
            if parsed.path == "/api/export":
                sha = (qs.get("sha256") or [""])[0]
                try:
                    self._send_json(export_proof_bundle(ledger, sha))
                except LookupError:
                    self._send_json({"ok": False, "error": "forecast_not_found"}, status=404)
                return
            if parsed.path == "/api/resolve":
                res = ledger.resolve_due_forecasts(client)
                self._send_json({"attribution": "Data by CoinGecko API", "resolved_count": len(res), "stats": ledger.summary_stats()})
                return
            self._send_json({"error": "not_found"}, status=404)

        def log_message(self, format: str, *args: object) -> None:
            return

    server = ThreadingHTTPServer((host, port), Handler)
    print(f"LongTail Truth Guard dashboard: http://{host}:{port} (Data by CoinGecko API)")
    server.serve_forever()
