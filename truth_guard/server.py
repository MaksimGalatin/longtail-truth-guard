# -*- coding: utf-8 -*-
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Локальный веб-дашборд LongTail Truth Guard (только стандартный http.server, SVG OHLCV, без XSS)."""
from __future__ import annotations

import hmac
import json
import os
import secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from .coingecko import CoinGeckoSolanaClient
from .demo import run_demo_showcase
from .ledger import TruthLedger, anchoring_allowed
from .service import (
    backtest_target,
    compare_dex_target,
    export_proof_bundle,
    export_reports_csv,
    inspect_target,
    run_watchlist_check,
    scan_pools,
    verify_forecast_proof,
)
from .watchlist import WatchlistStore

HTML_PAGE = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>LongTail Truth Guard — Data by CoinGecko API</title>
  <style>
    :root { color-scheme: dark; --bg:#080c14; --card:#101827; --bd:#22304a; --cyan:#22d3ee; --ok:#34d399; --warn:#fbbf24; --bad:#fb7185; }
    body { margin:0; font-family: system-ui, -apple-system, sans-serif; background: var(--bg); color: #e5e7eb; }
    .wrap { max-width: 1220px; margin: 0 auto; padding: 24px 18px 60px; }
    h1 { margin:0 0 8px; font-size: 28px; }
    .sub { color:#94a3b8; margin-bottom:18px; font-size:14px; }
    .row { display:flex; flex-wrap:wrap; gap:8px; margin-bottom:12px; align-items:center; }
    input[type=text], select { background:#0d1422; color:#e5e7eb; border:1px solid var(--bd); border-radius:10px; padding:9px 12px; font-size:13px; }
    input[type=text] { flex:1; min-width:240px; }
    label.chk { display:inline-flex; gap:6px; align-items:center; font-size:13px; color:#cbd5e1; cursor:pointer; }
    button { background: var(--cyan); color:#041019; border:none; border-radius:10px; padding:9px 14px; font-weight:700; cursor:pointer; font-size:13px; }
    button.sec { background:#1e293b; color:#e5e7eb; border:1px solid var(--bd); }
    button.mini { padding:4px 9px; font-size:11px; border-radius:8px; }
    .cards { display:grid; grid-template-columns: repeat(auto-fit,minmax(160px,1fr)); gap:10px; margin-bottom:18px; }
    .card { background: var(--card); border:1px solid var(--bd); border-radius:12px; padding:12px; }
    .k { font-size:12px; color:#94a3b8; }
    .v { font-size:20px; font-weight:700; margin-top:4px; font-family: monospace; }
    .panel { background: var(--card); border:1px solid var(--bd); border-radius:12px; padding:14px; margin-bottom:18px; }
    table { width:100%; border-collapse:collapse; background: var(--card); border:1px solid var(--bd); border-radius:12px; overflow:hidden; font-size:13px; margin-bottom:20px; }
    th, td { padding:9px 11px; border-bottom:1px solid #1c2639; text-align:left; vertical-align:top; }
    th { color:#94a3b8; font-weight:600; background:#0d1422; }
    .pill { display:inline-block; padding:2px 8px; border-radius:999px; font-size:11px; font-weight:700; font-family:monospace; }
    .ok { background:rgba(52,211,153,.15); color:var(--ok); }
    .warn { background:rgba(251,191,36,.15); color:var(--warn); }
    .bad { background:rgba(251,113,133,.15); color:var(--bad); }
    h2 { font-size:17px; margin: 16px 0 8px; }
    footer { margin-top:24px; color:#94a3b8; font-size:12px; }
    pre.box { background:#090e18; border:1px solid #1e293b; padding:10px; border-radius:8px; overflow:auto; max-height:220px; font-size:12px; margin:8px 0 0; }
  </style>
</head>
<body>
<div class="wrap">
  <h1>LongTail Truth Guard</h1>
  <div class="sub">Solana Long-Tail Pool Quality, Clone/Homoglyph, Wash-Trading, Holder Concentration &amp; Ed25519/Merkle Ledger · <strong>Data by CoinGecko API</strong></div>
  <div class="row">
    <button id="btn-trend">Scan Trending</button>
    <button id="btn-new" class="sec">Scan New</button>
    <button id="btn-commit" class="sec">Scan &amp; Sign</button>
    <button id="btn-resolve" class="sec">Resolve Due</button>
    <button id="btn-merkle" class="sec">Merkle Batch</button>
    <button id="btn-demo" class="sec">Demo Showcase</button>
    <button id="btn-csv" class="sec">Export CSV</button>
    <select id="sel-profile" aria-label="Risk profile">
      <option value="BALANCED" selected>Profile: BALANCED</option>
      <option value="CONSERVATIVE">Profile: CONSERVATIVE</option>
      <option value="DEGEN_GUARD">Profile: DEGEN_GUARD</option>
    </select>
    <label class="chk"><input id="chk-sec" type="checkbox" checked /> On-chain RPC &amp; RugCheck</label>
  </div>
  <div class="row">
    <input id="inspect-q" type="text" placeholder="Inspect mint, pool, or ticker (e.g. JUP, BONK, JUPyiw...)" />
    <button id="btn-inspect">Inspect Target</button>
    <button id="btn-backtest" class="sec">OHLCV Backtest &amp; Chart</button>
    <button id="btn-compare" class="sec">Compare DEXs</button>
    <button id="btn-watch-add" class="sec">+ Watchlist</button>
    <button id="btn-watch-check" class="sec">Check Watchlist</button>
  </div>
  <div class="row"><span id="status" class="k">Ready · Select a scan or Demo Showcase.</span></div>
  <div class="cards" id="stats"></div>
  <div class="panel" id="chart-panel" style="display:none">
    <h2 style="margin-top:0">OHLCV Chart &amp; Quant Backtest</h2>
    <div id="chart-meta" class="k" style="margin-bottom:8px"></div>
    <div id="chart-svg"></div>
  </div>
  <div class="panel" id="deep-panel" style="display:none">
    <h2 style="margin-top:0">Deep-Dive Audit / Cross-DEX Details</h2>
    <div id="deep-body" class="k"></div>
  </div>
  <h2>Live Scan &amp; On-Chain Audit</h2>
  <table>
    <thead><tr><th>Pool</th><th>Truth Score</th><th>Verdict</th><th>Liquidity &amp; Slippage</th><th>Traders 1h</th><th>Security, Holders &amp; Warnings</th></tr></thead>
    <tbody id="rows"><tr><td colspan="6" class="k">Click “Scan Trending” or “Demo Showcase” to inspect Solana pools.</td></tr></tbody>
  </table>
  <h2>Signed Pre-Move Forecasts (Hash-Chained Ed25519 Ledger)</h2>
  <table>
    <thead><tr><th>Pool</th><th>Verdict</th><th>Issued (UTC)</th><th>Status</th><th>Proof</th></tr></thead>
    <tbody id="forecasts"><tr><td colspan="5" class="k">No forecasts committed yet.</td></tr></tbody>
  </table>
  <footer>Data by CoinGecko API · Solana RPC (mint/freeze/Top-10/Metaplex) &amp; RugCheck · Hash-Chained Ed25519 + Merkle Tree proofs. Free for personal use and research, commercial use needs a paid licence: contact@codeofdigitaleternity.com</footer>
</div>
<script>
let LAST_REPORTS = [];
function esc(v) {
  return String(v ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;');
}
function secSummary(x) {
  let parts = [];
  if (x.security_checked) {
    parts.push(x.mint_authority_disabled ? '<span class="pill ok">Mint Off</span>' : '<span class="pill bad">Mint ACTIVE</span>');
    parts.push(x.freeze_authority_disabled ? '<span class="pill ok">Freeze Off</span>' : '<span class="pill bad">Freeze ACTIVE</span>');
    if (x.is_metadata_mutable === false) parts.push('<span class="pill ok">Immutable</span>');
    if (x.top10_holders_pct != null) parts.push(`<span class="k">Top10=${esc(x.top10_holders_pct)}%</span>`);
    if (x.lp_locked_pct != null) parts.push(`<span class="k">LP=${esc(x.lp_locked_pct)}%</span>`);
  }
  return parts.length ? `<div style="margin-bottom:4px">${parts.join(' ')}</div>` : '';
}
function renderChart(candles, metaText) {
  const panel = document.getElementById('chart-panel');
  if (!candles || candles.length < 2) { panel.style.display = 'none'; return; }
  panel.style.display = 'block';
  document.getElementById('chart-meta').textContent = metaText;
  const w = 820, h = 160, pad = 12;
  const closes = candles.map(c => Number(c.close) || 0);
  const lo = Math.min(...closes), hi = Math.max(...closes);
  const span = (hi - lo) || 1e-9;
  const pts = closes.map((p, i) => {
    const x = pad + (i / (closes.length - 1)) * (w - pad * 2);
    const y = h - pad - ((p - lo) / span) * (h - pad * 2);
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  }).join(' ');
  document.getElementById('chart-svg').innerHTML = `<svg viewBox="0 0 ${w} ${h}" width="100%" height="160" style="background:#090e18;border-radius:8px;border:1px solid #1e293b">
    <polyline fill="none" stroke="#22d3ee" stroke-width="2.2" points="${pts}" />
    <text x="12" y="18" fill="#94a3b8" font-size="11">High $${esc(hi.toPrecision(5))} · Low $${esc(lo.toPrecision(5))} · Candles=${esc(candles.length)}</text>
  </svg>`;
}
function renderReports(reports) {
  LAST_REPORTS = reports || [];
  const tbody = document.getElementById('rows');
  if (!LAST_REPORTS.length) {
    tbody.innerHTML = '<tr><td colspan="6" class="k">No matching Solana pools found.</td></tr>';
    return;
  }
  tbody.innerHTML = LAST_REPORTS.map((x, idx) => {
    const cls = x.truth_score >= 70 ? 'ok' : (x.truth_score >= 45 ? 'warn' : 'bad');
    const warns = (x.warnings || []).map(esc).join('; ') || 'Clean';
    const slip = (x.slippage_bps && x.slippage_bps['1000'] != null) ? `${(x.slippage_bps['1000']/100).toFixed(2)}% @ $1k` : '';
    return `<tr>
      <td><strong>${esc(x.pool_name)}</strong><div class="k">${esc(x.dex)} · <button class="sec mini" data-idx="${idx}">Deep Dive</button></div></td>
      <td><span class="pill ${cls}">${esc(x.truth_score)}/100</span><div class="k">${esc(x.risk_profile || 'BALANCED')}</div></td>
      <td><code>${esc(x.verdict)}</code></td>
      <td>$${Math.round(Number(x.reserve_in_usd) || 0).toLocaleString()}<div class="k">${esc(slip)}</div></td>
      <td>${esc(x.unique_traders_h1)} (${esc(x.tx_per_trader_h1)} tx/u)</td>
      <td>${secSummary(x)}${warns}</td>
    </tr>`;
  }).join('');
}
// Ключ владельца приходит в адресе после «#» (в журналы сервера он не попадает) и живёт только в этой вкладке.
const KEY = (() => {
  const m = /(?:^#|&)key=([A-Za-z0-9_-]+)/.exec(location.hash);
  if (m) { sessionStorage.setItem('ltg-key', m[1]); history.replaceState(null, '', location.pathname); }
  return sessionStorage.getItem('ltg-key') || '';
})();
async function act(url) {
  const r = await fetch(url, { method: 'POST', headers: { 'X-Truth-Guard-Key': KEY } });
  const d = await r.json();
  if (r.status === 403) { document.getElementById('status').textContent = d.error; throw new Error(d.error); }
  return d;
}
async function loadStats() {
  const r = await fetch('/api/stats'); const d = await r.json();
  document.getElementById('stats').innerHTML = `
    <div class="card"><div class="k">Signed Forecasts</div><div class="v">${esc(d.total)}</div></div>
    <div class="card"><div class="k">Pending / Resolved</div><div class="v">${esc(d.pending)} / ${esc(d.resolved)}</div></div>
    <div class="card"><div class="k">Accuracy</div><div class="v">${d.accuracy_pct ?? '—'}%</div></div>
    <div class="card"><div class="k">Brier Score</div><div class="v">${d.brier_score ?? '—'}</div></div>
    <div class="card"><div class="k">Hash Chain</div><div class="v">${d.chain_intact ? 'INTACT' : 'BROKEN'}</div></div>`;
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
      <td>${esc(st)}${f.post_mortem ? `<div class="k">${esc(f.post_mortem)}</div>` : ''}</td>
      <td><button class="sec mini" data-verify="${esc(sha)}">Verify Ed25519</button></td>
    </tr>`;
  }).join('');
}
function prof() { return encodeURIComponent(document.getElementById('sel-profile').value); }
async function runScan(mode, commit) {
  const sec = document.getElementById('chk-sec').checked ? '1' : '0';
  document.getElementById('status').textContent = 'Fetching CoinGecko Solana data...';
  const url = `/api/scan?mode=${encodeURIComponent(mode)}&commit=${commit?'1':'0'}&sec=${sec}&profile=${prof()}`;
  const d = commit ? await act(url) : await (await fetch(url)).json();
  const lift = d.noise_lift ? ` · Filtered ${d.noise_lift.filtered_noise_count}/${d.noise_lift.raw_count} noise pools (+${d.noise_lift.quality_lift_points} score lift)` : '';
  document.getElementById('status').textContent = 'Source: ' + (d.source || '') + lift + (d.committed_count ? ' · signed ' + d.committed_count : '');
  renderReports(d.reports || []);
  loadStats();
}
async function runInspect() {
  const q = document.getElementById('inspect-q').value.trim(); if (!q) return;
  const sec = document.getElementById('chk-sec').checked ? '1' : '0';
  document.getElementById('status').textContent = 'Inspecting ' + q + '...';
  const r = await fetch(`/api/inspect?query=${encodeURIComponent(q)}&sec=${sec}&profile=${prof()}`);
  const d = await r.json();
  document.getElementById('status').textContent = d.error ? ('Error: ' + d.error) : ('Inspected ' + (d.count || 0) + ' pool(s)');
  renderReports(d.reports || []);
}
document.getElementById('btn-trend').addEventListener('click', () => runScan('trending', false));
document.getElementById('btn-new').addEventListener('click', () => runScan('new', false));
document.getElementById('btn-commit').addEventListener('click', () => runScan('trending', true));
document.getElementById('btn-inspect').addEventListener('click', runInspect);
document.getElementById('btn-resolve').addEventListener('click', async () => {
  const d = await act('/api/resolve');
  document.getElementById('status').textContent = 'Resolved: ' + d.resolved_count;
  loadStats();
});
document.getElementById('btn-merkle').addEventListener('click', async () => {
  const d = await act('/api/merkle');
  document.getElementById('status').textContent = `Merkle Batch #${d.batch_id}: root=${String(d.merkle_root||'').slice(0,16)}… (${d.leaves_count} leaves)`;
});
document.getElementById('btn-demo').addEventListener('click', async () => {
  const r = await fetch('/api/demo?profile=' + prof()); const d = await r.json();
  document.getElementById('status').textContent = 'Loaded DEMO_REPLAY Showcase (4 canonical Solana cases)';
  renderReports(d.reports || []);
  renderChart(d.candles || [], 'DEMO_REPLAY 15m Candles · Organic Reference');
});
document.getElementById('btn-backtest').addEventListener('click', async () => {
  const q = document.getElementById('inspect-q').value.trim(); if (!q) return;
  const r = await fetch('/api/backtest?query=' + encodeURIComponent(q)); const d = await r.json();
  if (!d.ok) { document.getElementById('status').textContent = 'Backtest error: ' + d.error; return; }
  const b = d.backtest || {};
  renderChart(d.candles || [], `${d.pool_name} (${d.dex}) · Trades=${b.trades} · WinRate=${b.win_rate_pct ?? '—'}% · Strategy=${b.strategy_return_pct}% vs B&H=${b.buy_and_hold_pct}% (Alpha=${b.alpha_pct}%, MaxDD=${b.max_drawdown_pct}%)`);
});
document.getElementById('btn-compare').addEventListener('click', async () => {
  const q = document.getElementById('inspect-q').value.trim(); if (!q) return;
  const r = await fetch('/api/compare?query=' + encodeURIComponent(q) + '&profile=' + prof()); const d = await r.json();
  document.getElementById('deep-panel').style.display = 'block';
  document.getElementById('deep-body').innerHTML = `<pre class="box">${esc(JSON.stringify(d, null, 2))}</pre>`;
});
document.getElementById('btn-watch-add').addEventListener('click', async () => {
  const q = document.getElementById('inspect-q').value.trim(); if (!q) return;
  const d = await act('/api/watchlist?action=add&target=' + encodeURIComponent(q));
  document.getElementById('status').textContent = 'Added to Watchlist: ' + (d.target || q);
});
document.getElementById('btn-watch-check').addEventListener('click', async () => {
  const d = await act('/api/watchlist?action=check&profile=' + prof());
  document.getElementById('status').textContent = `Watchlist checked ${d.checked_count} targets · alerts=${d.alerts_count}`;
  document.getElementById('deep-panel').style.display = 'block';
  document.getElementById('deep-body').innerHTML = `<pre class="box">${esc(JSON.stringify(d, null, 2))}</pre>`;
});
document.getElementById('btn-csv').addEventListener('click', () => {
  const q = document.getElementById('inspect-q').value.trim();
  window.location.href = q ? ('/api/export-csv?query=' + encodeURIComponent(q)) : '/api/export-csv?mode=trending';
});
document.getElementById('rows').addEventListener('click', (ev) => {
  const btn = ev.target.closest('button[data-idx]'); if (!btn) return;
  const item = LAST_REPORTS[Number(btn.dataset.idx)]; if (!item) return;
  document.getElementById('deep-panel').style.display = 'block';
  document.getElementById('deep-body').innerHTML = `<strong>${esc(item.pool_name)}</strong> · Sub-scores L=${esc(item.liquidity_score)} F=${esc(item.flow_score)} C=${esc(item.clone_score)} S=${esc(item.stability_score)}<pre class="box">${esc(JSON.stringify(item, null, 2))}</pre>`;
});
document.getElementById('forecasts').addEventListener('click', async (ev) => {
  const btn = ev.target.closest('button[data-verify]'); if (!btn) return;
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
    key: str | None = None,
) -> None:
    """Запустить HTTP-сервер дашборда.

    Смотреть можно всем, кто видит порт. Менять журнал (подписать, сверить, собрать корень, список наблюдения) —
    только с ключом владельца: он печатается при запуске в ссылке. Якорь в Solana стоит комиссии, поэтому для него
    владелец ещё и включает TRUTH_GUARD_ALLOW_ANCHOR=1; сутки ограничены лимитом в самом журнале."""
    watch = WatchlistStore(ledger.db_path)
    owner_key = key or os.environ.get("TRUTH_GUARD_KEY", "").strip() or secrets.token_urlsafe(24)
    if len(owner_key) < 16:
        raise ValueError("TRUTH_GUARD_KEY must be at least 16 characters")

    class Handler(BaseHTTPRequestHandler):
        def _send_bytes(self, raw: bytes, content_type: str, status: int = 200, extra: dict[str, str] | None = None) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("X-Content-Type-Options", "nosniff")
            if extra:
                for k, v in extra.items():
                    self.send_header(k, v)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _send_json(self, payload: dict, status: int = 200) -> None:
            self._send_bytes(json.dumps(payload, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8", status)

        def _changes(self, path: str, qs: dict[str, list[str]]) -> bool:
            """Меняет ли запрос журнал или список наблюдения."""
            return (
                path in ("/api/merkle", "/api/resolve")
                or (path in ("/api/scan", "/api/inspect") and (qs.get("commit") or ["0"])[0] == "1")
                or (path == "/api/watchlist" and (qs.get("action") or ["list"])[0] != "list")
            )

        def do_POST(self) -> None:
            self._route()

        def do_GET(self) -> None:
            self._route()

        def _route(self) -> None:
            parsed = urlparse(self.path)
            qs = parse_qs(parsed.query)
            prof = (qs.get("profile") or ["BALANCED"])[0]
            if self._changes(parsed.path, qs):
                given = self.headers.get("X-Truth-Guard-Key") or ""
                if self.command != "POST" or not hmac.compare_digest(given.encode(), owner_key.encode()):
                    self._send_json({"error": "Only the owner can change the ledger: open the link printed when the server started."}, status=403)
                    return
            try:
                if parsed.path == "/":
                    self._send_bytes(
                        HTML_PAGE.encode("utf-8"),
                        "text/html; charset=utf-8",
                        extra={"Content-Security-Policy": "default-src 'self'; script-src 'unsafe-inline' 'self'; style-src 'unsafe-inline' 'self'"},
                    )
                    return
                if parsed.path == "/api/health":
                    self._send_json({"ok": True, "source": client.source_label, "cache": client.cache_stats()})
                    return
                if parsed.path == "/api/stats":
                    self._send_json(ledger.summary_stats())
                    return
                if parsed.path == "/api/forecasts":
                    self._send_json({"forecasts": ledger.list_forecasts(50)})
                    return
                if parsed.path == "/api/demo":
                    self._send_json(run_demo_showcase(profile=prof))
                    return
                if parsed.path == "/api/scan":
                    mode = "new" if (qs.get("mode") or [""])[0] == "new" else "trending"
                    commit = (qs.get("commit") or ["0"])[0] == "1"
                    with_sec = (qs.get("sec") or ["0"])[0] == "1"
                    self._send_json(scan_pools(client, ledger, mode=mode, limit=15, commit=commit, with_security=with_sec, profile=prof))
                    return
                if parsed.path == "/api/inspect":
                    q = (qs.get("query") or [""])[0]
                    commit = (qs.get("commit") or ["0"])[0] == "1"
                    with_sec = (qs.get("sec") or ["1"])[0] != "0"
                    self._send_json(inspect_target(q, client, ledger, commit=commit, with_security=with_sec, limit=8, profile=prof))
                    return
                if parsed.path == "/api/backtest":
                    q = (qs.get("query") or [""])[0]
                    self._send_json(backtest_target(q, client))
                    return
                if parsed.path == "/api/compare":
                    q = (qs.get("query") or [""])[0]
                    self._send_json(compare_dex_target(q, client, ledger, profile=prof))
                    return
                if parsed.path == "/api/merkle":
                    anchor = (qs.get("anchor") or ["0"])[0] == "1"
                    if anchor and not anchoring_allowed():
                        self._send_json({"error": "Solana anchoring costs a fee and is off: start with TRUTH_GUARD_ALLOW_ANCHOR=1"}, status=403)
                        return
                    self._send_json(ledger.commit_merkle_batch(anchor_solana=anchor))
                    return
                if parsed.path == "/api/watchlist":
                    act = (qs.get("action") or ["list"])[0]
                    tgt = (qs.get("target") or [""])[0]
                    if act == "add":
                        self._send_json(watch.add_target(tgt))
                    elif act == "remove":
                        self._send_json({"removed": watch.remove_target(tgt)})
                    elif act == "check":
                        self._send_json(run_watchlist_check(client, ledger, watch, profile=prof))
                    else:
                        self._send_json({"targets": watch.list_targets(), "alerts": watch.list_alerts()})
                    return
                if parsed.path == "/api/export-csv":
                    q = (qs.get("query") or [""])[0]
                    out = inspect_target(q, client, ledger, limit=8, profile=prof) if q else scan_pools(client, ledger, limit=15, profile=prof)
                    csv_txt = export_reports_csv(out.get("reports") or [])
                    self._send_bytes(csv_txt.encode("utf-8"), "text/csv; charset=utf-8", extra={"Content-Disposition": 'attachment; filename="truth_guard_report.csv"'})
                    return
                if parsed.path == "/api/verify":
                    sha = (qs.get("sha256") or [""])[0]
                    self._send_json(verify_forecast_proof(ledger, sha))
                    return
                if parsed.path == "/api/export":
                    sha = (qs.get("sha256") or [""])[0]
                    self._send_json(export_proof_bundle(ledger, sha))
                    return
                if parsed.path == "/api/resolve":
                    res = ledger.resolve_due_forecasts(client)
                    self._send_json({"attribution": "Data by CoinGecko API", "resolved_count": len(res), "stats": ledger.summary_stats()})
                    return
                self._send_json({"error": "not_found"}, status=404)
            except ValueError as ve:
                self._send_json({"error": str(ve)}, status=400)
            except LookupError as le:
                self._send_json({"ok": False, "error": str(le)}, status=404)
            except PermissionError as pe:
                self._send_json({"error": str(pe)}, status=403)
            except Exception as exc:   # подробности — владельцу в консоль, а не посетителю
                print(f"error on {parsed.path}: {type(exc).__name__}: {exc}")
                self._send_json({"error": "internal_error"}, status=500)

        def log_message(self, format: str, *args: object) -> None:
            return

    server = ThreadingHTTPServer((host, port), Handler)
    shown = "127.0.0.1" if host in ("0.0.0.0", "::", "") else host
    print(f"LongTail Truth Guard dashboard: http://{shown}:{port}/#key={owner_key} (Data by CoinGecko API)", flush=True)
    print("This link lets you change the ledger. Without the key the page is read-only.", flush=True)
    server.serve_forever()
