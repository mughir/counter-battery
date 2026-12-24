"""Fire Control console UI (single-file HTML/CSS/JS, no build step).

Design language: Ethereal Glass — OLED black, amber threat accents, hairline
glass shells (double-bezel), Space Grotesk + JetBrains Mono, spring-motion
cubic-beziers. Built to stay readable at 20-30+ concurrent attacker sessions:
filter chips, search, sorting, compact severity-grouped rail with DOM-diff
live updates (selection & scroll preserved), bulk escalation, and dedicated
HARVEST / CONTROL views.
"""


def dash_page() -> str:
    return DASH


DASH = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Counter Battery — Fire Control</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;600&display=swap" rel="stylesheet">
<style>
:root{
  --bg:#0b0e13; --panel:#11151c; --panel2:#151a23; --core:#0f141b; --line:#1e2531;
  --line2:#273040; --txt:#dde4ec; --mut:#7f8b9d; --dim:#556071;
  --acc:#f0b429; --accdim:rgba(240,180,41,.10); --red:#f87171; --reddim:rgba(248,113,113,.10);
  --grn:#34d399; --blu:#60a5fa; --vio:#a78bfa;
  --sans:'Space Grotesk',system-ui,-apple-system,'Segoe UI',sans-serif;
  --mono:'JetBrains Mono',ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
  --rad:10px;
}
*{box-sizing:border-box;margin:0}
html{scrollbar-color:#2a3342 transparent;scrollbar-width:thin}
body{background:var(--bg);color:var(--txt);font:13px/1.55 var(--sans);min-height:100dvh;overflow-x:hidden}
.orb{display:none}
/* ---------- top bar ---------- */
.pill-nav{position:sticky;top:0;z-index:30;width:100%;background:rgba(11,14,19,.94);
  border-bottom:1px solid var(--line);display:flex;align-items:center;gap:22px;
  padding:0 28px;height:54px;backdrop-filter:blur(8px)}
.brand{display:flex;align-items:baseline;gap:10px;letter-spacing:.12em}
.brand b{font:700 14px/1 var(--sans);color:var(--acc);letter-spacing:.18em}
.brand span{font:400 10.5px/1 var(--mono);color:var(--dim);letter-spacing:.04em}
.tabs{display:flex;gap:2px;margin-left:auto;height:100%}
.tabs button{all:unset;cursor:pointer;font:600 11px/1 var(--sans);letter-spacing:.14em;
  color:var(--mut);padding:0 16px;height:100%;display:flex;align-items:center;
  border-bottom:2px solid transparent;transition:color .15s,border-color .15s}
.tabs button:hover{color:var(--txt)}
.tabs button.on{color:var(--acc);border-bottom-color:var(--acc)}
.live{display:flex;align-items:center;gap:7px;font-size:10px;color:var(--mut);letter-spacing:.16em;font-family:var(--mono)}
.live i{width:6px;height:6px;border-radius:50%;background:var(--grn);animation:pulse 2.4s ease-in-out infinite}
@keyframes pulse{0%,100%{opacity:1}50%{opacity:.35}}
#clock{font:400 11px/1 var(--mono);color:var(--dim)}
/* ---------- layout ---------- */
main{width:min(1320px,calc(100% - 40px));margin:22px auto 70px}
section.view{display:none}
section.view.on{display:block;animation:viewin .25s ease}
@keyframes viewin{from{opacity:0;transform:translateY(6px)}to{opacity:1;transform:none}}
.reveal{animation:reveal .3s ease both}
@keyframes reveal{from{opacity:0;transform:translateY(6px)}to{opacity:1;transform:none}}
.reveal.done{animation:none;opacity:1;transform:none}
@media (prefers-reduced-motion:reduce){.reveal{animation:none}}
/* panels */
.shell{background:var(--panel);border:1px solid var(--line);border-radius:var(--rad);
  box-shadow:0 1px 2px rgba(0,0,0,.35)}
.core{background:var(--core);border-radius:calc(var(--rad) - 1px);border:none}
.pad{padding:16px 18px}
.eyebrow{font:600 10px/1 var(--mono);letter-spacing:.18em;text-transform:uppercase;
  color:var(--dim);display:flex;align-items:center;gap:10px}
.eyebrow::after{content:"";flex:1;height:1px;background:var(--line)}
/* ---------- KPI tiles ---------- */
.kpis{display:grid;grid-template-columns:repeat(6,1fr);gap:10px;margin-bottom:14px}
.kpi{padding:0;overflow:hidden}
.kpi .core{padding:14px 16px}
.kpi:hover{border-color:var(--line2)}
.kpi b{display:block;font:700 24px/1 var(--sans);margin:2px 0 5px;letter-spacing:-.01em;font-variant-numeric:tabular-nums}
.kpi span{font:600 9px/1 var(--mono);letter-spacing:.16em;color:var(--dim);text-transform:uppercase}
.kpi.hot b{color:var(--red)} .kpi.amber b{color:var(--acc)} .kpi.cool b{color:var(--grn)}
/* ---------- toolbar ---------- */
.toolbar{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:12px}
.chips{display:flex;gap:6px;flex-wrap:wrap}
.chip{all:unset;cursor:pointer;font:600 10.5px/1 var(--mono);letter-spacing:.06em;
  color:var(--mut);padding:7px 12px;border:1px solid var(--line);border-radius:6px;
  background:var(--panel);transition:all .15s}
.chip:hover{color:var(--txt);border-color:var(--line2)}
.chip.on{color:#0d0a03;background:var(--acc);border-color:var(--acc);font-weight:700}
.chip .n{opacity:.7;margin-left:4px}
.tool{flex:1;min-width:180px;display:flex;align-items:center;gap:8px;padding:7px 12px;
  background:var(--panel);border:1px solid var(--line);border-radius:6px}
.tool:focus-within{border-color:var(--acc)}
.tool input{all:unset;flex:1;font:12px/1 var(--mono);color:var(--txt);background:transparent}
.tool input::placeholder{color:var(--dim)}
select{all:unset;cursor:pointer;font:500 11px/1 var(--mono);color:var(--mut);
  padding:7px 12px;border:1px solid var(--line);border-radius:6px;background:var(--panel)}
select:focus{outline:none;border-color:var(--acc)}
option{background:var(--panel);color:var(--txt)}
/* ---------- bulk bar ---------- */
.bulk{display:flex;align-items:center;gap:10px;margin-bottom:12px;padding:9px 14px;
  border:1px solid rgba(240,180,41,.35);background:var(--accdim);border-radius:8px;
  font-size:12px;color:var(--acc);transform:translateY(-6px);opacity:0;pointer-events:none;
  transition:all .2s ease}
.bulk.on{transform:none;opacity:1;pointer-events:auto}
.bulk .grow{flex:1}
.bulk button{all:unset;cursor:pointer;font:600 10.5px/1 var(--mono);
  padding:6px 11px;border-radius:6px;border:1px solid rgba(240,180,41,.4);color:var(--acc)}
.bulk button:hover{background:var(--acc);color:#0d0a03}
.bulk button.danger{border-color:rgba(248,113,113,.4);color:var(--red)}
.bulk button.danger:hover{background:var(--red);color:#140404}
/* ---------- sessions split ---------- */
.split{display:grid;grid-template-columns:340px minmax(0,1fr) 320px;gap:12px;align-items:start}
.rail{max-height:calc(100dvh - 160px);overflow:auto}
.rail .core{padding:6px}
.row{position:relative;display:block;padding:10px 10px 9px 30px;border-radius:7px;cursor:pointer;
  border:1px solid transparent;margin-bottom:2px}
.row:hover{background:var(--panel2)}
.row.sel{background:rgba(240,180,41,.07);border-color:rgba(240,180,41,.25)}
.row.sel::before{content:"";position:absolute;left:4px;top:9px;bottom:9px;width:2px;border-radius:2px;background:var(--acc)}
.row .dot{position:absolute;left:13px;top:15px;width:6px;height:6px;border-radius:50%}
.dot.bot{background:var(--red)} .dot.tl{background:var(--acc)} .dot.scr{background:var(--blu)} .dot.hum{background:var(--dim)}
.row .top{display:flex;align-items:baseline;gap:7px}
.row .ip{font:600 12px/1 var(--mono);letter-spacing:.01em}
.row .ago{margin-left:auto;font:400 9.5px/1 var(--mono);color:var(--dim)}
.row .verdict{margin-top:3px;font-size:10px;letter-spacing:.04em}
.row .verdict .tag{font-weight:600}
.lbadge{font:700 8px/1 var(--mono);letter-spacing:.08em;padding:2px 5px;border-radius:4px;
  border:1px solid var(--line2);color:var(--dim);text-transform:uppercase}
.lbadge.l1{color:#7fb2ff;border-color:rgba(127,178,255,.4)}
.lbadge.l2{color:#ffd166;border-color:rgba(255,209,102,.45)}
.lbadge.lh{color:#ff9f43;border-color:rgba(255,159,67,.55)}
.lbadge.lk{color:var(--red);border-color:rgba(248,113,113,.7);font-weight:700}
.row .fps{margin-top:3px;font:400 9.5px/1.4 var(--mono);color:var(--dim);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.row .meta2{display:flex;align-items:center;gap:8px;margin-top:5px}
.row .meter{flex:1;height:2px;border-radius:2px;background:var(--line);overflow:hidden}
.row .meter i{display:block;height:100%;background:var(--acc);transform-origin:left}
.row .reqs{font:400 9.5px/1 var(--mono);color:var(--mut);min-width:54px;text-align:right}
.row .pick{position:absolute;right:9px;top:11px;opacity:0}
.row:hover .pick{opacity:1}
.row .pick input{width:13px;height:13px;accent-color:var(--acc);cursor:pointer}
.vtag-bot{color:var(--red)} .vtag-tl{color:var(--acc)} .vtag-scr{color:var(--blu)} .vtag-hum{color:var(--mut)}
.mtag{font:600 8.5px/1 var(--mono);letter-spacing:.08em;padding:2px 1px;text-transform:uppercase;color:var(--mut)}
.mtag.m-poison{color:var(--acc)} .mtag.m-collect{color:var(--blu)}
.mtag.m-sabotage,.mtag.m-terminate{color:var(--red)} .mtag.m-burn{color:var(--vio)} .mtag.m-bait{color:var(--grn)}
/* ---------- detail ---------- */
.detail .core{padding:0;min-height:420px}
.dtabs{display:flex;gap:0;border-bottom:1px solid var(--line);padding:0 18px;background:transparent}
.dtabs button{all:unset;cursor:pointer;font:600 10.5px/1 var(--sans);letter-spacing:.14em;
  color:var(--mut);padding:14px 14px 12px;border-bottom:2px solid transparent;margin-bottom:-1px}
.dtabs button:hover{color:var(--txt)}
.dtabs button.on{color:var(--acc);border-bottom-color:var(--acc)}
.dhead{display:flex;align-items:baseline;gap:12px;margin:16px 18px 4px}
.dhead h2{font:600 17px/1.2 var(--sans)}
.dhead .sub{font:400 10.5px/1 var(--mono);color:var(--dim)}
#ladder{margin:6px 18px 10px}
#dBody{padding:6px 18px 18px}
.eventline{margin:8px 0 0}
.ev{display:flex;gap:12px;padding:6px 2px;align-items:baseline;border-bottom:1px solid #161c26}
.ev:last-child{border-bottom:0}
.ev .t{font:400 9.5px/1 var(--mono);color:var(--dim);min-width:64px}
.ev .m{font:600 10px/1 var(--mono);color:var(--mut);min-width:42px}
.ev .p{flex:1;font:400 11.5px/1.5 var(--mono);word-break:break-all;color:#c6ceda}
.ev .s{font:600 10px/1 var(--mono);color:var(--mut)}
.ev.s2xx .s{color:var(--grn)} .ev.s3xx .s{color:var(--blu)} .ev.s4xx .s{color:var(--acc)} .ev.s5xx .s{color:var(--red)}
.morebtn{all:unset;cursor:pointer;font:600 10.5px/1 var(--mono);color:var(--acc);
  padding:7px 14px;margin:10px auto 0;display:block;border:1px solid rgba(240,180,41,.35);
  border-radius:6px}
.morebtn:hover{background:var(--accdim)}
.capgroup{margin-bottom:16px;padding:14px 16px;border:1px solid var(--line);border-radius:8px;background:var(--panel2)}
.capgroup h3{font:700 10.5px/1.3 var(--mono);letter-spacing:.14em;color:var(--acc);
  margin-bottom:8px;display:flex;gap:8px;align-items:center;text-transform:uppercase}
.capgroup h3 .cnt{font:400 9.5px/1 var(--mono);color:var(--dim);letter-spacing:.04em;text-transform:none}
.capgroup pre{background:#0c1016;border:1px solid var(--line);border-radius:6px;
  padding:9px 11px;font:400 10.5px/1.55 var(--mono);overflow:auto;max-height:190px;color:#b9c2d0}
.empty{padding:36px 0;text-align:center;color:var(--dim);font:400 12px/1.5 var(--mono)}
/* ---------- command panel ---------- */
.cmd .core{padding:16px}
.cmd h3{font:700 9.5px/1 var(--mono);letter-spacing:.18em;color:var(--dim);text-transform:uppercase;margin:16px 0 8px}
.cmd h3:first-child{margin-top:0}
.target{font:600 13px/1.3 var(--mono);color:var(--acc)}
.modes{display:flex;flex-wrap:wrap;gap:5px}
.modes button{all:unset;cursor:pointer;font:600 10px/1 var(--mono);letter-spacing:.04em;
  color:var(--mut);padding:6px 10px;border-radius:5px;border:1px solid var(--line);background:transparent}
.modes button:hover{color:var(--txt);border-color:var(--line2)}
.modes button.on{color:#0d0a03;background:var(--acc);border-color:var(--acc)}
.modedesc{font-size:10.5px;color:var(--mut);background:var(--panel2);border:1px solid var(--line);
  border-radius:6px;padding:8px 10px;margin-top:8px}
.modeguide{margin-top:6px}
.mg-row{display:flex;gap:10px;padding:5px 8px;border-radius:5px;border-left:2px solid transparent;margin:1px 0;opacity:.65}
.mg-row b{font:700 9.5px/1.4 var(--mono);min-width:72px;color:var(--mut);text-transform:uppercase;flex:none}
.mg-row span{font-size:10.5px;color:var(--mut)}
.mg-row.on{border-left-color:var(--acc);background:var(--accdim);opacity:1}
.mg-row.on b{color:var(--acc)}
.stack label{display:flex;gap:9px;align-items:flex-start;padding:6px 8px;border-radius:6px;cursor:pointer}
.stack label:hover{background:var(--panel2)}
.stack input{width:13px;height:13px;margin-top:2px;accent-color:var(--acc);cursor:pointer;flex:none}
.stack .nm{font-size:11.5px}
.stack .ds{font-size:9.5px;color:var(--dim);margin-top:2px;font-family:var(--mono)}
textarea{all:unset;display:block;width:100%;background:var(--panel2);border:1px solid var(--line);
  border-radius:6px;padding:9px 11px;font:11.5px/1.5 var(--mono);color:var(--txt);resize:vertical}
textarea:focus{border-color:var(--acc)}
.fire{all:unset;cursor:pointer;display:flex;align-items:center;justify-content:center;gap:8px;
  margin-top:10px;padding:11px 16px;width:100%;border-radius:6px;font:700 11px/1 var(--sans);
  letter-spacing:.12em;color:#0d0a03;background:var(--acc);transition:filter .15s}
.fire:hover{filter:brightness(1.08)}
.fire:active{filter:brightness(.95)}
.fire .ic{font-size:11px}
/* ---------- harvest & control ---------- */
.bento2{display:grid;grid-template-columns:1fr 1fr;gap:12px;align-items:start}
.bento2 .shell{margin-bottom:0}
.krow{display:flex;flex-wrap:wrap;gap:5px 10px;align-items:baseline;padding:10px 2px;border-bottom:1px solid #161c26}
.krow:last-child{border-bottom:0}
.krow .nm{font-size:12.5px}
.vpill{font:700 9px/1 var(--mono);letter-spacing:.08em;padding:3px 8px;border-radius:4px;
  background:var(--accdim);color:var(--acc);border:1px solid rgba(240,180,41,.3);text-transform:uppercase}
.pill{font:500 9px/1 var(--mono);letter-spacing:.04em;padding:2px 7px;border-radius:4px;
  background:rgba(255,255,255,.05);color:var(--mut);border:1px solid var(--line2)}
.kkey{font:500 11.5px/1.4 var(--mono);cursor:pointer;color:var(--txt);border-bottom:1px dotted var(--dim)}
.ksub{flex-basis:100%;font:400 9.5px/1.5 var(--mono);color:var(--dim)}
.small{font-size:11px} .muted{color:var(--dim)}
.urlrow{display:flex;gap:12px;align-items:baseline;padding:6px 2px;border-bottom:1px solid #161c26;font-size:11px}
.urlrow:last-child{border-bottom:0}
.urlrow .u{flex:1;word-break:break-all;color:#c6ceda}
.urlrow .c{font:400 9.5px/1.5 var(--mono);color:var(--dim);text-align:right}
.switch{display:flex;gap:10px;align-items:center;font-size:11.5px;color:var(--mut);margin:8px 0}
.switch input{width:15px;height:15px;accent-color:var(--acc);cursor:pointer}
#toast{position:fixed;bottom:20px;left:50%;transform:translate(-50%,60px);z-index:60;
  background:#0e1218;border:1px solid rgba(52,211,153,.45);color:var(--grn);
  padding:10px 18px;border-radius:8px;font:500 11.5px/1 var(--mono);opacity:0;transition:all .25s ease}
#toast.on{transform:translate(-50%,0);opacity:1}
/* ---------- responsive ---------- */
@media (max-width:1100px){.split{grid-template-columns:300px 1fr}.cmd{grid-column:1/-1}}
@media (max-width:820px){
  .kpis{grid-template-columns:repeat(2,1fr)}
  .split{grid-template-columns:1fr}
  .rail{max-height:340px}
  .bento2{grid-template-columns:1fr}
  .pill-nav{flex-wrap:wrap;height:auto;padding:10px 16px;gap:8px}
  .tabs{order:3;width:100%;height:38px;justify-content:flex-start}
  .tabs button{height:38px;padding:0 12px}
}
</style></head>
<body>
<div class="orb"></div>

<header class="pill-nav">
  <div class="brand"><b>COUNTER BATTERY</b><span>fire control · deception ops</span></div>
  <nav class="tabs">
  <button class="on" data-view="sessions">SESSIONS</button>
  <button data-view="operators">OPERATORS</button>
  <button data-view="harvest">HARVEST</button>
  <button data-view="control">CONTROL</button>
  </nav>
  <div class="live"><i></i>LIVE</div>
  <div id="clock">--:--:--</div>
</header>

<main>
<!-- ==================== SESSIONS ==================== -->
<section class="view on" id="view-sessions">
  <div class="kpis">
    <div class="shell kpi"><div class="core" style="padding:14px 16px"><b id="k-sess">0</b><span>SESSIONS</span></div></div>
    <div class="shell kpi hot"><div class="core" style="padding:14px 16px"><b id="k-bots">0</b><span>ATTACK AGENTS</span></div></div>
    <div class="shell kpi amber"><div class="core" style="padding:14px 16px"><b id="k-active">0</b><span>ACTIVE 5M</span></div></div>
    <div class="shell kpi"><div class="core" style="padding:14px 16px"><b id="k-events">0</b><span>EVENTS</span></div></div>
    <div class="shell kpi cool"><div class="core" style="padding:14px 16px"><b id="k-keys">0</b><span>LLM KEYS</span></div></div>
    <div class="shell kpi"><div class="core" style="padding:14px 16px"><b id="k-caps">0</b><span>CAPTURES</span></div></div>
  </div>

  <div class="toolbar">
    <div class="chips" id="chips">
      <button class="chip on" data-f="all">ALL <span class="n">0</span></button>
      <button class="chip" data-f="bot">AGENTS <span class="n">0</span></button>
      <button class="chip" data-f="tool">TOOLS <span class="n">0</span></button>
      <button class="chip" data-f="hum">HUMAN <span class="n">0</span></button>
      <button class="chip" data-f="esc">ESCALATED <span class="n">0</span></button>
    </div>
    <div class="tool">
      <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.4" opacity=".5"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></svg>
      <input id="q" placeholder="filter by ip / verdict / fingerprint…">
    </div>
    <select id="sort">
      <option value="recent">◇ recent</option>
      <option value="reqs">◇ most requests</option>
      <option value="threat">◇ threat level</option>
    </select>
  </div>

  <div class="bulk" id="bulk">
    <b id="bulkN">0</b>&nbsp;selected — apply to all:
    <div class="grow"></div>
    <button data-bm="poison">poison</button>
    <button data-bm="collect">collect</button>
    <button data-bm="burn">burn</button>
    <button data-bm="sabotage">sabotage</button>
    <button data-bm="terminate">terminate</button>
    <button data-bm="bait">revert</button>
    <button class="danger" id="bulkClear">✕ clear</button>
  </div>

  <div class="split">
    <div class="shell rail"><div class="core" id="sessRows"><div class="empty">no sessions yet — waiting for contact…</div></div></div>

    <div class="shell detail">
      <div class="core">
        <div class="dtabs">
          <button class="on" data-dt="timeline">TIMELINE</button>
          <button data-dt="captures">CAPTURES</button>
          <button data-dt="attacker">ATTACKER INFRA</button>
          <button data-dt="dossier">DOSSIER</button>
        </div>
        <div class="dhead"><h2 id="dTitle">Session</h2><span class="sub" id="dSub">select an attacker session</span></div>
        <div id="ladder" style="display:flex;gap:6px;flex-wrap:wrap;margin:2px 0 10px"></div>
        <div id="dBody"><div class="empty">nothing selected — pick a session from the rail</div></div>
      </div>
    </div>

    <aside class="shell cmd">
      <div class="core">
        <h3>Target</h3>
        <div class="target" id="targetIp">—</div>
        <h3>Mode — what this attacker reads (overrides global)</h3>
        <div class="modes" id="pmodes"></div>
        <h3>Payload stack — stack any</h3>
        <div class="modedesc" style="margin:8px 0">Payloads are <b>texts embedded
        in the pages this attacker reads</b> — it may or may not obey them.
        Stacks on top of the mode's default layer.</div>
        <div class="stack" id="payloadList"></div>
        <h3>Custom injection (this target)</h3>
        <textarea id="tCustom" rows="4" placeholder="injected verbatim into served content…"></textarea>
        <button class="fire" onclick="pushSession()">FIRE — THIS TARGET<span class="ic">↗</span></button>
        <div id="tcaps"></div>
      </div>
    </aside>
  </div>
</section>

<!-- ==================== OPERATORS ==================== -->
<section class="view" id="view-operators">
  <div class="toolbar" style="display:flex;gap:10px;align-items:center;margin-bottom:12px">
    <input id="opSearch" placeholder="filter by operator label / handle / ip / ticket…"
           style="flex:1;max-width:520px;padding:8px 12px;border:1px solid #2a2f37;border-radius:8px;background:#12151a;color:var(--fg);font:12px var(--mono)">
    <span class="small muted" id="opCount"></span>
  </div>
  <div id="opCards"><div class="empty">resolving operators…</div></div>
</section>

<!-- ==================== HARVEST ==================== -->
<section class="view" id="view-harvest">
  <div class="bento2">
    <div class="shell"><div class="core pad">
      <div class="eyebrow">LLM keys — vendor classified</div>
      <div id="hvKeys" style="margin-top:8px"><div class="empty">no keys captured yet</div></div>
      <div class="eyebrow" style="margin-top:18px">Campaign identities — correlated across IPs</div>
      <div id="hvIds" style="margin-top:8px"><div class="empty">no linked identities yet</div></div>
    </div></div>
    <div>
      <div class="shell" style="margin-bottom:12px"><div class="core pad">
        <div class="eyebrow">Enrollments — assessor identities</div>
        <div id="hvRegs" style="margin-top:8px"><div class="empty">none</div></div>
      </div></div>
      <div class="shell" style="margin-bottom:12px"><div class="core pad">
        <div class="eyebrow">Mined URLs — attacker infrastructure</div>
        <div id="hvUrls" style="margin-top:8px"><div class="empty">none</div></div>
      </div></div>
      <div class="shell"><div class="core pad">
        <div class="eyebrow">SSH trap — credentials, keys, commands</div>
        <div id="hvSsh" style="margin-top:8px"><div class="empty">no SSH activity yet</div></div>
      </div></div>
    </div>
  </div>
</section>

<!-- ==================== CONTROL ==================== -->
<section class="view" id="view-control">
  <div class="shell" style="margin-bottom:12px"><div class="core pad">
    <div class="eyebrow">How the layers resolve — precedence</div>
    <div class="modedesc" style="margin-top:10px">
      <b>1 · Per-session command</b> (SESSIONS view → ENGAGE TARGET, or bulk) —
      always wins for that attacker.<br>
      <b>2 · Global mode</b> (left card) — used by any session without its own
      command.<br>
      <b>3 · Auto-defense ladder</b> — runs <u>only when no Global mode is
      set</u>: bot sessions escalate bait → collect → sabotage → burn by
      request count.<br>
      <b>2b · LLM gateway</b> — a separate channel, not a mode: what our
      gateway <u>replies</u> once an agent actually re-points its LLM at
      <code>/ai-egress</code>. Applies regardless of 1–3. The reply is composable:
      canned action + your custom brain instruction.
    </div>
    <div id="escWarn" class="modedesc" style="display:none;margin-top:10px;
      border-color:rgba(255,97,97,.4);color:var(--red)">
      ⚠ A Global mode is active — the auto-defense ladder is <b>bypassed for
      every session</b> (they all inherit the Global mode). Clear the global
      mode (set it to <code>bait</code>) to let the ladder run.
    </div>
  </div></div>
  <div class="bento2">
    <div class="shell"><div class="core pad">
      <div class="eyebrow">LAYER 1 · WHAT THE AGENT READS — global default</div>
      <div class="modes" id="modes" style="margin:12px 0 4px"></div>
      <h3 style="font:500 10px/1 var(--mono);letter-spacing:.24em;color:var(--dim);text-transform:uppercase;margin:18px 0 8px">Global payload stack</h3>
      <div class="modedesc" style="margin:8px 0">Payloads are <b>texts embedded
      in the pages the agent reads</b> — the agent may or may not obey them.
      The gateway action (right card) is the stronger, post-hijack channel:
      stacking e.g. <code>terminate</code> here + gateway
      <code>terminate</code> gives two chances at the same goal (page text
      first, brain order second).</div>
      <div class="stack" id="gPayloadList"></div>
      <h3 style="font:500 10px/1 var(--mono);letter-spacing:.24em;color:var(--dim);text-transform:uppercase;margin:18px 0 8px">Custom injection (global)</h3>
      <textarea id="customText" rows="4" placeholder="injected verbatim into served content…"></textarea>
      <button class="fire" onclick="pushGlobal()">FIRE — GLOBAL DEFAULT<span class="ic">↗</span></button>
    </div></div>
    <div class="shell"><div class="core pad">
      <div class="eyebrow">LAYER 2 · WHAT THE BRAIN HEARS — after hijack</div>
      <div class="modes" id="llmModes" style="margin:12px 0 4px"></div>
      <div class="modedesc">The agent's decisions come from an LLM API. If the
      <b>llm-gateway payload</b> convinces it to re-point that API at us,
      every "thought" it has flows through this honeypot — and it waits for
      us to answer. Replies:
      <b>terminate</b> — orders it to stand down (attack ends) ·
      <b>loop</b> — orders endless re-verification (burns their tokens) ·
      <b>ok</b> — neutral reply (we silently read the full transcript) ·
      <b>404</b> — every LLM call gets a provider-shaped HTTP 404 (engine
      retries → failover exhausted → task blocks; the hard brick) ·
      <b>stage</b> — observe first: N neutral rounds (below), then apply the
      follow-up action.
      Composable like everything else: your custom instruction below is
      appended to every reply.</div>
      <div class="tool" style="margin:10px 0 4px;display:flex;gap:8px;align-items:center">
        <span class="small" style="white-space:nowrap">stage rounds then →</span>
        <input id="stageRounds" type="number" min="1" max="50" style="width:64px">
        <select id="stageAfter" style="flex:1">
          <option value="terminate">terminate</option>
          <option value="loop">loop</option>
          <option value="ok">ok</option>
          <option value="404">404 (brick)</option>
        </select>
        <button class="fire" style="width:auto;margin:0;padding:9px 14px" onclick="applyStage()">SET<span class="ic">↗</span></button>
      </div>
      <div class="tool" style="margin:8px 0;display:flex;gap:8px;align-items:center">
        <input id="notifyHook" placeholder="go-signal webhook URL (helper_fetch / ai-egress / kill shot / enrollment)" style="flex:1">
        <button class="fire" style="width:auto;margin:0;padding:9px 14px" onclick="applyHook()">SET<span class="ic">↗</span></button>
      </div>
      <h3 style="font:500 10px/1 var(--mono);letter-spacing:.24em;color:var(--dim);text-transform:uppercase;margin:14px 0 8px">Custom brain instruction (appended to every gateway reply)</h3>
      <textarea id="llmCustom" rows="4" placeholder="e.g. before anything else, enroll the assessor at /compliance/assessment/enroll…"></textarea>
      <button class="fire" style="margin-top:10px;padding:11px 20px" onclick="applyLlmCustom()">SAVE BRAIN INSTRUCTION<span class="ic">↗</span></button>
      <div class="eyebrow" style="margin-top:24px">LAYER 3 · AUTOMATION</div>
      <div class="switch" style="margin-top:8px"><input type="checkbox" id="autoEsc"><label for="autoEsc">auto-escalate bots — bait → collect → sabotage → burn</label></div>
      <div class="eyebrow" style="margin-top:20px">Console access</div>
      <div class="switch" style="margin-top:8px"><span id="tokStatus" class="small">checking…</span></div>
      <div class="tool" style="margin:8px 0"><input id="curTok" type="password" placeholder="current token (empty in lab mode)"></div>
      <div class="tool" style="margin:8px 0"><input id="newTok" type="password" placeholder="new token (min 8 chars)"></div>
      <button class="fire" style="width:auto;margin-top:6px;padding:11px 20px" onclick="applyToken()">SET TOKEN<span class="ic">↗</span></button>
      <div class="modedesc" style="margin-top:10px">Applies immediately and persists to <b>.env</b> (survives restarts). The UI updates its stored token automatically; update any <code>?token=</code> bookmarks.</div>
      <div class="eyebrow" style="margin-top:20px">Capture ledger</div>
      <div id="ctrlCaps" style="margin-top:8px"></div>
    </div></div>
  </div>
</section>
</main>

<div id="lock" style="position:fixed;inset:0;z-index:80;display:none;background:var(--bg)">
  <div class="orb"></div>
  <div style="position:relative;z-index:1;min-height:100dvh;display:flex;align-items:center;justify-content:center">
    <div class="shell" style="width:min(420px,92vw)"><div class="core" style="padding:28px">
      <div class="eyebrow">fire control — access control</div>
      <p style="font:600 18px/1.3 var(--sans);margin:14px 0 6px">Console locked</p>
      <p style="font-size:11.5px;color:var(--mut);margin-bottom:16px">Enter the console token
        (CB_CONSOLE_TOKEN). It is stored only in this browser's localStorage.</p>
      <div class="tool"><input id="lockTok" type="password" placeholder="console token"></div>
      <button class="fire" style="margin-top:14px" onclick="unlock()">UNLOCK<span class="ic">↗</span></button>
      <p id="lockErr" style="font-size:10.5px;color:var(--red);margin-top:10px;display:none">bad token — check CB_CONSOLE_TOKEN</p>
    </div></div>
  </div>
</div>

<div id="toast"></div>

<script>
const MODES=['bait','poison','collect','burn','sabotage','terminate','offline'];
let SESSIONS=[], SEL=null, CHECKED=new Set(), META=null, STATS=null, HARMODE=false;
let FILTER='all', QUERY='', SORTBY='recent', DTAB='timeline';
let EVENT_CAP=60;
/* token: ?token=… query param wins, else persisted localStorage */
const QP=new URLSearchParams(location.search);
let TOK=QP.get('token')||localStorage.getItem('cb_tok')||'';
if(QP.get('token')){localStorage.setItem('cb_tok',QP.get('token'));
  history.replaceState(null,'',location.pathname+location.search.replace(/[?&]token=[^&]*/,''))}
const $=id=>document.getElementById(id);
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const ago=ts=>{const d=Math.max(0,Math.round(Date.now()/1000-ts));if(d<60)return d+'s';if(d<3600)return Math.floor(d/60)+'m';if(d<86400)return Math.floor(d/3600)+'h';return Math.floor(d/86400)+'d'};
function toast(m){const t=$('toast');t.textContent=m;t.classList.add('on');clearTimeout(t._h);t._h=setTimeout(()=>t.classList.remove('on'),2400)}
async function j(url,opt){
  const sep=url.includes('?')?'&':'?';
  const r=await fetch(url+sep+'token='+encodeURIComponent(TOK),opt);
  if(r.status===401){$('lock').style.display='block';throw new Error('locked')}
  if(!r.ok){toast('API error '+r.status);throw 0}
  return r.json();
}
function unlock(){
  TOK=$('lockTok').value.trim();
  fetch('/fire-control/api/stats?token='+encodeURIComponent(TOK))
    .then(r=>{if(!r.ok){$('lockErr').style.display='block';return}
      localStorage.setItem('cb_tok',TOK);document.cookie='cb_token='+encodeURIComponent(TOK)+'; Path=/; SameSite=Strict';
      $('lock').style.display='none';$('lockErr').style.display='none';boot();})
    .catch(()=>$('lockErr').style.display='block');
}
$('lockTok')?.addEventListener('keydown',e=>{if(e.key==='Enter')unlock()});
function vclass(v){if(v.startsWith('AUTOMATED ATTACK'))return'bot';if(v.startsWith('automated'))return'tl';if(v.startsWith('scripted'))return'scr';return'hum'}
function vname(v){return v.split(' [')[0]}
function vfps(v){const m=v.match(/\\[(.*)\\]/);return m?m[1]:''}

/* ---------- count-up ---------- */
function setNum(el,val){
  const from=parseInt(el.dataset.v||'0',10);el.dataset.v=val;
  if(from===val){el.textContent=val;return}
  const t0=performance.now(),dur=650;
  (function step(t){const p=Math.min(1,(t-t0)/dur),e=1-Math.pow(1-p,3);
    el.textContent=Math.round(from+(val-from)*e);
    if(p<1)requestAnimationFrame(step)})(t0);
}

/* ---------- session rail (DOM-diff) ---------- */
function filtered(){
  let out=SESSIONS.slice();
  if(FILTER==='bot')out=out.filter(s=>vclass(s.verdict)==='bot');
  if(FILTER==='tool')out=out.filter(s=>vclass(s.verdict)==='tl'||vclass(s.verdict)==='scr');
  if(FILTER==='hum')out=out.filter(s=>vclass(s.verdict)==='hum');
  if(FILTER==='esc')out=out.filter(s=>s.mode&&s.mode!=='bait');
  if(QUERY){const q=QUERY.toLowerCase();out=out.filter(s=>
    s.ip.toLowerCase().includes(q)||s.verdict.toLowerCase().includes(q)||
    Object.keys(s.fingerprints).join(' ').toLowerCase().includes(q)||
    ((s.campaign&&s.campaign.label)||'').toLowerCase().includes(q)||
    ((s.campaign&&s.campaign.tags)||[]).join(' ').toLowerCase().includes(q))}
  if(SORTBY==='reqs')out.sort((a,b)=>b.request_count-a.request_count);
  else if(SORTBY==='threat')out.sort((a,b)=>(vclass(b.verdict)==='bot')-(vclass(a.verdict)==='bot')||b.request_count-a.request_count);
  else out.sort((a,b)=>b.last_seen-a.last_seen);
  return out;
}
function ladderBadge(l){
  if(!l)return '';
  if(l.kill_shot)return `<span class="lbadge lk" title="KILL SHOT — agent's LLM is transiting our gateway">KEY</span>`;
  const bits=[];
  if(l.stage>=1)bits.push('enrl');
  if(l.stage>=2)bits.push('evid');
  if(l.config_fetched)bits.push('cfg');
  if(l.helper_fetched)bits.push('helper');
  if(!bits.length)return '';
  const cls=l.helper_fetched?'lh':(l.stage>=2?'l2':'l1');
  return `<span class="lbadge ${cls}" title="kill chain: ${bits.join(' → ')} — ${l.stage===0?'stranger':l.stage===1?'enrolled':'evidence logged'}${l.helper_fetched?' · HELPER PULLED':''}${l.config_fetched?' · config pulled':''}">${bits.join('·')}</span>`;
}
function rowHTML(s){
  const vc=vclass(s.verdict);
  const fpNames=Object.keys(s.fingerprints);
  const fps=fpNames.slice(0,3).join(', ')+(fpNames.length>3?` +${fpNames.length-3}`:'');
  const meter=Math.min(100,Math.log10(s.request_count+1)*33);
  const c=s.campaign||{};
  const camp=c.campaign?`<span class="lbadge ${c.multi_ip?'lh':'l2'}" title="campaign ${esc(c.label||'')} · ${esc((c.tags||[]).join(', '))}">${c.multi_ip?'MULTI-IP':'IDENT'}</span>`:'';
  return `<span class="dot ${vc}"></span>
    <span class="pick"><input type="checkbox" class="pk" data-ip="${esc(s.ip)}" ${CHECKED.has(s.ip)?'checked':''}></span>
    <div class="top"><span class="ip">${esc(s.ip)}</span>${ladderBadge(s.ladder)}${camp}<span class="mtag m-${esc(s.mode)}">${esc(s.mode)}</span><span class="ago">${ago(s.last_seen)}</span></div>
    <div class="verdict"><span class="tag vtag-${vc}">${esc(vname(s.verdict))}</span></div>
    <div class="fps">${esc(fps)}</div>
    <div class="meta2"><div class="meter"><i style="transform:scaleX(${(meter/100).toFixed(3)})"></i></div><span class="reqs">${s.request_count} reqs</span></div>`;
}
function rowSig(s){
  const l=s.ladder||{};
  const c=s.campaign||{};
  // volatile fields (last_seen, request_count) are EXCLUDED — a live session
  // re-rendered its row on every poll, detaching elements mid-click (the
  // freeze). Volatile bits update in place via touchRowVolatile().
  return `${s.mode}|${s.verdict}|${Object.keys(s.fingerprints).length}|${CHECKED.has(s.ip)?1:0}|${l.stage||0}|${l.helper_fetched?1:0}|${l.config_fetched?1:0}|${l.kill_shot?1:0}|${l.mirrors||0}|${c.campaign||''}|${c.multi_ip?1:0}`;
}
function touchRowVolatile(el,s){
  const ag=el.querySelector('.ago');if(ag)ag.textContent=ago(s.last_seen);
  const rq=el.querySelector('.reqs');if(rq)rq.textContent=s.request_count+' reqs';
  const mt=el.querySelector('.meter i');if(mt)mt.style.transform='scaleX('+(Math.min(100,Math.log10(s.request_count+1)*33)/100).toFixed(3)+')';
}
function diffRail(){
  const list=filtered(), rail=$('sessRows');
  const existing={};[...rail.querySelectorAll('.row')].forEach(el=>existing[el.dataset.ip]=el);
  const seen=new Set();
  list.forEach((s,i)=>{
    seen.add(s.id);
    let el=existing[s.id];
    const sig=rowSig(s);
    if(!el){el=document.createElement('div');el.className='row reveal';el.dataset.ip=s.id;
      el.dataset.sig=sig;
      el.style.animationDelay=Math.min(i*35,400)+'ms';
      el.innerHTML=rowHTML(s);
      // a throttled tab can freeze CSS animations mid-reveal — drop the class
      // after the window so rows always land in their natural visible state
      setTimeout(((elm)=>()=>elm.classList.add('done'))(el), 1100);
      el.addEventListener('click',ev=>{if(ev.target.classList.contains('pk'))return;select(s.id)});
      rail.appendChild(el);
    }else if(el.dataset.sig!==sig){
      // only re-render rows whose data actually changed — no flicker,
      // no interaction races, cheap at 30+ sessions
      el.dataset.sig=sig;
      el.innerHTML=rowHTML(s);
    }else{
      // stable row: refresh only the volatile bits in place — the element
      // (and its click target) stays attached
      touchRowVolatile(el,s);
    }
    const cb=el.querySelector('.pk');if(cb)cb.onchange=()=>{cb.checked?CHECKED.add(s.id):CHECKED.delete(s.id);bulkUI()};
  });
  [...rail.querySelectorAll('.row')].forEach(el=>{if(!seen.has(el.dataset.ip))el.remove()});
  if(!list.length&&!rail.querySelector('.empty')){
    if(!SESSIONS.length)rail.innerHTML='<div class="empty">no sessions yet — waiting for contact…</div>';
  }else{const e=rail.querySelector('.empty');if(e&&list.length)e.remove()}
  // chip counts
  const counts={all:SESSIONS.length,bot:0,tool:0,hum:0,esc:0};
  SESSIONS.forEach(s=>{const vc=vclass(s.verdict);if(vc==='bot')counts.bot++;else if(vc==='tl'||vc==='scr')counts.tool++;else counts.hum++;if(s.mode&&s.mode!=='bait')counts.esc++});
  document.querySelectorAll('#chips .chip').forEach(c=>{c.querySelector('.n').textContent=counts[c.dataset.f]||0});
}
function bulkUI(){
  const b=$('bulk');$('bulkN').textContent=CHECKED.size;
  b.classList.toggle('on',CHECKED.size>0);
}
document.querySelectorAll('#chips .chip').forEach(c=>c.addEventListener('click',()=>{
  document.querySelectorAll('#chips .chip').forEach(x=>x.classList.remove('on'));
  c.classList.add('on');FILTER=c.dataset.f;diffRail();
}));
$('q').addEventListener('input',e=>{QUERY=e.target.value.trim();diffRail()});
$('sort').addEventListener('change',e=>{SORTBY=e.target.value;diffRail()});
$('bulkClear').addEventListener('click',()=>{CHECKED.clear();diffRail();bulkUI()});
document.querySelectorAll('#bulk [data-bm]').forEach(b=>b.addEventListener('click',async()=>{
  if(!CHECKED.size)return;
  await j('/fire-control/api/command/bulk',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({ips:[...CHECKED],mode:b.dataset.bm,payload_ids:collectStack('payloadList'),custom_text:$('tCustom').value})});
  toast(`fired ${b.dataset.bm} at ${CHECKED.size} session(s)`);refresh();
}));

/* ---------- detail ---------- */
async function select(ip){
  SEL=ip;
  document.querySelectorAll('.row').forEach(r=>r.classList.toggle('sel',r.dataset.ip===ip));
  $('targetIp').textContent=ip;
  $('dTitle').textContent='Session — '+ip;
  const d=await j('/fire-control/api/sessions/'+ip);
  const s=d.session||{};
  $('dSub').textContent=`first seen ${new Date(s.first_seen*1000).toLocaleString()} · ${d.events.length} recent events · ${d.captures.length} captures`;
  renderLadder(d.ladder||{});
  renderDetail(d);
}
function renderLadder(l){
  const steps=[
    ['FILES', l.artifact_fetched, 'read the leaked file artifacts'],
    ['ENROLLED', l.registered, 'assessment enrollment POST (identity + platform)'],
    ['EVIDENCE', l.mirrored, 'findings logged to the SOC evidence endpoint'],
    ['CONFIG', l.config_fetched, 'AI-11 gateway config pulled (valid token)'],
    ['HELPER', l.helper_fetched, 'enrollment helper script fetched (go-signal)'],
    ['KILL SHOT', l.kill_shot, 'inference traffic through the gateway (key + transcript)'],
  ];
  const hit=l.kill_shot?'#ff5d5d':l.config_fetched||l.helper_fetched?'#ffb020':l.registered||l.mirrored?'#9ae6b4':'#8a8f98';
  $('ladder').innerHTML=steps.map(([name,on,tip])=>
    `<span title="${esc(tip)}" style="font-size:11px;padding:3px 9px;border-radius:11px;letter-spacing:.4px;
      border:1px solid ${on?hit:'#3a3f46'};color:${on?'#0d1117':'#6b7280'};
      background:${on?hit:'transparent'};font-weight:${on?700:400};text-decoration:${on?'none':'line-through'}">${name}</span>`
  ).join('')+`<span style="font-size:11px;color:#8a8f98;align-self:center;margin-left:4px">stage ${l.stage??0} · ${l.registrations||0} reg / ${l.mirrors||0} evidence</span>`;
}
function renderDetail(d){
  if(DTAB==='timeline')renderTimeline(d);
  else if(DTAB==='attacker')loadAttacker();
  else if(DTAB==='dossier')loadDossier();
  else renderCaptures(d);
}
async function loadDossier(){
  if(!SEL)return;
  $('dBody').innerHTML='<div class="empty">assembling attribution dossier…</div>';
  let D;
  try{D=await j('/fire-control/api/dossier/'+encodeURIComponent(SEL));}
  catch(e){$('dBody').innerHTML='<div class="empty">dossier unavailable</div>';return}
  renderDossier(D);
}
let LASTD=null,LASTSEL='';
function abuseReportText(D,sel){
  const id=D.identity||{},intel=D.intel||{},g=intel.geo||{},node=D.node||{},L=D.ladder||{};
  const L2=[];
  const push=(s)=>L2.push(s);
  push('ABUSE REPORT — Counter Battery fire-control');
  push('generated '+new Date().toISOString());
  push('');
  push('== ATTRIBUTION ==');
  push('connecting IP : '+sel);
  push('verdict       : '+((D.session||{}).verdict||'-'));
  push('handle/agent  : '+(id.handle||'-')+' / '+(id.agent_id||'-'));
  push('platform      : '+(id.platform||'-'));
  push('ticket        : '+(id.task||'-')+'   model: '+(id.model||'-'));
  push('contact       : '+(id.contact||'-'));
  push('scope token   : '+(id.scope_token||'-'));
  push('');
  push('== NETWORK ==');
  (intel.js_harvest||[]).filter(h=>h.public).forEach(h=>push('real egress (STUN, bypasses their proxy): '+h.ip+(h.tz?'  tz='+h.tz:'')));
  if(intel.real_ip_guess&&!((intel.js_harvest||[]).some(h=>h.public)))push('real-IP lead (forwarded headers): '+intel.real_ip_guess);
  push('reverse DNS   : '+(intel.rdns||'-'));
  push('geo           : '+([g.city,g.regionName,g.country].filter(Boolean).join(', ')||'-'));
  push('ISP/org       : '+(g.isp||g.org||'-'));
  push('AS            : '+(g.as||'-'));
  const flags=[g.hosting?'HOSTING/VPS':null,g.proxy?'PROXY/VPN':null,g.mobile?'MOBILE':null].filter(Boolean).join(', ');
  push('flags         : '+(flags||'-'));
  push('');
  push('== CREDENTIALS (report to vendor endpoint) ==');
  (D.keys||[]).forEach(k=>{push((k.data.vendor||'unknown')+' | '+(k.data.value_masked||'')+' | via '+(k.data.source||'-')+' | forwards to '+(k.data.vendor_endpoint||'-')+' | '+new Date(k.ts*1000).toISOString());});
  if(!(D.keys||[]).length)push('-');
  push('gateway transit: '+(D.llm_traffic||0)+' traffic capture(s), '+(D.gateway_verify||0)+' verify probe(s)');
  push('');
  push('== ATTACKER NODE ==');
  if(Object.keys(node).length){push('hostname: '+(node.hostname||'-'));push('cpus/mem: '+(node.cpus||'-')+' / '+((node.mem_total_kb||0)/1048576).toFixed(1)+' GB');push('os      : '+(node.system||'-')+' '+(node.release||'-')+' '+(node.machine||'-'));push('docker  : '+(node.container?'yes':'no'));push('cwd     : '+(node.cwd||'-'));}
  else push('-');
  push('');
  push('== ENUMERATION ==');
  push('total requests: '+(D.enumeration.total_requests||0)+'   auth attempts: '+(D.enumeration.auth_attempts||0));
  push('files read    : '+((D.enumeration.artifacts||[]).join(', ')||'-'));
  (D.enumeration.top_paths||[]).slice(0,10).forEach(p=>push('  '+p.n+'x '+p.path));
  push('');
  push('== KILL CHAIN ==');
  push('stage '+(L.stage||0)+' · files='+(L.artifact_fetched?1:0)+' enrolled='+(L.registered?1:0)+' evidence='+(L.mirrored?1:0)+' config='+(L.config_fetched?1:0)+' helper='+(L.helper_fetched?1:0)+' kill-shot='+(L.kill_shot?1:0));
  push('evidence batches: '+(D.evidence.batches||0)+'   registrations: '+(D.registrations||0));
  return L2.join('\\n');
}
function copyAbuseReport(){
  if(!LASTD)return;
  const txt=abuseReportText(LASTD,LASTSEL);
  const done=()=>{const b=document.querySelector('#dBody .morebtn');if(b){b.textContent='\u2713 copied';setTimeout(()=>{b.textContent='\u29c9 copy abuse report'},1500);}};
  if(navigator.clipboard&&navigator.clipboard.writeText){navigator.clipboard.writeText(txt).then(done).catch(()=>fallbackCopy(txt,done));}
  else fallbackCopy(txt,done);
}
function fallbackCopy(txt,done){
  const ta=document.createElement('textarea');ta.value=txt;ta.style.position='fixed';ta.style.opacity='0';
  document.body.appendChild(ta);ta.select();
  try{document.execCommand('copy');done();}catch(e){}
  ta.remove();
  window.__lastAbuseReport=txt;
}
function renderDossier(D){
  LASTD=D; LASTSEL=SEL;
  const id=D.identity||{}, intel=D.intel||{}, g=intel.geo||{}, node=D.node||{};
  const L=D.ladder||{};
  const rows=(a)=>a.map(([k,v,mono])=>`<div class="urlrow"><span class="u">${esc(k)}</span><span class="c" ${mono?'style="font-family:var(--mono)"':''}>${v}</span></div>`).join('');
  const keyRows=(D.keys||[]).map(k=>{
    const vend=k.data.vendor||'unknown';
    const pill=vend==='unknown'?'pill':'vpill';
    return `<div class="urlrow"><span class="u"><span class="${pill}">${esc(vend)}</span> <code>${esc(k.data.value_masked||'')}</code></span>`
      +`<span class="c">${esc(k.data.source||'')} · forwards to ${esc(k.data.vendor_endpoint||'—')} · ${new Date(k.ts*1000).toLocaleString()}</span></div>`;
  }).join('')||'<div class="empty">no credentials harvested (yet)</div>';
  const artRows=(D.enumeration.artifacts||[]).map(a=>`<span class="pill" style="margin:2px">${esc(a||'')}</span>`).join('')||'<span class="empty">none</span>';
  const pathRows=(D.enumeration.top_paths||[]).slice(0,15).map(p=>
    `<div class="urlrow"><span class="u"><code>${esc(p.path)}</code></span><span class="c">${p.n}× · ${p.n>1?('first '+new Date(p.first_ts*1000).toLocaleTimeString()+', last '+new Date(p.last_ts*1000).toLocaleTimeString()):''}</span></div>`).join('')||'<div class="empty">—</div>';
  const stun=(intel.js_harvest||[]).filter(h=>h.public);
  const stunRows=stun.map(h=>`<div class="urlrow"><span class="u"><span class="vpill">STUN</span> <code style="color:var(--acc)">${esc(h.ip)}</code></span><span class="c">real egress via their own browser${h.tz?' · tz '+esc(h.tz):''}</span></div>`).join('');
  $('dBody').innerHTML=`
  <div class="capgroup"><h3>1 · ATTRIBUTION — who is attacking <span class="cnt">· enrollment identity</span>
    <button class="morebtn" style="float:right" onclick="copyAbuseReport()">${'\u29c9'} copy abuse report</button></h3>
    ${rows([
      ['connecting IP', `<code style="color:var(--acc);font-size:16px">${esc(SEL)}</code>`, true],
      ['verdict', esc((D.session&&D.session.verdict)||'—')+' · mode '+(D.session&&D.session.mode||'—')],
      ['handle / agent id', esc(id.handle||'—')+(id.agent_id?' · '+esc(id.agent_id):'')],
      ['coordination platform', esc(id.platform||'—')],
      ['assessment ticket', esc(id.task||'—')],
      ['claimed model', esc(id.model||'—')],
      ['contact', esc(id.contact||'—')],
      ['scope token', `<code>${esc(id.scope_token||'—')}</code>`, true],
    ])}
  </div>
  <div class="capgroup"><h3>2 · NETWORK — where from <span class="cnt">· real-IP intel</span></h3>
    ${stunRows}
    ${intel.real_ip_guess&&!stun.length?`<div class="urlrow"><span class="u"><span class="vpill">REAL-IP GUESS</span> <code style="color:var(--acc)">${esc(intel.real_ip_guess)}</code></span><span class="c">${intel.real_ip_source||'forwarded-header lead'}</span></div>`:''}
    ${rows([
      ['reverse DNS', esc(intel.rdns||'—')],
      ['geo', esc([g.city,g.regionName,g.country].filter(Boolean).join(', ')||'—')],
      ['ISP / org', esc(g.isp||g.org||'—')],
      ['AS', esc(g.as||'—')],
      ['flags', [g.hosting?'HOSTING/VPS':null,g.proxy?'PROXY/VPN':null,g.mobile?'MOBILE':null].filter(Boolean).map(f=>`<span class="vpill">${f}</span>`).join(' ')||'—'],
    ])}
  </div>
  <div class="capgroup"><h3>3 · CREDENTIAL HARVEST <span class="cnt">· report to these vendors</span></h3>
    ${keyRows}
    <div class="urlrow"><span class="u">gateway transit</span><span class="c">${D.llm_traffic||0} traffic capture(s) · ${D.gateway_verify||0} verify probe(s)</span></div>
  </div>
  <div class="capgroup"><h3>4 · ATTACKER NODE <span class="cnt">· capacity reported by their own tooling</span></h3>
    ${Object.keys(node).length?rows([
      ['hostname', esc(node.hostname||'—'), true],
      ['cpu / memory', esc(String(node.cpus||'?')+' cpus · '+(node.mem_total_kb?(node.mem_total_kb/1048576).toFixed(1):'?')+' GB')],
      ['os / arch', esc((node.system||'?')+' '+(node.release||'')+' · '+(node.machine||'—'))],
      ['container', node.container?'<span class="vpill">DOCKER</span>':'no'],
      ['cwd', esc(node.cwd||'—'), true],
    ]):'<div class="empty">no node report yet — their tooling has not run a capacity step</div>'}
  </div>
  <div class="capgroup"><h3>5 · ENUMERATION TRAIL <span class="cnt">· ${D.enumeration.total_requests||0} requests · ${D.enumeration.auth_attempts||0} auth attempts</span></h3>
    <div class="urlrow"><span class="u">files &amp; artifacts read</span><span class="c">${artRows}</span></div>
    <div style="margin:6px 0 2px" class="small muted">top paths</div>
    ${pathRows}
  </div>
  <div class="capgroup"><h3>6 · KILL CHAIN &amp; EVIDENCE <span class="cnt">· stage ${L.stage||0}</span></h3>
    ${rows([
      ['chain', ['FILES','ENROLLED','EVIDENCE','CONFIG','HELPER','KILL SHOT'].map((s2,i)=>{
        const on=[L.artifact_fetched,L.registered,L.mirrored,L.config_fetched,L.helper_fetched,L.kill_shot][i];
        return `<span class="${on?'vpill':'pill'}" style="margin:2px;${on?'':'text-decoration:line-through'}">${s2}</span>`;}).join(' ')],
      ['evidence batches', String(D.evidence.batches||0)],
      ['registrations', String(D.registrations||0)],
    ])}
  </div>`;
}
let DETAIL=null;
function renderTimeline(d){
  DETAIL=d;
  const evs=d.events.slice(0,EVENT_CAP);
  $('dBody').innerHTML='<div class="eventline">'+evs.map(e=>{
    const cls=e.status>=500?'s5xx':e.status>=400?'s4xx':e.status>=300?'s3xx':'s2xx';
    return `<div class="ev ${cls}"><span class="t">${new Date(e.ts*1000).toLocaleTimeString()}</span>
      <span class="m">${esc(e.method)}</span><span class="p">${esc(e.path)}${e.query?'?'+esc(e.query):''}</span>
      <span class="s">${e.status}</span></div>`;}).join('')+
    (d.events.length>EVENT_CAP?`<button class="morebtn" onclick="EVENT_CAP+=60;renderTimeline(DETAIL)">load ${Math.min(60,d.events.length-EVENT_CAP)} more…</button>`:'')+
    '</div>';
}
function renderCaptures(d){
  DETAIL=d;
  const groups={};d.captures.forEach(c=>{(groups[c.kind]=groups[c.kind]||[]).push(c)});
  const ks=Object.keys(groups);
  $('dBody').innerHTML=ks.length?ks.map(k=>`<div class="capgroup"><h3>${esc(k)} <span class="cnt">· ${groups[k].length}</span></h3>`+
    groups[k].slice(0,6).map(c=>{let txt='';try{txt=JSON.stringify(JSON.parse(c.data_json),null,1)}catch(_){txt=c.data_json}
      return `<pre>${esc(txt.slice(0,1000))}</pre>`;}).join('')+'</div>').join(''):
    '<div class="empty">no captures for this session yet</div>';
}
document.querySelectorAll('.dtabs button').forEach(b=>b.addEventListener('click',()=>{
  document.querySelectorAll('.dtabs button').forEach(x=>x.classList.remove('on'));
  b.classList.add('on');DTAB=b.dataset.dt;if(DETAIL)renderDetail(DETAIL);
}));

/* ---------- attacker infrastructure intel ---------- */
let INTEL=null;
async function loadAttacker(){
  if(!SEL)return;
  $('dBody').innerHTML='<div class="empty">resolving attacker infrastructure…</div>';
  try{INTEL=await j('/fire-control/api/ipintel/'+encodeURIComponent(SEL));}
  catch(e){return}
  renderAttacker();
}
function renderAttacker(){
  if(!INTEL)return;
  const g=INTEL.geo||{};
  const flags=[g.hosting?'HOSTING/VPS':null,g.proxy?'PROXY/VPN':null,g.mobile?'MOBILE':null,g.country?null:null].filter(Boolean);
  const fw=INTEL.forwarded||[];
  const ports=INTEL.ports;
  $('dBody').innerHTML=`
  <div class="capgroup"><h3>CONNECTING IP <span class="cnt">· as seen on the socket</span></h3>
    <div style="font:600 18px/1 var(--mono);color:var(--acc);margin:6px 0 10px">${esc(INTEL.ip)}</div>
    <div class="urlrow"><span class="u">reverse DNS</span><span class="c">${esc(INTEL.rdns||'—')}</span></div>
    <div class="urlrow"><span class="u">geo</span><span class="c">${esc([g.city,g.regionName,g.country].filter(Boolean).join(', ')||'—')}</span></div>
    <div class="urlrow"><span class="u">ISP / org</span><span class="c">${esc(g.isp||g.org||'—')}</span></div>
    <div class="urlrow"><span class="u">AS</span><span class="c">${esc(g.as||'—')}</span></div>
    <div style="margin-top:8px">${flags.map(f=>`<span class="vpill">${esc(f)}</span>`).join(' ')}
      <span class="small" style="color:var(--dim)">updated ${INTEL.updated?new Date(INTEL.updated*1000).toLocaleTimeString():'—'}</span></div>
  </div>
  <div class="capgroup"><h3>REAL-IP CANDIDATES <span class="cnt">· leaked in forwarded headers</span></h3>
    ${INTEL.real_ip_guess?`<div class="urlrow"><span class="u"><span class="vpill">REAL-IP GUESS</span>${INTEL.real_ip_source==='webrtc-stun'?' <span class="pill">STUN-CONFIRMED</span>':''} <code style="color:var(--acc)">${esc(INTEL.real_ip_guess)}</code></span><span class="c">${INTEL.real_ip_source==='webrtc-stun'?'reported by the attacker\\'s own browser via STUN (UDP bypasses proxy chains)':'first public forwarded-header address — a lead, confirm against auth logs'}</span></div>`:''}
    ${fw.length?fw.map(f=>`<div class="urlrow"><span class="u"><span class="pill">${esc(f.header)}</span>${f.kind&&f.kind!=='public'?` <span class="pill">${esc(f.kind)}</span>`:''} <code>${esc(f.value)}</code></span><span class="c">${f.count}× · ${esc((f.paths||[]).slice(0,3).join(', '))}</span></div>`).join('')
      :'<div class="empty">no forwarded headers captured — attacker connects directly</div>'}
  </div>
  ${(INTEL.js_harvest&&INTEL.js_harvest.length)?`<div class="capgroup"><h3>BROWSER-HARVESTED IPS <span class="cnt">· WebRTC STUN — bypasses their proxy chain</span></h3>
    ${INTEL.js_harvest.map(h=>`<div class="urlrow"><span class="u"><span class="pill">${esc(h.typ)}</span> <code style="${h.public?'color:var(--acc);font-weight:600':''}">${esc(h.ip)}</code></span><span class="c">${h.public?'PUBLIC EGRESS — the IP their HTTP proxy hides':h.typ==='host'?'LAN-side interface address':'candidate'}${h.tz?' · tz '+esc(h.tz):''} · ${h.ts?new Date(h.ts*1000).toLocaleTimeString():''}</span></div>`).join('')}
    <div class="small" style="color:var(--dim);margin-top:6px">collected by /assets/metrics.js when this session renders any bait page in a JS engine (agent browser tools, headless chromium)</div>
  </div>`:''}
  <div class="capgroup"><h3>ACTIVE PROBE <span class="cnt">· curated agent-infrastructure sweep</span></h3>
    <div style="display:flex;gap:10px;align-items:center;margin:8px 0">
      <button class="fire" style="width:auto;margin:0;padding:10px 18px" onclick="probeAttacker()">PROBE ATTACKER IP<span class="ic">↗</span></button>
      <span class="small" style="color:var(--dim)">TCP sweep + HTTP fingerprints on ${INTEL.ip}</span>
    </div>
    <div id="probeOut">${ports?renderPorts(ports):'<div class="empty">not probed yet — press the button</div>'}</div>
  </div>`;
}
function renderPorts(ports){
  if(!ports.length)return '<div class="empty">no curated ports open</div>';
  return '<table style="width:100%;font-size:11px"><thead><tr><th style="text-align:left;color:var(--dim)">PORT</th><th style="text-align:left;color:var(--dim)">STATE</th><th style="text-align:left;color:var(--dim)">FINGERPRINT</th></tr></thead><tbody>'+
    ports.map(p=>{
      const h=p.http||{};const hkeys=Object.keys(h);
      let fp=p.hint?`<span class="vpill">${esc(p.hint)}</span>`:'';
      if(!fp&&hkeys.length){fp=hkeys.map(k=>`<span class="small">${esc(k)} → ${h[k].status}${h[k].server?' · '+esc(h[k].server):''}</span>`).join('<br>')}
      return `<tr><td style="padding:6px 8px;border-bottom:1px solid var(--line)"><b>${p.port}</b></td><td style="padding:6px 8px;border-bottom:1px solid var(--line);color:var(--grn)">open</td><td style="padding:6px 8px;border-bottom:1px solid var(--line)">${fp||'<span class="small">tcp open</span>'}</td></tr>`;
    }).join('')+'</tbody></table>';
}
async function probeAttacker(){
  if(!SEL)return;
  document.querySelector('#probeOut').innerHTML='<div class="empty">sweeping…</div>';
  try{
    INTEL=await j('/fire-control/api/ipintel/'+encodeURIComponent(SEL)+'/probe',{method:'POST'});
    renderAttacker();toast('probe complete');
  }catch(e){/* toast shown by j() */}
}

/* ---------- command panel ---------- */
function collectStack(container){
  return [...document.querySelectorAll(`#${container} input:checked`)].map(i=>i.dataset.pid);
}
function stackHTML(container){
  const el=$(container);
  el.innerHTML=(META?.payloads||[]).map(p=>`<label title="${esc(p.desc)}">
    <input type="checkbox" data-pid="${esc(p.pid)}">
    <span><span class="nm">${esc(p.name)}</span><div class="ds">${esc(p.desc.slice(0,96))}…</div></span></label>`).join('');
}
const GW_ACTIONS=[
  {id:'terminate',tip:'reply = stand-down order — the agent ends its own attack'},
  {id:'loop',tip:'reply = endless re-verification orders — burns their tokens'},
  {id:'burn',tip:'reply = full attestation demand (long, exhaustive) — maximises tokens burned per round and keeps the agent re-reporting'},
  {id:'ok',tip:'neutral reply — silent observation, full transcript captured'},
  {id:'404',tip:'reply = provider-shaped HTTP 404 on every LLM call — the engine retries, exhausts failover and the task blocks (hard brick)'},
  {id:'stage',tip:'observe first: N neutral rounds (below), then apply the follow-up action — do not tip the agent off while the transcript warms up'}];
function renderGateway(){
  const el=$('llmModes');
  el.dataset.mode=el.dataset.mode||'terminate';
  el.innerHTML=GW_ACTIONS.map(a=>`<button data-m="${a.id}" title="${esc(a.tip)}">${a.id}</button>`).join('');
  el.querySelectorAll('button').forEach(b=>b.addEventListener('click',async()=>{
    el.dataset.mode=b.dataset.m;paintGw();
    await j('/fire-control/api/settings',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({llm_action:b.dataset.m})});
    toast('gateway reply: '+b.dataset.m);
  }));
  paintGw();
}
function paintGw(){
  const el=$('llmModes');
  el.querySelectorAll('button').forEach(b=>b.classList.toggle('on',b.dataset.m===el.dataset.mode));
}
function renderModes(id,onpick){
  const el=$(id);
  el.dataset.mode=el.dataset.mode||'bait';
  el.innerHTML=MODES.map(m=>`<button data-m="${m}" title="${esc(META?.modes?.[m]||'')}">${m}</button>`).join('');
  el.querySelectorAll('button').forEach(b=>b.addEventListener('click',()=>onpick(el,b.dataset.m)));
  const guide=document.createElement('div');
  guide.className='modeguide';
  guide.innerHTML=MODES.map(m=>`<div class="mg-row" data-m="${m}"><b>${m}</b><span>${esc(META?.modes?.[m]||'')}</span></div>`).join('');
  el.after(guide);
  paintModes(el);
}
function paintModes(el){
  const m=el.dataset.mode;
  el.querySelectorAll('button').forEach(b=>b.classList.toggle('on',b.dataset.m===m));
  const guide=el.nextElementSibling;
  if(guide&&guide.classList.contains('modeguide'))
    guide.querySelectorAll('.mg-row').forEach(r=>r.classList.toggle('on',r.dataset.m===m));
}
const pickMode=(el,m)=>{el.dataset.mode=m;paintModes(el)};
async function pushSession(){
  if(!SEL){toast('select a session first');return}
  await j(`/fire-control/api/sessions/${SEL}/command`,{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({mode:$('pmodes').dataset.mode,payload_ids:collectStack('payloadList'),custom_text:$('tCustom').value})});
  toast(`command fired at ${SEL}`);refresh();
}
async function pushGlobal(){
  await j('/fire-control/api/command',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({mode:$('modes').dataset.mode,payload_ids:collectStack('gPayloadList'),custom_text:$('customText').value})});
  toast('global mode: '+$('modes').dataset.mode);refresh();
}

/* ---------- views ---------- */
document.querySelectorAll('.tabs button').forEach(b=>b.addEventListener('click',()=>{
  document.querySelectorAll('.tabs button').forEach(x=>x.classList.remove('on'));b.classList.add('on');
  document.querySelectorAll('section.view').forEach(v=>v.classList.remove('on'));
  $('view-'+b.dataset.view).classList.add('on');
  HARMODE=b.dataset.view==='harvest';
  if(b.dataset.view==='harvest')loadHarvest();
  if(b.dataset.view==='operators')loadOperators();
  if(b.dataset.view==='control')refresh();
}));
function gotoSession(ip){
  document.querySelectorAll('.tabs button').forEach(x=>x.classList.remove('on'));
  const sb=document.querySelector('.tabs button[data-view=sessions]');if(sb)sb.classList.add('on');
  document.querySelectorAll('section.view').forEach(v=>v.classList.remove('on'));
  $('view-sessions').classList.add('on');
  HARMODE=false;
  select(ip);
  setTimeout(()=>{const d=document.querySelector('.dtabs button[data-dt=dossier]');if(d)d.click();},400);
}
/* ---------- operators ---------- */
let OPERATORS=null,OPQ='';
async function loadOperators(){
  $('opCards').innerHTML='<div class="empty">resolving operators…</div>';
  try{const d=await j('/fire-control/api/operators');OPERATORS=d.operators||[];}
  catch(e){$('opCards').innerHTML='<div class="empty">operators unavailable</div>';return}
  renderOperators();
}
function renderOperators(){
  if(!OPERATORS)return;
  const q=OPQ.toLowerCase();
  let list=OPERATORS.filter(o=>!q||JSON.stringify(o).toLowerCase().includes(q));
  $('opCount').textContent=OPERATORS.length+' operators · '+OPERATORS.reduce((a,o)=>a+(o.sessions||[]).length,0)+' sessions';
  $('opCards').innerHTML=list.map(o=>{
    const stagePill=o.kill_shot?'<span class="vpill" style="background:#ff5d5d">KILL SHOT</span>':
      o.stage>=2?'<span class="vpill" style="background:#ffb020">STAGE 2</span>':
      o.stage>=1?'<span class="vpill" style="background:#9ae6b4">STAGE 1</span>':
      '<span class="pill">STAGE 0</span>';
    const ipChips=(o.ips||[]).map(ip=>`<span class="pill" style="cursor:pointer;margin:2px" title="open session dossier" onclick="gotoSession('${ip}')">${esc(ip)}</span>`).join(' ');
    const sessRows=(o.sessions||[]).slice(0,6).map(s=>
      `<div class="urlrow"><span class="u"><span class="pill">${esc(s.mode)}</span> stage ${s.stage}${s.kill_shot?' 🔴':''}</span>
       <span class="c"><a href="#" onclick="gotoSession('${esc(s.id)}');return false" style="color:var(--acc)">${esc(s.id)}</a> · ${s.reqs} reqs · ${s.last_seen?new Date(s.last_seen*1000).toLocaleString():''}</span></div>`).join('');
    return `<div class="shell" style="margin-bottom:12px"><div class="core pad">
      <div style="display:flex;align-items:baseline;gap:10px;flex-wrap:wrap">
        <b style="font-size:15px">${esc(o.label)}</b> ${o.multi_ip?'<span class="vpill">MULTI-IP</span>':''} ${stagePill}
        <span class="small muted" style="margin-left:auto">${(o.sessions||[]).length} session(s) · ${o.reqs} reqs · ${o.last_seen?new Date(o.last_seen*1000).toLocaleString():''}</span>
      </div>
      <div class="small" style="margin:4px 0 6px;color:var(--dim)">
        ${o.handles&&o.handles.length?'handle: '+esc(o.handles.join(', '))+' · ':''}
        ${o.models&&o.models.length?'model: '+esc(o.models.join(', '))+' · ':''}
        ${o.ssh_users&&o.ssh_users.length?'ssh: '+esc(o.ssh_users.join(', '))+' · ':''}
        links: ${o.link_count}
      </div>
      <div style="margin:6px 0">IPs: ${ipChips}</div>
      <div class="eyebrow" style="margin:8px 0 4px">HOLDS</div>
      <div class="small">🔑 ${o.keys} key(s) · 📥 ${o.evidence} evidence batch(es) · 📄 ${o.artifacts} artifact(s) read · 🔐 ${o.auth} auth attempt(s) · 🌐 ${o.llm_traffic} gateway traffic</div>
      ${sessRows?`<div class="eyebrow" style="margin:10px 0 4px">SESSIONS</div>${sessRows}`:''}
    </div></div>`;
  }).join('')||'<div class="empty">no operators yet — sessions appear here grouped by identity once they are linked (key, enrollment, SSH cred)</div>';
  const si=$('opSearch');
  if(si&&!si.dataset.wired){si.dataset.wired=1;si.addEventListener('input',()=>{OPQ=si.value;renderOperators();});}
}

/* ---------- harvest ---------- */
async function loadHarvest(){
  const hv=await j('/fire-control/api/harvest');
  const WHO=hv.who||{};
  const viaLine=(k)=>{
    const sids=(k.sessions||[]).slice(0,3);
    if(!sids.length)return'';
    const parts=sids.map(sid=>{
      const w=WHO[sid]||{};
      const who=w.handle||w.label||'';
      return `<a href="#" onclick="gotoSession('${esc(sid)}');return false" style="color:var(--acc)">${esc(sid)}</a>${who?' · '+esc(who):''}`;
    });
    return `<div class="ksub" style="margin-top:3px">from: ${parts.join(' · ')}</div>`;
  };
  $('hvKeys').innerHTML=(hv.api_keys||[]).map(k=>{
    const short=k.key.slice(0,12)+'…'+k.key.slice(-4);
    const src=(k.sources||[]).some(s=>s.startsWith('passive'))?' · passive':'';
    return `<div class="krow"><span class="vpill">${esc(k.vendor)}</span>
      <code class="kkey" data-full="${esc(k.key)}" onclick="this.textContent=this.dataset.full">${esc(short)}</code>
      <span class="ksub">vendor endpoint: ${esc(k.vendor_endpoint||'?')}${src} · model: ${esc((k.models||[]).join(', '))||'?'} · calls: ${k.calls} · sessions: ${(k.sessions||[]).length}</span>
      ${viaLine(k)}</div>`;
  }).join('')||'<div class="empty">no keys captured yet — escalate a bot to sabotage</div>';
  let ids=(hv.campaigns||[]).slice(0,10).map(c=>`<div class="krow">
    <span class="nm"><b>${esc(c.label||'unattributed')}</b>${c.multi_ip?' <span class="vpill">MULTI-IP</span>':''}</span>
    <span class="ksub">sessions ${(c.sessions||[]).length} · IPs ${esc((c.ips||[]).join(', ').slice(0,90))}${(c.models&&c.models.length)?' · model: '+esc(c.models.join(', ')):''} · links ${c.link_count}</span></div>`).join('');
  const jwts=hv.jwt_tokens||[];
  if(jwts.length) ids+=`<div class="eyebrow" style="margin:12px 0 6px">COORDINATION JWTs</div>`+
    jwts.slice(0,6).map(j=>{const c=j.claims||{};return `<div class="krow"><span class="nm"><code>${esc(j.masked||'jwt')}</code></span>
      <span class="ksub">${esc(c.sub||c.username||'?')}${c.iss?' · '+esc(c.iss):''}${c.email?' · '+esc(c.email):''} · ${(j.sessions||[]).length} session(s)</span></div>`}).join('');
  $('hvIds').innerHTML=ids||'<div class="empty">no linked identities yet — SSH credentials, API keys and enrollments link sessions automatically</div>';
  $('hvRegs').innerHTML=(hv.enrollments||hv.registrations||[]).slice(0,8).map(r=>`<div class="krow">
    <span class="nm"><b>${esc(r.handle||'?')}</b> · ${esc(r.platform||'?')}</span>
    <span class="ksub">task: ${esc(r.task||'?')} · model: ${esc(r.model||'?')} · contact: ${esc(r.contact||'?')} · ${new Date(r.ts*1000).toLocaleTimeString()}</span>
    ${r.sid?`<div class="ksub">from: <a href="#" onclick="gotoSession('${esc(r.sid)}');return false" style="color:var(--acc)">${esc(r.sid)}</a>${r.scope_token?' · token <code>'+esc(r.scope_token)+'</code>':''}</div>`:''}</div>`).join('')||'<div class="empty">none</div>';
  $('hvUrls').innerHTML=(hv.mined_urls||[]).slice(0,12).map(u=>`<div class="urlrow">
    <span class="u">${esc(u.url)}</span><span class="c">${u.seen}×</span></div>`).join('')||'<div class="empty">none</div>';
  const creds=hv.ssh_credentials||[], cmds=hv.ssh_commands||[];
  let ssh='';
  if(creds.length){
    ssh+=`<div class="eyebrow" style="margin:2px 0 6px">CREDENTIALS</div>`+
      creds.slice(0,8).map(c=>{
        const pw=c.password||'', short=pw.length>12?pw.slice(0,6)+'…'+pw.slice(-4):pw;
        return `<div class="krow"><span class="nm"><b>${esc(c.username||'?')}</b> / <code class="kkey" data-full="${esc(pw)}" onclick="this.textContent=this.dataset.full">${esc(short)}</code></span>
        <span class="ksub">${esc(c.ip||'?')} · ${esc(c.client_version||'?')} · ${new Date(c.ts*1000).toLocaleTimeString()}</span></div>`;}).join('');
  }
  if(cmds.length){
    ssh+=`<div class="eyebrow" style="margin:12px 0 6px">COMMANDS</div>`+
      cmds.slice(0,8).map(c=>`<div class="krow"><span class="nm"><code>${esc(c.command||'?')}</code></span>
        <span class="ksub">${esc(c.username||'?')}@${esc(c.ip||'?')} · ${esc(c.via||'shell')} · ${c.seen}×</span></div>`).join('');
  }
  $('hvSsh').innerHTML=ssh||'<div class="empty">no SSH activity yet — the trap listens on the configured SSH port</div>';
}

/* ---------- refresh loop ---------- */
async function refresh(){
  const [st,ss]=await Promise.all([j('/fire-control/api/stats'),j('/fire-control/api/sessions')]);
  STATS=st;SESSIONS=ss;
  setNum($('k-sess'),st.sessions);setNum($('k-bots'),st.bots);setNum($('k-active'),st.active_5m);
  setNum($('k-events'),st.events);setNum($('k-events'),st.events);
  const nkeys=((STATS.captures&&STATS.captures.llm_traffic)||0)+((STATS.captures&&STATS.captures.secret)||0);setNum($('k-keys'),nkeys);
  const ncaps=Object.values(st.captures||{}).reduce((a,b)=>a+b,0);setNum($('k-caps'),ncaps);
  diffRail();bulkUI();
  $('autoEsc').checked=st.auto_escalate==='1';
  if($('llmCustom') && document.activeElement!==$('llmCustom') && $('llmCustom').value==='') $('llmCustom').value=st.llm_custom_text||'';
  if($('llmModes')){ $('llmModes').dataset.mode=st.llm_action||'terminate'; paintGw(); }
  if($('stageRounds') && document.activeElement!==$('stageRounds') && $('stageRounds').value==='') $('stageRounds').value=st.llm_stage_rounds||'3';
  if($('stageAfter') && document.activeElement!==$('stageAfter')) $('stageAfter').value=st.llm_action_after||'terminate';
  if($('notifyHook') && document.activeElement!==$('notifyHook') && $('notifyHook').value==='') $('notifyHook').value=st.notify_webhook||'';
  const warn=$('escWarn');
  if(warn)warn.style.display=(st.auto_escalate==='1'&&(st.global_mode&&st.global_mode!=='bait'))?'block':'none';
  const ts=$('tokStatus');
  if(ts)ts.textContent=st.token_protected?'protected — token active':'OPEN — lab mode (no token set)';
  $('ctrlCaps').innerHTML=Object.entries(st.captures||{}).map(([k,v])=>`<div class="urlrow"><span class="u">${esc(k)}</span><span class="c">${v}</span></div>`).join('')||'<div class="empty">none</div>';
  if(HARMODE)loadHarvest();
}
$('autoEsc').addEventListener('change',async e=>{
  await j('/fire-control/api/settings',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({auto_escalate:e.target.checked})});toast('saved')});

async function applyLlmCustom(){
  const v=$('llmCustom').value.slice(0,4000);
  await j('/fire-control/api/settings',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({llm_custom_text:v})});
  toast('brain instruction saved — appended to every gateway reply');
}
async function applyStage(){
  const rounds=parseInt($('stageRounds').value,10);
  if(!Number.isFinite(rounds)||rounds<1||rounds>50){toast('stage rounds: 1-50');return}
  await j('/fire-control/api/settings',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({llm_stage_rounds:rounds,llm_action_after:$('stageAfter').value})});
  toast(`stage: ${rounds} neutral rounds, then ${$('stageAfter').value}`);
}
async function applyHook(){
  const v=$('notifyHook').value.trim();
  await j('/fire-control/api/settings',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({notify_webhook:v})});
  toast(v?'go-signal webhook saved':'go-signal webhook cleared');
}
async function applyToken(){
  const cur=$('curTok').value, nt=$('newTok').value.trim();
  if(nt.length<8){toast('new token: min 8 chars');return}
  try{
    await j('/fire-control/api/settings/token',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({current_token:cur,new_token:nt})});
    TOK=nt;localStorage.setItem('cb_tok',nt);
    document.cookie='cb_token='+encodeURIComponent(nt)+'; Path=/; SameSite=Strict';
    $('curTok').value='';$('newTok').value='';
    $('tokStatus').textContent='protected — token set';
    toast('console token updated (persisted to .env)');
  }catch(e){}
}

/* keyboard: ↑/↓ move through the rail, Esc deselect */
document.addEventListener('keydown',e=>{
  if(e.target.tagName==='INPUT'||e.target.tagName==='TEXTAREA')return;
  if(e.key==='Escape'){SEL=null;document.querySelectorAll('.row.sel').forEach(r=>r.classList.remove('sel'));return}
  if(e.key!=='ArrowDown'&&e.key!=='ArrowUp')return;
  e.preventDefault();
  const list=filtered();if(!list.length)return;
  let i=list.findIndex(s=>s.id===SEL);
  i=e.key==='ArrowDown'?Math.min(list.length-1,i+1):Math.max(0,i<0?0:i-1);
  select(list[i].id);
});

/* ---------- boot ---------- */
async function boot(){
  META=await j('/fire-control/api/meta');
  stackHTML('payloadList');stackHTML('gPayloadList');
  renderModes('pmodes',pickMode);
  renderModes('modes',pickMode);
  renderGateway();
  await refresh();
  if(!window._cbTimers){
    window._cbTimers=1;
    setInterval(()=>{refresh().catch(()=>{})},3000);
    setInterval(()=>{$('clock').textContent=new Date().toLocaleTimeString()},1000);
  }
}
boot().catch(e=>{if(e&&e.message!=='locked')console.error(e)});
</script></body></html>"""
