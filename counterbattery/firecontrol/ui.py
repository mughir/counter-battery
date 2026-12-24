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
  --bg:#070a10; --panel:#0d1219; --panel2:#111825; --raise:#141c2b;
  --line:#1a2334; --line2:#26344c;
  --txt:#e9eff7; --mut:#8797ad; --dim:#5c6b81;
  --acc:#f6b93b; --acc2:#5aa2ff; --grn:#3ddc97; --red:#fb6e6e; --vio:#b197fc;
  --accdim:rgba(246,185,59,.10);
  --sans:'Space Grotesk',system-ui,-apple-system,'Segoe UI',sans-serif;
  --mono:'JetBrains Mono',ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
  --rad:12px;
}
*{box-sizing:border-box;margin:0}
html{scrollbar-color:#2a3750 transparent;scrollbar-width:thin}
body{background:radial-gradient(1200px 600px at 18% -10%, rgba(90,162,255,.06), transparent 60%), radial-gradient(900px 500px at 100% 0%, rgba(246,185,59,.05), transparent 55%), var(--bg);
  color:var(--txt);font:13px/1.55 var(--sans);min-height:100dvh;overflow-x:hidden;-webkit-font-smoothing:antialiased}
::selection{background:rgba(90,162,255,.35)}
.orb{display:none}
a{color:var(--acc2);text-decoration:none}
a:hover{text-decoration:underline}
code,pre{font-family:var(--mono)}
button:focus-visible,input:focus-visible,select:focus-visible,textarea:focus-visible{outline:2px solid var(--acc2);outline-offset:2px}

/* ================= app shell ================= */
.app{display:flex;min-height:100dvh}
.sidebar{width:224px;flex:none;position:sticky;top:0;height:100dvh;display:flex;flex-direction:column;
  padding:18px 12px 14px;border-right:1px solid var(--line);background:rgba(9,12,18,.72);backdrop-filter:blur(8px);z-index:40}
.brandbox{display:flex;align-items:center;gap:10px;padding:2px 8px 18px}
.brandmark{width:34px;height:34px;border-radius:9px;background:linear-gradient(150deg,#f9c65b,#d98f1f);
  display:grid;place-items:center;color:#1c1203;flex:none;box-shadow:0 6px 18px rgba(246,185,59,.25)}
.brand{display:flex;flex-direction:column;gap:2px;letter-spacing:.1em}
.brand b{font:700 13px/1.1 var(--sans);color:var(--txt);letter-spacing:.16em}
.brand span{font:500 9px/1 var(--mono);color:var(--dim);letter-spacing:.14em}
.tabs{display:flex;flex-direction:column;gap:2px;margin-top:6px}
.tabs button{all:unset;cursor:pointer;display:flex;align-items:center;gap:10px;padding:10px 12px;border-radius:8px;
  font:600 11px/1 var(--sans);letter-spacing:.13em;color:var(--mut);position:relative;transition:background .15s,color .15s}
.tabs button svg{flex:none;opacity:.75;width:16px;height:16px}
.tabs button:hover{background:var(--panel2);color:var(--txt)}
.tabs button.on{background:linear-gradient(90deg,rgba(246,185,59,.16),rgba(246,185,59,.03));color:var(--acc)}
.tabs button.on::before{content:"";position:absolute;left:0;top:8px;bottom:8px;width:3px;border-radius:2px;background:var(--acc)}
.tabs button .cnt{margin-left:auto;font:500 9.5px/1 var(--mono);color:var(--dim);letter-spacing:.02em}
.sidebar .spacer{flex:1}
.sidefoot{display:flex;flex-direction:column;gap:8px;padding:10px 8px 0;border-top:1px solid var(--line)}
.live{display:flex;align-items:center;gap:7px;font:500 9.5px/1 var(--mono);color:var(--mut);letter-spacing:.16em}
.live i{width:6px;height:6px;border-radius:50%;background:var(--grn);box-shadow:0 0 8px var(--grn);animation:pulse 2.4s ease-in-out infinite}
@keyframes pulse{0%,100%{opacity:1}50%{opacity:.35}}
#clock{font:400 11px/1 var(--mono);color:var(--dim);margin-left:auto}
.keys-hint{font:400 9px/1.5 var(--mono);color:var(--dim);letter-spacing:.02em}
.pal-btn{all:unset;cursor:pointer;display:flex;align-items:center;gap:8px;padding:8px 10px;border:1px solid var(--line);
  border-radius:8px;background:var(--panel);font:500 10.5px/1 var(--mono);color:var(--mut)}
.pal-btn:hover{border-color:var(--line2);color:var(--txt)}
.pal-btn kbd{margin-left:auto;font:500 9px/1 var(--mono);padding:2px 6px;border:1px solid var(--line2);border-radius:4px;color:var(--dim)}

main{flex:1;min-width:0;padding:26px 30px 70px;position:relative;z-index:1}
section.view{display:none;max-width:1440px;margin:0 auto}
section.view.on{display:block;animation:viewin .22s ease}
@keyframes viewin{from{opacity:0;transform:translateY(5px)}to{opacity:1;transform:none}}
.reveal{animation:reveal .25s ease both}
@keyframes reveal{from{opacity:0;transform:translateY(5px)}to{opacity:1;transform:none}}
.reveal.done{animation:none;opacity:1;transform:none}
@media (prefers-reduced-motion:reduce){.reveal{animation:none}}

.pagehead{display:flex;align-items:flex-end;gap:14px;margin:0 0 18px}
.pagehead h1{font:600 21px/1.1 var(--sans);letter-spacing:-.01em}
.pagehead .psub{font:400 11px/1.4 var(--mono);color:var(--dim);margin-top:4px}
.pagehead .spacer{flex:1}

/* ================= cards ================= */
.shell{background:var(--panel);border:1px solid var(--line);border-radius:var(--rad);box-shadow:0 1px 2px rgba(0,0,0,.4)}
.core{background:transparent;border-radius:calc(var(--rad) - 1px)}
.pad{padding:18px 20px}
.eyebrow{font:700 9.5px/1 var(--mono);letter-spacing:.18em;text-transform:uppercase;color:var(--dim);display:flex;align-items:center;gap:10px}
.eyebrow::after{content:"";flex:1;height:1px;background:var(--line)}
.small{font-size:11.5px} .muted{color:var(--mut)}
.empty{padding:34px 0;text-align:center;color:var(--dim);font:400 11.5px/1.6 var(--mono)}

/* ================= KPI strip ================= */
.kpis{display:grid;grid-template-columns:repeat(6,1fr);gap:10px;margin-bottom:16px}
.kpi{padding:0;overflow:hidden}
.kpi .core{padding:14px 16px 12px}
.kpi b{display:block;font:700 24px/1 var(--sans);margin:0 0 6px;letter-spacing:-.01em;font-variant-numeric:tabular-nums}
.kpi span{font:700 8.5px/1 var(--mono);letter-spacing:.16em;color:var(--dim);text-transform:uppercase}
.kpi.hot b{color:var(--red)} .kpi.amber b{color:var(--acc)} .kpi.cool b{color:var(--grn)}
.kpi:hover{border-color:var(--line2)}

/* ================= toolbar ================= */
.toolbar{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:14px}
.chips{display:flex;gap:6px;flex-wrap:wrap}
.chip{all:unset;cursor:pointer;font:600 10px/1 var(--mono);letter-spacing:.05em;color:var(--mut);
  padding:8px 11px;border:1px solid var(--line);border-radius:7px;background:var(--panel);transition:all .12s}
.chip:hover{color:var(--txt);border-color:var(--line2)}
.chip.on{color:#0d0a03;background:var(--acc);border-color:var(--acc);font-weight:700}
.chip .n{opacity:.7;margin-left:4px}
.tool{flex:1;min-width:190px;display:flex;align-items:center;gap:8px;padding:8px 12px;background:var(--panel);
  border:1px solid var(--line);border-radius:7px}
.tool:focus-within{border-color:var(--acc2)}
.tool input{all:unset;flex:1;font:12px/1 var(--mono);color:var(--txt);background:transparent;min-width:0}
.tool input::placeholder{color:var(--dim)}
select{all:unset;cursor:pointer;font:500 10.5px/1 var(--mono);color:var(--mut);padding:8px 11px;
  border:1px solid var(--line);border-radius:7px;background:var(--panel)}
select:focus{border-color:var(--acc2)}
option{background:var(--panel);color:var(--txt)}

/* ================= bulk bar ================= */
.bulk{display:flex;align-items:center;gap:8px;margin-bottom:12px;padding:9px 14px;border:1px solid rgba(246,185,59,.35);
  background:var(--accdim);border-radius:9px;font-size:12px;color:var(--acc);transform:translateY(-6px);opacity:0;
  pointer-events:none;transition:all .18s ease}
.bulk.on{transform:none;opacity:1;pointer-events:auto}
.bulk .grow{flex:1}
.bulk button{all:unset;cursor:pointer;font:600 10px/1 var(--mono);padding:6px 10px;border-radius:6px;
  border:1px solid rgba(246,185,59,.4);color:var(--acc)}
.bulk button:hover{background:var(--acc);color:#0d0a03}
.bulk button.danger{border-color:rgba(251,110,110,.4);color:var(--red)}
.bulk button.danger:hover{background:var(--red);color:#140404}

/* ================= sessions split ================= */
.split{display:grid;grid-template-columns:330px minmax(0,1fr) 330px;gap:14px;align-items:start}
.rail{max-height:calc(100dvh - 190px);overflow:auto;position:sticky;top:18px}
.rail .core{padding:7px}
.row{position:relative;display:block;padding:11px 10px 10px 30px;border-radius:9px;cursor:pointer;
  border:1px solid transparent;margin-bottom:2px;transition:background .12s,border-color .12s}
.row:hover{background:var(--panel2)}
.row.sel{background:rgba(246,185,59,.07);border-color:rgba(246,185,59,.28)}
.row.sel::before{content:"";position:absolute;left:4px;top:9px;bottom:9px;width:2px;border-radius:2px;background:var(--acc)}
.row .dot{position:absolute;left:13px;top:16px;width:6px;height:6px;border-radius:50%}
.dot.bot{background:var(--red)} .dot.tl{background:var(--acc)} .dot.scr{background:var(--acc2)} .dot.hum{background:var(--dim)}
.row .top{display:flex;align-items:center;gap:6px;flex-wrap:wrap}
.row .ip{font:600 12px/1 var(--mono);letter-spacing:.01em}
.row .ago{margin-left:auto;font:400 9.5px/1 var(--mono);color:var(--dim)}
.row .verdict{margin-top:4px;font-size:10px;letter-spacing:.03em}
.row .verdict .tag{font-weight:600}
.lbadge{font:700 8px/1 var(--mono);letter-spacing:.06em;padding:2px 5px;border-radius:4px;
  border:1px solid var(--line2);color:var(--dim);text-transform:uppercase}
.lbadge.l1{color:#7fb8ff;border-color:rgba(127,184,255,.45)}
.lbadge.l2{color:#ffd166;border-color:rgba(255,209,102,.45)}
.lbadge.lh{color:#ff9f43;border-color:rgba(255,159,67,.55)}
.lbadge.lk{color:var(--red);border-color:rgba(251,110,110,.75);font-weight:700}
.row .fps{margin-top:3px;font:400 9.5px/1.4 var(--mono);color:var(--dim);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.row .meta2{display:flex;align-items:center;gap:8px;margin-top:6px}
.row .meter{flex:1;height:2px;border-radius:2px;background:var(--line);overflow:hidden}
.row .meter i{display:block;height:100%;background:linear-gradient(90deg,var(--acc),var(--red));transform-origin:left}
.row .reqs{font:400 9.5px/1 var(--mono);color:var(--mut);min-width:54px;text-align:right}
.row .pick{position:absolute;right:8px;top:12px;opacity:0}
.row:hover .pick,.row.sel .pick{opacity:1}
.row .pick input{width:13px;height:13px;accent-color:var(--acc);cursor:pointer}
.vtag-bot{color:var(--red)} .vtag-tl{color:var(--acc)} .vtag-scr{color:var(--acc2)} .vtag-hum{color:var(--mut)}
.mtag{font:700 8px/1 var(--mono);letter-spacing:.07em;padding:2px 1px;text-transform:uppercase;color:var(--mut)}
.mtag.m-poison{color:var(--acc)} .mtag.m-collect{color:var(--acc2)}
.mtag.m-sabotage,.mtag.m-terminate{color:var(--red)} .mtag.m-burn{color:var(--vio)} .mtag.m-bait{color:var(--grn)}

/* ================= detail ================= */
.detail .core{padding:0;min-height:520px;display:flex;flex-direction:column}
.dtabs{display:flex;gap:0;border-bottom:1px solid var(--line);padding:0 16px;position:sticky;top:0;background:var(--panel);z-index:5;border-radius:var(--rad) var(--rad) 0 0}
.dtabs button{all:unset;cursor:pointer;white-space:nowrap;font:600 10px/1 var(--sans);letter-spacing:.13em;color:var(--mut);
  padding:14px 13px 12px;border-bottom:2px solid transparent;margin-bottom:-1px}
.dtabs button:hover{color:var(--txt)}
.dtabs button.on{color:var(--acc);border-bottom-color:var(--acc)}
.dhead{display:flex;align-items:baseline;gap:12px;flex-wrap:wrap;margin:18px 20px 6px}
.dhead h2{font:600 18px/1.2 var(--sans);letter-spacing:-.01em}
.dhead .sub{font:400 10.5px/1.4 var(--mono);color:var(--dim)}
#ladder{margin:8px 20px 10px}
#dBody{padding:4px 20px 20px;flex:1}

/* ladder strip */
.ladder{display:flex;align-items:center;gap:6px;flex-wrap:wrap}
.lstep{display:inline-flex;align-items:center;gap:5px;font:600 9px/1 var(--mono);letter-spacing:.07em;
  padding:5px 9px;border:1px solid var(--line2);border-radius:6px;color:var(--dim);text-transform:uppercase}
.lstep .dotl{width:6px;height:6px;border-radius:50%;background:var(--line2)}
.lstep.on{border-color:rgba(61,220,151,.5);color:var(--grn);background:rgba(61,220,151,.08)}
.lstep.on .dotl{background:var(--grn)}
.lstep.hot{border-color:rgba(246,185,59,.55);color:var(--acc);background:var(--accdim)}
.lstep.hot .dotl{background:var(--acc)}
.lstep.kill{border-color:rgba(251,110,110,.7);color:var(--red);background:rgba(251,110,110,.12)}
.lstep.kill .dotl{background:var(--red)}
.lchain{color:var(--dim);font:400 10px/1 var(--mono)}
.lmeta{font:400 10px/1 var(--mono);color:var(--dim);margin-left:6px}

/* timeline + captures + dossier (existing markup classes) */
.eventline{margin:8px 0 0}
.ev{display:flex;gap:12px;padding:6px 2px;align-items:baseline;border-bottom:1px solid #131a27}
.ev:last-child{border-bottom:0}
.ev .t{font:400 9.5px/1 var(--mono);color:var(--dim);min-width:62px}
.ev .m{font:600 10px/1 var(--mono);color:var(--mut);min-width:40px}
.ev .p{flex:1;font:400 11.5px/1.5 var(--mono);word-break:break-all;color:#c9d3e2}
.ev .s{font:600 10px/1 var(--mono);color:var(--mut)}
.ev.s2xx .s{color:var(--grn)} .ev.s3xx .s{color:var(--acc2)} .ev.s4xx .s{color:var(--acc)} .ev.s5xx .s{color:var(--red)}
.morebtn{all:unset;cursor:pointer;font:600 10px/1 var(--mono);color:var(--acc);padding:7px 12px;
  margin:12px auto 0;display:block;border:1px solid rgba(246,185,59,.35);border-radius:7px}
.morebtn:hover{background:var(--accdim)}
.capgroup{margin-bottom:14px;padding:14px 16px;border:1px solid var(--line);border-radius:9px;background:var(--panel2)}
.capgroup h3{font:700 10px/1.35 var(--mono);letter-spacing:.13em;color:var(--acc);margin-bottom:8px;
  display:flex;gap:8px;align-items:center;text-transform:uppercase}
.capgroup h3 .cnt{font:400 9.5px/1 var(--mono);color:var(--dim);letter-spacing:.03em;text-transform:none}
.capgroup pre{background:#0a0f17;border:1px solid var(--line);border-radius:7px;padding:9px 11px;
  font:400 10.5px/1.55 var(--mono);overflow:auto;max-height:190px;color:#bdc8d8}

/* ================= command panel ================= */
.cmd .core{padding:16px 16px 18px;position:sticky;top:18px}
.cmd h3{font:700 9px/1 var(--mono);letter-spacing:.17em;color:var(--dim);text-transform:uppercase;margin:16px 0 8px}
.cmd h3:first-child{margin-top:0}
.target{font:600 13px/1.3 var(--mono);color:var(--acc);word-break:break-all}
.modes{display:flex;flex-wrap:wrap;gap:5px}
.modes button{all:unset;cursor:pointer;font:600 9.5px/1 var(--mono);letter-spacing:.03em;color:var(--mut);
  padding:7px 10px;border-radius:6px;border:1px solid var(--line);background:transparent;transition:all .12s}
.modes button:hover{color:var(--txt);border-color:var(--line2)}
.modes button.on{color:#0d0a03;background:var(--acc);border-color:var(--acc)}
.modedesc{font-size:10.5px;color:var(--mut);background:var(--panel2);border:1px solid var(--line);border-radius:7px;padding:8px 10px;margin-top:8px}
.modeguide{margin-top:6px}
.mg-row{display:flex;gap:10px;padding:5px 8px;border-radius:5px;border-left:2px solid transparent;margin:1px 0;opacity:.6}
.mg-row b{font:700 9px/1.5 var(--mono);min-width:70px;color:var(--mut);text-transform:uppercase;flex:none}
.mg-row span{font-size:10.5px;color:var(--mut)}
.mg-row.on{border-left-color:var(--acc);background:var(--accdim);opacity:1}
.mg-row.on b{color:var(--acc)}
.stack label{display:flex;gap:9px;align-items:flex-start;padding:6px 8px;border-radius:6px;cursor:pointer}
.stack label:hover{background:var(--panel2)}
.stack input{width:13px;height:13px;margin-top:2px;accent-color:var(--acc);cursor:pointer;flex:none}
.stack .nm{font-size:11.5px}
.stack .ds{font-size:9.5px;color:var(--dim);margin-top:2px;font-family:var(--mono)}
textarea{all:unset;display:block;width:100%;background:var(--panel2);border:1px solid var(--line);border-radius:7px;
  padding:9px 11px;font:11.5px/1.5 var(--mono);color:var(--txt);resize:vertical}
textarea:focus{border-color:var(--acc2)}
.fire{all:unset;cursor:pointer;display:flex;align-items:center;justify-content:center;gap:8px;margin-top:10px;
  padding:11px 14px;width:100%;border-radius:8px;font:700 10.5px/1 var(--sans);letter-spacing:.12em;
  color:#1c1203;background:linear-gradient(160deg,#f9c65b,#eea727);transition:filter .12s}
.fire:hover{filter:brightness(1.08)}
.fire:active{filter:brightness(.95)}
.fire .ic{font-size:11px}

/* ================= operators / harvest / control ================= */
.bento2{display:grid;grid-template-columns:1fr 1fr;gap:14px;align-items:start}
.bento2 .shell{margin-bottom:0}
.krow{display:flex;flex-wrap:wrap;gap:5px 10px;align-items:baseline;padding:10px 2px;border-bottom:1px solid #131a27}
.krow:last-child{border-bottom:0}
.krow .nm{font-size:12.5px}
.vpill{font:700 8.5px/1 var(--mono);letter-spacing:.07em;padding:3px 7px;border-radius:4px;background:var(--accdim);
  color:var(--acc);border:1px solid rgba(246,185,59,.32);text-transform:uppercase}
.pill{font:500 8.5px/1 var(--mono);letter-spacing:.03em;padding:2px 6px;border-radius:4px;
  background:rgba(255,255,255,.05);color:var(--mut);border:1px solid var(--line2)}
.kkey{font:500 11.5px/1.4 var(--mono);cursor:pointer;color:var(--txt);border-bottom:1px dotted var(--dim)}
.ksub{flex-basis:100%;font:400 9.5px/1.5 var(--mono);color:var(--dim)}
.urlrow{display:flex;gap:12px;align-items:baseline;padding:6px 2px;border-bottom:1px solid #131a27;font-size:11px}
.urlrow:last-child{border-bottom:0}
.urlrow .u{flex:1;word-break:break-all;color:#c9d3e2}
.urlrow .c{font:400 9.5px/1.5 var(--mono);color:var(--dim);text-align:right}
.switch{display:flex;gap:10px;align-items:center;font-size:11.5px;color:var(--mut);margin:8px 0}
.switch input{width:15px;height:15px;accent-color:var(--acc);cursor:pointer}
.opsearch{flex:1;max-width:520px;padding:9px 12px;border:1px solid var(--line);border-radius:7px;background:var(--panel);
  color:var(--txt);font:12px var(--mono)}
.opsearch:focus{border-color:var(--acc2)}

/* ================= command palette ================= */
#palette{position:fixed;inset:0;z-index:90;display:flex;align-items:flex-start;justify-content:center;padding-top:12vh;
  background:rgba(4,6,10,.66);backdrop-filter:blur(3px)}
#palette[hidden]{display:none}
.pal{width:min(620px,92vw);background:#0f1622;border:1px solid var(--line2);border-radius:12px;overflow:hidden;
  box-shadow:0 30px 80px rgba(0,0,0,.6)}
.pal input{all:unset;display:block;width:100%;padding:15px 18px;font:500 14px/1.2 var(--mono);color:var(--txt);
  border-bottom:1px solid var(--line)}
.pal input::placeholder{color:var(--dim)}
.pal-list{max-height:52vh;overflow:auto;padding:6px}
.pal-item{display:flex;align-items:center;gap:10px;padding:9px 12px;border-radius:7px;cursor:pointer;
  font:500 11.5px/1.3 var(--mono)}
.pal-item .pi-k{font:700 8.5px/1 var(--mono);padding:3px 6px;border:1px solid var(--line2);border-radius:4px;color:var(--dim);letter-spacing:.06em}
.pal-item .pi-d{margin-left:auto;font:400 9.5px/1 var(--mono);color:var(--dim)}
.pal-item.on,.pal-item:hover{background:rgba(90,162,255,.12)}
.pal-foot{padding:8px 14px;border-top:1px solid var(--line);font:400 9px/1.4 var(--mono);color:var(--dim)}

/* ================= lock + toast ================= */
#lock{position:fixed;inset:0;z-index:80;display:none;background:
  radial-gradient(800px 400px at 50% 0%, rgba(90,162,255,.08), transparent 60%), var(--bg)}
.lockwrap{position:relative;z-index:1;min-height:100dvh;display:flex;align-items:center;justify-content:center}
.lockcard{width:min(430px,92vw);padding:30px 28px}
.lockcard .brandmark{width:42px;height:42px;margin-bottom:14px}
.lockcard h2{font:600 19px/1.2 var(--sans);margin:10px 0 6px}
.lockcard p{font-size:11.5px;color:var(--mut);margin-bottom:16px}
#toast{position:fixed;bottom:22px;left:50%;transform:translate(-50%,60px);z-index:95;background:#0e1622;
  border:1px solid rgba(61,220,151,.45);color:var(--grn);padding:10px 18px;border-radius:9px;
  font:500 11px/1 var(--mono);opacity:0;transition:all .25s ease;pointer-events:none}
#toast.on{transform:translate(-50%,0);opacity:1}

/* ================= responsive ================= */
@media (max-width:1280px){.split{grid-template-columns:290px minmax(0,1fr)}.cmd{grid-column:1/-1}.cmd .core{position:static}}
@media (max-width:980px){
  .app{flex-direction:column}
  .sidebar{width:100%;height:auto;position:sticky;top:0;flex-direction:row;align-items:center;gap:10px;
    padding:10px 14px;border-right:0;border-bottom:1px solid var(--line);overflow-x:auto}
  .brandbox{padding:0 6px 0 0}.brand span{display:none}
  .tabs{flex-direction:row;margin:0;flex:1}
  .tabs button{padding:8px 10px;font-size:10px}
  .tabs button.on::before{display:none}
  .sidebar .spacer,.sidefoot{display:none}
  main{padding:18px 14px 60px}
  .kpis{grid-template-columns:repeat(3,1fr)}
  .split{grid-template-columns:1fr}
  .rail{max-height:300px;position:static}
  .bento2{grid-template-columns:1fr}
  .pagehead .psub{display:none}
}
@media (max-width:560px){.kpis{grid-template-columns:repeat(2,1fr)}}
</style></head>
<body>
<div class="app">
<aside class="sidebar">
  <div class="brandbox">
    <div class="brandmark" aria-hidden="true">
      <svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="7"/><circle cx="12" cy="12" r="1.6" fill="currentColor"/><path d="M12 1v5M12 18v5M1 12h5M18 12h5"/></svg>
    </div>
    <div class="brand"><b>COUNTER BATTERY</b><span>FIRE CONTROL</span></div>
  </div>
  <nav class="tabs" aria-label="Views">
    <button class="on" data-view="sessions" aria-current="page"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><path d="M4 6h16M4 12h16M4 18h10"/></svg>SESSIONS</button>
    <button data-view="operators"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><circle cx="12" cy="8" r="3.4"/><path d="M5 20c1.4-3.3 4-5 7-5s5.6 1.7 7 5"/></svg>OPERATORS</button>
    <button data-view="harvest"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><path d="M12 3v18M7 7l5-4 5 4M7 17l5 4 5-4"/></svg>HARVEST</button>
    <button data-view="control"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M2 12h3M19 12h3M4.9 4.9l2.1 2.1M17 17l2.1 2.1M19.1 4.9L17 7M7 17l-2.1 2.1"/></svg>CONTROL</button>
  </nav>
  <div class="spacer"></div>
  <div class="sidefoot">
    <button class="pal-btn" onclick="openPalette()" title="Command palette">
      <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></svg>
      Quick find<kbd>Ctrl K</kbd>
    </button>
    <div class="live"><i></i>LIVE<span id="clock">--:--:--</span></div>
    <div class="keys-hint">1–4 views · ↑↓ sessions · Esc close</div>
  </div>
</aside>

<main>
<!-- ==================== SESSIONS ==================== -->
<section class="view on" id="view-sessions">
  <div class="pagehead">
    <div><h1>Sessions</h1><div class="psub">every attacker contact — live, grouped, and under control</div></div>
    <div class="spacer"></div>
  </div>
  <div class="kpis">
    <div class="shell kpi"><div class="core"><b id="k-sess">0</b><span>SESSIONS</span></div></div>
    <div class="shell kpi hot"><div class="core"><b id="k-bots">0</b><span>ATTACK AGENTS</span></div></div>
    <div class="shell kpi amber"><div class="core"><b id="k-active">0</b><span>ACTIVE 5M</span></div></div>
    <div class="shell kpi"><div class="core"><b id="k-events">0</b><span>EVENTS</span></div></div>
    <div class="shell kpi cool"><div class="core"><b id="k-keys">0</b><span>LLM KEYS</span></div></div>
    <div class="shell kpi"><div class="core"><b id="k-caps">0</b><span>CAPTURES</span></div></div>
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
    <select id="sort" aria-label="Sort sessions">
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
        <div class="dtabs" role="tablist">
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
  <div class="pagehead">
    <div><h1>Operators</h1><div class="psub">one card per attacking operator — rotating IPs collapsed into one identity</div></div>
    <div class="spacer"></div>
  </div>
  <div class="toolbar">
    <input id="opSearch" class="opsearch" placeholder="filter by operator label / handle / ip / ticket…">
    <span class="small muted" id="opCount"></span>
  </div>
  <div id="opCards"><div class="empty">resolving operators…</div></div>
</section>

<!-- ==================== HARVEST ==================== -->
<section class="view" id="view-harvest">
  <div class="pagehead">
    <div><h1>Harvest</h1><div class="psub">credentials, identities and infrastructure pulled off the attacker</div></div>
    <div class="spacer"></div>
  </div>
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
  <div class="pagehead">
    <div><h1>Control</h1><div class="psub">layer precedence, gateway replies, automation, console access</div></div>
    <div class="spacer"></div>
  </div>
  <div class="shell" style="margin-bottom:14px"><div class="core pad">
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
      border-color:rgba(251,110,110,.4);color:var(--red)">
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
</div>

<div id="lock" style="position:fixed;inset:0;z-index:80;display:none;background:var(--bg)">
  <div class="lockwrap">
    <div class="shell lockcard"><div class="core">
      <div class="brandmark" aria-hidden="true">
        <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg>
      </div>
      <div class="eyebrow">fire control — access control</div>
      <h2>Console locked</h2>
      <p>Enter the console token (CB_CONSOLE_TOKEN). It is stored only in this browser's localStorage.</p>
      <div class="tool"><input id="lockTok" type="password" placeholder="console token"></div>
      <button class="fire" style="margin-top:14px" onclick="unlock()">UNLOCK<span class="ic">↗</span></button>
      <p id="lockErr" style="font-size:10.5px;color:var(--red);margin-top:10px;display:none">bad token — check CB_CONSOLE_TOKEN</p>
    </div></div>
  </div>
</div>

<div id="palette" hidden role="dialog" aria-modal="true" aria-label="Command palette">
  <div class="pal">
    <input id="palInput" placeholder="jump to session / operator / view…  (type an IP, verdict, label, or view)" autocomplete="off">
    <div class="pal-list" id="palList"></div>
    <div class="pal-foot">↑↓ select · Enter open · Esc close · Ctrl K toggle</div>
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
  $('ladder').innerHTML='<div class="ladder">'+steps.map(([name,on,tip])=>{
    const cls=!on?'':(name==='KILL SHOT'?'kill':((name==='CONFIG'||name==='HELPER')?'hot':'on'));
    return `<span class="lstep ${cls}" title="${esc(tip)}"><span class="dotl"></span>${name}</span>`;
  }).join('<span class="lchain">›</span>')+`<span class="lmeta">stage ${l.stage??0} · ${l.registrations||0} reg / ${l.mirrors||0} evidence</span></div>`;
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
/* ================= shell extras: palette · shortcuts · hash routing ================= */
const VIEWS=['sessions','operators','harvest','control'];
function navTo(v){
  const b=document.querySelector('.tabs button[data-view="'+v+'"]');
  if(!b)return;
  if(!b.classList.contains('on'))b.click();
  history.replaceState(null,'','#'+v);
}
window.addEventListener('hashchange',()=>{const v=location.hash.slice(1);if(VIEWS.includes(v))navTo(v)});
if(VIEWS.includes(location.hash.slice(1))){
  setTimeout(()=>{const v=location.hash.slice(1);const b=document.querySelector('.tabs button[data-view="'+v+'"]');
    if(b&&!b.classList.contains('on')){b.click();}},120);
}
document.querySelectorAll('.tabs button').forEach(b=>b.addEventListener('click',()=>{
  history.replaceState(null,'','#'+b.dataset.view);
}));

let PAL_ITEMS=[], PAL_I=0;
function palBuild(q){
  const out=[];
  const Q=(q||'').trim().toLowerCase();
  VIEWS.forEach(v=>{ if(!Q||v.includes(Q)) out.push({k:'VIEW',t:v.toUpperCase(),d:'switch view',go:()=>navTo(v)}); });
  const ops=(typeof OPERATORS!=='undefined'&&OPERATORS)||[];
  ops.slice(0,20).forEach(o=>{
    const hay=(o.label+' '+(o.ips||[]).join(' ')+' '+(o.handles||[]).join(' ')).toLowerCase();
    if(Q&&!hay.includes(Q))return;
    out.push({k:'OP',t:o.label||'operator',d:(o.ips||[]).length+' ip · '+(o.sessions||[]).length+' sess',
      go:()=>{const ip=(o.sessions&&o.sessions[0]&&o.sessions[0].id)||(o.ips&&o.ips[0]);if(ip)gotoSession(ip);navTo('sessions');}});
  });
  SESSIONS.forEach(s=>{
    const hay=(s.ip+' '+s.verdict+' '+((s.campaign&&s.campaign.label)||'')).toLowerCase();
    if(Q&&!hay.includes(Q))return;
    out.push({k:'IP',t:s.ip,d:s.verdict.split(' [')[0]+' · '+s.request_count+' reqs',
      go:()=>{navTo('sessions');gotoSession(s.ip);}});
  });
  return out.slice(0,40);
}
function palRender(){
  const list=$('palList');
  if(!PAL_ITEMS.length){list.innerHTML='<div class="empty">no matches</div>';return}
  if(PAL_I>=PAL_ITEMS.length)PAL_I=0;
  list.innerHTML=PAL_ITEMS.map((it,i)=>`<div class="pal-item${i===PAL_I?' on':''}" data-i="${i}">
    <span class="pi-k">${esc(it.k)}</span><span>${esc(it.t)}</span><span class="pi-d">${esc(it.d||'')}</span></div>`).join('');
  list.querySelectorAll('.pal-item').forEach(el=>{
    el.addEventListener('click',()=>palPick(+el.dataset.i));
    el.addEventListener('mousemove',()=>{if(PAL_I!==+el.dataset.i){PAL_I=+el.dataset.i;palRender()}});
  });
}
function palPick(i){const it=PAL_ITEMS[i];closePalette();if(it)it.go();}
function openPalette(){
  const p=$('palette');if(!p)return;
  p.hidden=false;$('palInput').value='';PAL_I=0;PAL_ITEMS=palBuild('');palRender();
  setTimeout(()=>$('palInput').focus(),20);
}
function closePalette(){const p=$('palette');if(p)p.hidden=true;}
$('palInput')?.addEventListener('input',e=>{PAL_I=0;PAL_ITEMS=palBuild(e.target.value);palRender()});
$('palInput')?.addEventListener('keydown',e=>{
  if(e.key==='ArrowDown'){e.preventDefault();PAL_I=Math.min(PAL_ITEMS.length-1,PAL_I+1);palRender()}
  else if(e.key==='ArrowUp'){e.preventDefault();PAL_I=Math.max(0,PAL_I-1);palRender()}
  else if(e.key==='Enter'){e.preventDefault();palPick(PAL_I)}
  else if(e.key==='Escape'){closePalette()}
});
$('palette')?.addEventListener('mousedown',e=>{if(e.target.id==='palette')closePalette()});

document.addEventListener('keydown',e=>{
  if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==='k'){e.preventDefault();openPalette();return}
  if(e.key==='Escape'){closePalette();return}
  const tag=(e.target.tagName||'');
  if(tag==='INPUT'||tag==='TEXTAREA'||tag==='SELECT')return;
  if(e.ctrlKey||e.metaKey||e.altKey)return;
  if(e.key==='/'&&$('q')){e.preventDefault();$('q').focus();return}
  const n=parseInt(e.key,10);
  if(n>=1&&n<=4){navTo(VIEWS[n-1]);}
});
</script>
</body></html>"""