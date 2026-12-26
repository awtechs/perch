export const escape = (s: string): string =>
  s.replace(
    /[&<>"']/g,
    (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c] ?? c,
  );
export const icon =
  `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256"><rect width="256" height="256" rx="56" fill="#fff"/><g transform="translate(18 33)">` +
  `
    <path fill="#17212A" d="M157 23c-20-19-54-20-76-2L29 67h54c29 0 48 14 48 42v4c0 34-22 61-55 61H31l-19 18h119c11 0 20-9 20-20v-31c0-9 7-14 14-20 15-13 23-31 23-53V60c0-14 6-25 17-32l17-10-34-9c-10-3-21-8-31-16Z"/>
    <path fill="#17212A" d="M31 80h52c20 0 32 9 32 29v4c0 21-12 34-35 34H8l23-67Z"/>
    <path fill="#FFFFFF" d="M78 80h8c25 0 45 18 45 43v2c0 28-19 48-48 48H58l16-14h9c21 0 33-13 33-35v-2c0-18-12-30-30-30H78V80Z" opacity=".95"/>
    <circle cx="159" cy="48" r="9" fill="#FFFFFF"/>
    <path fill="#31B7F2" d="m48 96 13-13 29 29-29 29-13-13 16-16-16-16Z"/>
    <rect x="86" y="128" width="33" height="13" rx="2" fill="#31B7F2"/>
    <rect x="14" y="174" width="160" height="18" rx="9" fill="#17212A"/>
    <path fill="#17212A" d="m67 145 34 29H49l18-29Z"/>
  ` +
  '</g></svg>';
export const css = `
*{box-sizing:border-box}html{color-scheme:light;--bg:#f2f5f9;--card:white;--ink:#142333;--muted:#55677b;--soft:#e7eef6;--link:#075cab;--nav:#112232;--blue:#075cb7;--good:#096349;--wash:#d9f6ea;--bad:#9b2a39;--warn:#ffeac1;--amber:#774500}
body{margin:0;color:var(--ink);background:var(--bg);font:16px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",system-ui,sans-serif;overflow-wrap:anywhere}
.shell{display:grid;grid-template-columns:238px minmax(0,1fr);min-height:100dvh}
nav{background:var(--nav);padding:36px 20px;display:flex;flex-direction:column;gap:7px;color:#fff}
.brand{display:inline-flex;align-items:center;gap:11px;font-weight:750;font-size:1.65rem;letter-spacing:-.055em;color:inherit;margin:0 8px 36px}
.brand img{width:44px;height:44px;border-radius:12px}
nav a:not(.brand){display:flex;gap:12px;align-items:center;padding:13px 15px;font-size:.95rem;color:#c3d2e2;border-radius:12px}
nav a[aria-current],nav a:not(.brand):hover{background:#233e55;color:#fff}
nav svg{width:21px;stroke:#75ccff;fill:none;stroke-width:1.7;stroke-linecap:round;stroke-linejoin:round}
nav footer{margin-top:auto;padding:30px 14px 0;color:#bbccdc;font-size:.88rem}
main{width:min(100%,1060px);padding:clamp(24px,4vw,62px);margin:0 auto;min-width:0}
.solo{max-width:540px;padding:6vh 20px}.solo .brand{margin:0 0 26px}.solo section{padding:clamp(20px,4vw,36px)}
h1,h2,h3,p{margin:0 0 12px}h1{font-size:clamp(1.9rem,4vw,2.7rem);letter-spacing:-.055em;line-height:1.12}
h2{font-size:1.28rem;letter-spacing:-.035em}h3{font-size:1.03rem}p,small,.muted{color:var(--muted)}small{font-size:.86rem}
a{color:var(--link);text-decoration:none;font-weight:600}a:hover{text-decoration:underline}
section,article{background:var(--card);border-radius:20px;padding:clamp(18px,2.5vw,28px);margin:16px 0;box-shadow:0 5px 20px #14263905}
section>:last-child,article>:last-child{margin-bottom:0}
.row,.actions,.tabs{display:flex;align-items:center;gap:12px;flex-wrap:wrap}.row{justify-content:space-between}
.tabs{gap:5px;margin:24px 0 18px}.tabs a{padding:10px 14px;color:var(--muted);border-radius:12px;font-size:.94rem}
.tabs a[aria-current]{background:var(--ink);color:var(--card)}
.stats{display:grid;grid-template-columns:repeat(3,1fr);gap:14px;margin:28px 0}
.stats a{border-radius:18px;background:var(--card);padding:18px 22px;color:var(--muted);font-size:.88rem}
.stats strong{display:block;color:var(--ink);font-size:2rem;letter-spacing:-.04em}
.stats a:first-child{background:#133452;color:#b7d8f1}.stats a:first-child strong{color:#fff}
.tag{background:var(--soft);padding:5px 11px;border-radius:30px;font-size:.84rem;font-weight:650;text-transform:capitalize}
.succeeded,.approved,.ok{background:var(--wash);color:var(--good)}.failed,.denied,.danger{color:var(--bad);background:var(--soft)}
.pending,.running{background:var(--warn);color:var(--amber)}
pre,code{font: .92rem/1.65 ui-monospace,Consolas,monospace;white-space:pre-wrap;overflow-wrap:anywhere}
pre{background:#102233;color:#f2f8ff;padding:18px;border-radius:13px;max-height:380px;overflow:auto;tab-size:4}
pre.cmd:before{content:'$ ';color:#75ccff;user-select:none}
label{display:block;margin:15px 0 6px;font-weight:600;font-size:.94rem}
input{display:block;width:100%;min-width:0;font:inherit;font-size:1rem;font-weight:400;border:none;background:var(--bg);color:var(--ink);margin:6px 0 12px;border-radius:11px;padding:13px}
button,.button{display:inline-flex;align-items:center;justify-content:center;min-height:46px;color:white;background:var(--blue);padding:11px 18px;border-radius:12px;border:0;font:600 .97rem/1.4 system-ui;cursor:pointer;text-align:center}
button:hover,.button:hover{filter:brightness(1.12)}.secondary{background:var(--soft);color:var(--link)}
.actions{margin-top:16px;gap:9px}.solo form>button,.wide{width:100%;margin:10px 0}
:focus-visible{outline:3px solid #16a2ef;outline-offset:3px}
summary{cursor:pointer;color:var(--link);font-weight:600;padding:12px 0;min-height:44px}details{margin-top:10px}
.qr{display:block;max-width:100%;margin:auto;border-radius:12px}
.eyebrow{font:600 .8rem/1.4 ui-monospace,monospace;letter-spacing:.08em;text-transform:uppercase;color:var(--link);margin-bottom:10px}
@media(prefers-color-scheme:dark){html{color-scheme:dark;--bg:#0a1520;--card:#142536;--nav:#101e2c;--ink:#f1f7ff;--muted:#b3c5d7;--soft:#243b50;--link:#8fd2ff;--good:#89eac7;--wash:#153f38;--bad:#ffabb0;--warn:#44371f;--amber:#ffda95}pre{background:#081421}}
@media(max-width:760px){.shell{display:block}nav{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));padding:14px 12px 10px;gap:4px}
nav .brand{grid-column:1/-1;margin:0 6px 10px;font-size:1.45rem}nav .brand img{width:36px;height:36px}nav footer{display:none}
nav a:not(.brand){flex-direction:column;padding:8px 1px;gap:3px;font-size:.8rem}main{padding:24px 16px 48px}.stats{gap:7px;margin:22px 0}
.stats a{padding:12px 10px;font-size:.8rem;border-radius:14px}.stats strong{font-size:1.6rem}
.tabs a{padding:10px 9px;font-size:.87rem}.actions>*{flex:1 1 auto}.row{gap:8px}.solo{padding-top:32px}pre{padding:14px}article,section{border-radius:16px}}
`;
const paths = [
  'M4 5h16v14H4zM8 10l3 2-3 2m5 0h3',
  'M5 6h14M5 12h14M5 18h14M9 4v4m6 2v4m-5 2v4',
  'M3 4h18v12H3zM8 20h8m-4-4v4',
  'M12 2l8 3v6q0 7-8 11-8-4-8-11V5zM8 11l3 3 5-5',
];
export const field = (csrf: string) => `<input type="hidden" name="csrf" value="${csrf}">`;
export function page(body: string, active = '', csrf = ''): string {
  const brand = '<a class="brand" href="/"><img alt="" src="/icon.svg">Perch</a>';
  const links = ['Commands', 'Rules', 'Clients', 'Security']
    .map((label, i) => {
      const path = ['approvals', 'rules', 'clients', 'security'][i];
      return `<a href="/${path}" ${active === path ? 'aria-current="page"' : ''}><svg aria-hidden="true" viewBox="0 0 24 24"><path d="${paths[i]}"/></svg>${label}</a>`;
    })
    .join('');
  const signout = `<form action="/logout" method="post">${field(csrf)}<button class="secondary">Sign out</button></form>`;
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${active ? active + ' · ' : ''}Perch</title><link rel="icon" href="/icon.svg"><style>${css}</style></head><body>${active ? `<div class="shell"><nav aria-label="Main">${brand}${links}<footer>Owner dashboard</footer></nav><main><div class="row"><span class="eyebrow">Owner access</span>${signout}</div>${body}</main></div>` : `<main class="solo">${brand}<section>${body}</section></main>`}</body></html>`;
}
