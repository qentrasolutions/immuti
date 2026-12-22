// Helpers shared by all pages: DOM, API, formatting, dialogs, charts.

export function h(tag, props, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
    else if (k === 'class') e.className = v;
    else if (k === 'css') Object.assign(e.style, v);
    else if (k in e && k !== 'list' && typeof v !== 'string') e[k] = v;
    else e.setAttribute(k, v === true ? '' : v);
  }
  add(e, kids);
  return e;
}
function add(e, kids) {
  for (const k of kids.flat(9)) if (k != null && k !== false) e.append(k);
}
export function fill(e, ...kids) { e.replaceChildren(); add(e, kids); return e; }

export class Failure extends Error {
  constructor(code, msg) { super(msg); this.code = code; }
}

export async function api(method, path, body, opt = {}) {
  const headers = { 'X-Immuti': '1' };
  if (opt.background) headers['X-Background'] = '1';
  if (body !== undefined && !opt.raw) headers['Content-Type'] = 'application/json';
  let r;
  try {
    r = await fetch('/api/v1' + path, { method, headers, body: body === undefined ? undefined : opt.raw ? body : JSON.stringify(body) });
  } catch {
    throw new Failure('offline', 'Der Server antwortet nicht. Bitte Netzwerkverbindung prüfen.');
  }
  const d = await r.json().catch(() => null);
  if (!r.ok) {
    const e = d?.error || { code: 'http', msg: 'Fehler ' + r.status };
    if (e.code === 'auth' && !opt.login) window.dispatchEvent(new Event('signed-out'));
    throw new Failure(e.code, e.msg);
  }
  return d;
}
export const get = (p, opt) => api('GET', p, undefined, opt);

export function toast(msg, bad) {
  const t = h('div', { class: bad ? 'bad' : '' }, msg);
  document.getElementById('toasts').append(t);
  setTimeout(() => t.remove(), bad ? 9000 : 4000);
}

// --- formatting ---
const nf = (d) => new Intl.NumberFormat('de-DE', { maximumFractionDigits: d });
export const num = (n, d = 0) => nf(d).format(n);
export function bytes(n) {
  const u = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
  let i = 0;
  n = Number(n) || 0;
  while (n >= 1000 && i < 5) { n /= 1000; i++; }
  return num(n, n < 10 && i ? 2 : n < 100 && i ? 1 : 0) + ' ' + u[i];
}
export const rate = (n) => bytes(n) + '/s';
export const isSet = (t) => t && !t.startsWith('0001');
export const date = (t) => isSet(t) ? new Date(t).toLocaleString('de-DE', { dateStyle: 'medium', timeStyle: 'short' }) : 'noch nie';
export const day = (t) => new Date(t).toLocaleDateString('de-DE', { dateStyle: 'medium' });
export function left(t) {
  const s = (new Date(t) - Date.now()) / 1000;
  if (s <= 0) return 'abgelaufen';
  if (s < 5400) return `noch ${Math.ceil(s / 60)} Minuten`;
  if (s < 172800) return `noch ${Math.ceil(s / 3600)} Stunden`;
  return `noch ${Math.floor(s / 86400)} Tage`;
}
export const tag = (cls, text) => h('span', { class: 'tag ' + cls }, text);
export const btn = (text, onclick, cls = '') => h('button', { type: 'button', class: 'btn ' + cls, onclick }, text);
export const panel = (title, tools, ...kids) => h('section', { class: 'panel' }, h('header', null, h('h2', null, title), tools && h('div', { class: 'row' }, tools)), kids);
export const head = (title, text, ...tools) => h('div', { class: 'head' }, h('div', null, h('h1', null, title), text && h('p', null, text)), h('div', { class: 'row' }, tools));

export function table(cols, rows, empty) {
  if (!rows.length) return h('p', { class: 'dim' }, empty);
  return h('div', { class: 'scroll' }, h('table', null,
    h('thead', null, h('tr', null, cols.map((c) => h('th', { class: c.startsWith('#') ? 'num' : '' }, c.replace('#', ''))))),
    h('tbody', null, rows.map((r) => h('tr', null, r.map((c, i) => h('td', { class: (cols[i].startsWith('#') ? 'num' : '') + (cols[i] === '' ? ' act' : '') }, c)))))));
}

// --- forms and dialogs ---
export const field = (label, input, hint) => h('label', { class: 'f' }, label, input, hint && h('small', null, hint));
export const check = (label, input, hint) => h('label', { class: 'c' }, input, h('span', null, label, hint && h('small', null, hint)));
export const input = (name, value = '', props = {}) => h('input', { name, value: String(value), ...props });
export const box = (name, checked, props = {}) => h('input', { type: 'checkbox', name, checked: !!checked, ...props });
export const select = (name, value, opts) => {
  const s = h('select', { name }, Object.entries(opts).map(([v, t]) => h('option', { value: v }, t)));
  s.value = value;
  return s;
};

// dialog shows a form; submit gets the FormData and may return a replacement view.
export function dialog(title, body, { submit, ok = 'Speichern', danger, cancel = 'Abbrechen', locked } = {}) {
  return new Promise((done) => {
    const err = h('p', { class: 'err', role: 'alert' });
    const go = submit && h('button', { class: 'btn ' + (danger ? 'danger' : 'primary') }, ok);
    let result;
    const d = h('dialog', { onclose: () => { d.remove(); done(result); }, oncancel: (e) => locked && e.preventDefault() });
    const f = h('form', {
      onsubmit: async (e) => {
        e.preventDefault();
        if (!submit) return;
        err.textContent = '';
        go.disabled = true;
        try { result = (await submit(new FormData(f), f)) ?? true; d.close(); } catch (x) { err.textContent = x.message; }
        go.disabled = false;
      },
    }, h('h2', null, title), body, err, h('footer', null, !locked && btn(submit ? cancel : 'Schließen', () => d.close()), go));
    d.append(f);
    document.body.append(d);
    d.showModal();
  });
}
export const confirm = (title, text, ok, submit) => dialog(title, h('p', null, text), { ok, submit, danger: true });

export function secret(label, value) {
  return h('div', { class: 'f' }, h('span', { class: 'small dim' }, label), h('div', { class: 'secret' }, h('code', null, value),
    btn('Kopieren', async (e) => {
      try { await navigator.clipboard.writeText(value); e.target.textContent = 'Kopiert'; } catch { toast('Kopieren nicht möglich, bitte markieren', true); }
    }, 'small')));
}

// --- line chart with crosshair, legend and table view ---
const NS = 'http://www.w3.org/2000/svg';
const s = (t, a, ...k) => { const e = document.createElementNS(NS, t); for (const x in a) e.setAttribute(x, a[x]); e.append(...k); return e; };

function niceMax(v) {
  if (v <= 0) return 1;
  const p = 10 ** Math.floor(Math.log10(v));
  return [1, 2, 2.5, 5, 10].map((m) => m * p).find((m) => m >= v);
}

export function lineChart(title, data, series, fmt) {
  const root = h('div', { class: 'chart' });
  let asTable = false;
  const legend = h('div', { class: 'legend' }, series.map((x, i) => h('span', null, h('i', { class: 's' + (i + 1) }), x.name)));
  const toggle = btn('Tabelle', () => { asTable = !asTable; toggle.textContent = asTable ? 'Diagramm' : 'Tabelle'; draw(); }, 'small');
  const hm = (t) => new Date(t * 1000).toLocaleTimeString('de-DE', { hour: '2-digit', minute: '2-digit' });
  function draw() {
    if (data.length < 2) { fill(root, h('p', { class: 'dim' }, 'Die ersten Messwerte erscheinen in wenigen Sekunden.')); return; }
    if (asTable) {
      const step = Math.ceil(data.length / 12);
      fill(root, table(['Zeit', ...series.map((x) => '#' + x.name)], data.filter((_, i) => i % step === 0).reverse().map((d) => [hm(d.t), ...series.map((x) => fmt(d[x.key]))]), ''));
      return;
    }
    const W = Math.max(root.clientWidth || 480, 260), H = 190, L = 66, R = 10, T = 12, B = 24;
    const max = niceMax(Math.max(...data.flatMap((d) => series.map((x) => d[x.key]))));
    const t0 = data[0].t, t1 = data.at(-1).t;
    const X = (t) => L + (t - t0) / (t1 - t0 || 1) * (W - L - R), Y = (v) => T + (1 - v / max) * (H - T - B);
    const svg = s('svg', { viewBox: `0 0 ${W} ${H}`, role: 'img', 'aria-label': title });
    for (const f of [0, .5, 1]) {
      svg.append(s('line', { class: 'g', x1: L, x2: W - R, y1: Y(max * f), y2: Y(max * f) }), s('text', { x: L - 8, y: Y(max * f) + 4, 'text-anchor': 'end' }, fmt(max * f)));
    }
    svg.append(s('text', { x: L, y: H - 6 }, hm(t0)), s('text', { x: W - R, y: H - 6, 'text-anchor': 'end' }, hm(t1)));
    series.forEach((x, i) => svg.append(s('path', { class: 'l s' + (i + 1), d: data.map((d, j) => (j ? 'L' : 'M') + X(d.t).toFixed(1) + ' ' + Y(d[x.key]).toFixed(1)).join('') })));
    const cross = s('line', { class: 'x', y1: T, y2: H - B, visibility: 'hidden' });
    svg.append(cross);
    const tip = h('div', { class: 'tip', hidden: true });
    svg.addEventListener('pointermove', (e) => {
      const b = svg.getBoundingClientRect(), t = t0 + ((e.clientX - b.left) * W / b.width - L) / (W - L - R) * (t1 - t0);
      const d = data.reduce((a, c) => Math.abs(c.t - t) < Math.abs(a.t - t) ? c : a);
      const px = X(d.t);
      cross.setAttribute('x1', px); cross.setAttribute('x2', px); cross.setAttribute('visibility', 'visible');
      fill(tip, h('b', null, hm(d.t)), series.map((x) => h('div', null, x.name + ': ' + fmt(d[x.key]))));
      tip.hidden = false;
      tip.style.left = Math.min(Math.max(px * b.width / W + 10, 0), b.width - tip.offsetWidth - 4) + 'px';
      if (px > W * .6) tip.style.left = px * b.width / W - tip.offsetWidth - 10 + 'px';
    });
    svg.addEventListener('pointerleave', () => { tip.hidden = true; cross.setAttribute('visibility', 'hidden'); });
    fill(root, svg, tip);
  }
  requestAnimationFrame(draw);
  return h('section', { class: 'panel' }, h('header', null, h('h2', null, title), h('div', { class: 'row' }, legend, toggle)), root);
}
