import { h, fill, api, get, toast, btn, field, input } from './lib.js';
import * as pages from './pages.js';
import { connect } from './connect.js';

const root = document.getElementById('root');
export const state = { me: null, status: null };
let timer, current;

const nav = [
  ['uebersicht', 'Übersicht', pages.overview],
  ['speicher', 'Speicher', pages.storage],
  ['anbinden', 'Programm anbinden', connect, ['storage']],
  ['buckets', 'S3-Buckets', pages.buckets],
  ['schluessel', 'S3-Schlüssel', pages.keys, ['storage', 'security']],
  ['freigaben', 'SMB-Freigaben', pages.shares],
  ['protokoll', 'Protokoll', pages.audit],
  ['benutzer', 'Benutzer', pages.users],
  ['system', 'System', pages.system],
];

const gate = (...kids) => fill(root, h('div', { class: 'gate' }, h('div', { class: 'panel' }, h('div', { class: 'brand' }, h('img', { src: 'icon.svg', alt: '' }), 'Immuti'), kids)));

function form(fields, ok, submit) {
  const err = h('p', { class: 'err', role: 'alert' });
  const go = h('button', { class: 'btn primary' }, ok);
  const f = h('form', {
    onsubmit: async (e) => {
      e.preventDefault();
      err.textContent = '';
      go.disabled = true;
      try { await submit(Object.fromEntries(new FormData(f))); } catch (x) { err.textContent = x.message; }
      go.disabled = false;
    },
  }, fields, err, go);
  requestAnimationFrame(() => f.querySelector('input')?.focus());
  return f;
}

const code = () => input('code', '', { inputmode: 'numeric', autocomplete: 'one-time-code', maxlength: '7', required: true });
const enrolText = (e) => [
  h('p', null, 'Scanne den Code mit einer Authenticator-App. Ohne diesen zweiten Faktor ist keine Anmeldung möglich.'),
  h('img', { class: 'qr', src: e.qr, alt: 'QR-Code für die Authenticator-App' }),
  h('p', { class: 'small dim' }, 'Von Hand eingeben: ', h('code', null, e.secret)),
];

function setup(reset) {
  let saved;
  const first = () => gate(h('h1', null, reset ? 'Neuen Administrator anlegen' : 'Ersteinrichtung'),
    h('p', { class: 'dim' }, 'Der Einrichtungscode steht auf dem Bildschirm des Servers (Monitor oder IPMI).'),
    form([
      field('Einrichtungscode', input('token', '', { required: true, autocomplete: 'off', placeholder: 'XXXX-XXXX-XXXX' })),
      field('Benutzername', input('user', reset ? '' : 'admin', { required: true, autocomplete: 'username' })),
      field('Kennwort', input('password', '', { type: 'password', required: true, minlength: '12', autocomplete: 'new-password' }), 'Mindestens 12 Zeichen'),
    ], 'Weiter', async (d) => { saved = d; second(await api('POST', '/setup', d, { login: true })); }));
  const second = (e) => gate(h('h1', null, 'Zweiter Faktor'), enrolText(e),
    form([field('6-stelliger Code', code())], 'Konto anlegen', async (d) => {
      await api('POST', '/setup/confirm', { ...saved, code: d.code }, { login: true });
      await start();
    }));
  first();
}

function login() {
  clearInterval(timer);
  state.me = null;
  let saved;
  gate(h('h1', null, 'Anmelden'), form([
    field('Benutzername', input('user', '', { required: true, autocomplete: 'username' })),
    field('Kennwort', input('password', '', { type: 'password', required: true, autocomplete: 'current-password' })),
  ], 'Weiter', async (d) => {
    saved = d;
    const r = await api('POST', '/login', d, { login: true });
    if (r.enroll) {
      gate(h('h1', null, 'Zugang einrichten'), enrolText(r.enroll), form([
        field('6-stelliger Code', code()),
        field('Neues Kennwort', input('new_password', '', { type: 'password', required: true, minlength: '12', autocomplete: 'new-password' }), 'Mindestens 12 Zeichen'),
      ], 'Fertigstellen', async (x) => { await api('POST', '/login', { ...saved, ...x }, { login: true }); await start(); }));
    } else {
      gate(h('h1', null, 'Zweiter Faktor'), form([field('Code aus der Authenticator-App', code())], 'Anmelden',
        async (x) => { await api('POST', '/login', { ...saved, ...x }, { login: true }); await start(); }),
        btn('Zurück', login, 'small'));
    }
  }));
}

export const can = (...roles) => roles.some((r) => state.me?.roles.includes(r));

async function route() {
  const key = location.hash.slice(2).split('/')[0] || 'uebersicht';
  const n = nav.find((x) => x[0] === key && (!x[3] || can(...x[3]))) || nav[0];
  for (const a of root.querySelectorAll('.side a')) a.toggleAttribute('aria-current', a.hash === '#/' + n[0]);
  const main = fill(root.querySelector('main'), h('p', { class: 'dim' }, 'Lädt …'));
  const me = current = {};
  const page = {
    alive: () => current === me,
    show: (...k) => { if (current === me) { document.title = n[1] + ' · Immuti'; fill(main, ...k); } },
    reload: route,
    args: location.hash.slice(2).split('/').slice(1).map(decodeURIComponent),
  };
  clearInterval(timer);
  try {
    const every = await n[2](page);
    if (every && page.alive()) timer = setInterval(() => page.alive() && !document.hidden && every().catch(() => {}), 5000);
  } catch (e) {
    page.show(h('div', { class: 'note critical' }, e.message), btn('Erneut laden', route));
  }
}

async function start() {
  state.me = await get('/me', { login: true });
  fill(root, h('div', { class: 'shell' },
    h('nav', { class: 'side', 'aria-label': 'Hauptnavigation' },
      h('div', { class: 'brand' }, h('img', { src: 'icon.svg', alt: '' }), 'Immuti'),
      nav.filter((n) => !n[3] || can(...n[3])).map((n) => h('a', { href: '#/' + n[0] }, n[1])),
      h('div', { class: 'foot' }, h('span', null, state.me.name), h('button', { onclick: async () => { await api('POST', '/logout').catch(() => {}); login(); } }, 'Abmelden'))),
    h('main', null)));
  await route();
}

window.addEventListener('hashchange', () => state.me && route());
window.addEventListener('signed-out', () => { if (state.me) { toast('Die Sitzung ist abgelaufen'); login(); } });

const s = await get('/setup').catch((e) => { gate(h('div', { class: 'note critical' }, e.message), btn('Erneut versuchen', () => location.reload())); });
if (s?.needed) setup(false);
else if (s?.reset) setup(true);
else if (s) await start().catch(login);
