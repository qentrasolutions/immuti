import { h, fill, api, get, toast, bytes, rate, num, date, day, left, tag, btn, panel, head, table, field, check, input, box, select, dialog, confirm, secret, lineChart } from './lib.js';
import { can } from './app.js';
import { target, renewCert, saveCert, tls12 } from './connect.js';

const stateName = { ONLINE: 'In Ordnung', DEGRADED: 'Eingeschränkt', FAULTED: 'Ausgefallen', UNAVAIL: 'Nicht erreichbar', REMOVED: 'Entfernt', OFFLINE: 'Offline', AVAIL: 'Bereit', INUSE: 'Im Einsatz', NONE: 'Nicht eingerichtet' };
const stateTag = (s) => tag({ ONLINE: 'good', AVAIL: 'good', INUSE: 'warning', DEGRADED: 'warning', NONE: '' }[s] ?? 'critical', stateName[s] || s);
const sevName = { info: 'Info', warning: 'Warnung', critical: 'Kritisch' };
const sevTag = (s) => tag(s === 'info' ? '' : s, sevName[s]);
const host = () => location.hostname;
const TB = 1e12;
const quota = (v) => Math.round((parseFloat(String(v).replace(',', '.')) || 0) * TB);
const quotaField = (v) => field('Speicherlimit in TB', input('quota', v ? v / TB : '', { inputmode: 'decimal', placeholder: 'kein Limit' }), 'Schützt andere Sicherungen davor, dass eine Quelle den Speicher füllt.');

// --- overview ---
export async function overview(p) {
  let long = false;
  async function draw() {
    const bg = { background: true };
    const [st, m] = await Promise.all([get('/status', bg), get('/metrics?range=' + (long ? 'long' : 'fine'), bg)]);
    const { pool, clock } = st.system;
    const last = m.at(-1);
    if (!pool.exists) {
      p.show(head('Übersicht'), panel('Speicher einrichten', null, h('p', null, 'Der Server ist bereit. Als Nächstes wird aus den Datenträgern ein verschlüsselter, ausfallsicherer Speicherpool angelegt.'),
        can('storage') ? h('div', null, h('a', { class: 'btn primary', href: '#/speicher' }, 'Speicher einrichten')) : h('p', { class: 'dim' }, 'Dafür wird ein Konto mit der Rolle Storage-Admin benötigt.')));
      return;
    }
    const pct = pool.size ? pool.used / pool.size * 100 : 0;
    const rank = { critical: 0, warning: 1, info: 2 };
    p.show(
      head('Übersicht', `${st.system.hostname}, Version ${st.system.version}`),
      st.alerts.sort((a, b) => rank[a.severity] - rank[b.severity]).map((a) => h('div', { class: 'note ' + a.severity }, sevTag(a.severity), ' ', a.msg, h('span', { class: 'dim small' }, ' seit ' + date(a.since)))),
      h('section', { class: 'panel' },
        h('div', { class: 'stats' },
          h('div', { class: 'stat' }, h('span', null, 'Speicherpool'), h('b', null, stateName[pool.state] || pool.state), stateTag(pool.state)),
          h('div', { class: 'stat' }, h('span', null, 'Belegt'), h('b', null, num(pct, 1) + ' %'), h('span', null, `${bytes(pool.used)} von ${bytes(pool.size)}`)),
          h('div', { class: 'stat' }, h('span', null, 'Schreibt gerade'), h('b', null, last ? rate(last.disk_w) : '–'), h('span', null, last ? `S3-Eingang ${rate(last.s3_in)}` : '')),
          h('div', { class: 'stat' }, h('span', null, 'Vertrauenszeit'), h('b', null, new Date(clock.trusted).toLocaleTimeString('de-DE', { hour: '2-digit', minute: '2-digit' })),
            clock.synced ? tag('good', 'durch NTS bestätigt') : tag('warning', 'ohne NTS-Bestätigung'))),
        h('div', { class: 'meter', role: 'meter', 'aria-valuenow': Math.round(pct), 'aria-valuemin': 0, 'aria-valuemax': 100, 'aria-label': 'Speicherbelegung' },
          h('i', { class: pct >= 90 ? 'critical' : pct >= 80 ? 'warning' : '', css: { width: Math.max(pct, .3) + '%' } }))),
      h('div', { class: 'row' }, h('span', { class: 'dim' }, 'Zeitraum'), select2(long, (v) => { long = v; draw(); })),
      charts(m),
      panel('Datenträger', null, diskTable(st)));
  }
  let shown;
  const charts = (m) => {
    // Redrawing under the pointer would close the tooltip and reset the table.
    if (shown?.el.matches(':hover') && shown.long === long) return shown.el;
    const el = h('div', { class: 'grid2' },
      lineChart('Durchsatz der Datenträger', m, [{ name: 'Schreiben', key: 'disk_w' }, { name: 'Lesen', key: 'disk_r' }], rate),
      lineChart('Latenz pro Zugriff', m, [{ name: 'Schreiben', key: 'lat_w' }, { name: 'Lesen', key: 'lat_r' }], (v) => num(v, v < 10 ? 2 : 0) + ' ms'),
      lineChart('Netzwerk', m, [{ name: 'Eingang', key: 'net_in' }, { name: 'Ausgang', key: 'net_out' }], rate),
      lineChart('S3-Schnittstelle', m, [{ name: 'Sichern', key: 's3_in' }, { name: 'Wiederherstellen', key: 's3_out' }], rate));
    shown = { el, long };
    return el;
  };
  await draw();
  return draw;
}
const select2 = (long, on) => {
  const s = select('range', long ? '1' : '', { '': 'Letzte Stunde', 1: 'Letzte 2 Tage' });
  s.style.width = 'auto';
  s.addEventListener('change', () => on(!!s.value));
  return s;
};

const base = (x) => x.split('/').pop().replace(/-part\d+$/, '');
const roleName = { data: 'Daten', logs: 'Schreibpuffer', cache: 'Lesecache', spares: 'Hot-Spare', special: 'Metadaten' };

function diskTable(st, actions) {
  const { pool } = st.system;
  const byId = new Map(st.disks.map((d) => [base(d.id || d.dev), d]));
  const seen = new Set();
  const smart = (d) => {
    if (!d?.smart?.available) return h('span', { class: 'dim' }, 'keine Daten');
    const s = d.smart;
    return [tag(!s.passed ? 'critical' : s.reallocated + s.pending ? 'warning' : 'good', !s.passed ? 'Ausfall droht' : s.reallocated + s.pending ? 'Defekte Sektoren' : 'Unauffällig'),
      h('div', { class: 'small dim' }, `${s.temperature} °C, ${num(s.power_on_hours)} h` + (s.wear_pct ? `, ${s.wear_pct} % verbraucht` : ''))];
  };
  const rows = pool.vdevs.filter((v) => v.leaf).map((v) => {
    const d = byId.get(base(v.name));
    if (d) seen.add(d);
    const errs = v.read + v.write + v.cksum;
    return [h('div', null, h('code', null, base(v.name)), h('div', { class: 'small dim' }, d ? `${d.model || 'Unbekanntes Modell'}, ${bytes(d.size)}` : v.note)),
      [roleName[v.role] || v.role, v.group && h('div', { class: 'small dim' }, v.group)], [stateTag(v.state), v.note && d && h('div', { class: 'small dim' }, v.note)], num(errs), smart(d), ...(actions ? [actions(v, d)] : [])];
  });
  for (const d of st.disks) {
    if (seen.has(d) || d.in_use === 'pool') continue;
    rows.push([h('div', null, h('code', null, base(d.id || d.dev)), h('div', { class: 'small dim' }, `${d.model || 'Unbekanntes Modell'}, ${bytes(d.size)}`)),
      d.in_use === 'system' ? 'System' : 'Nicht zugeordnet', d.in_use === 'partitioned' ? tag('', 'Enthält Partitionen') : tag('good', 'Vorhanden'), '–', smart(d), ...(actions ? [actions(null, d)] : [])]);
  }
  return table(['Datenträger', 'Aufgabe', 'Zustand', '#Fehler', 'SMART', ...(actions ? [''] : [])], rows, 'Keine Datenträger gefunden.');
}

// --- storage ---
export async function storage(p) {
  async function draw(opt) {
    const st = await get('/status', opt);
    if (!st.system.pool.exists) { if (!opt) await wizard(p); return; }
    const { pool } = st.system;
    const free = st.disks.filter((d) => !d.in_use && d.id);
    if (!st.system.worm) return p.show(head('Speicher'), locked(p));
    p.show(
      head('Speicher', 'Der Pool ist verschlüsselt und repariert erkannte Fehler selbst aus der Parität.',
        can('storage') && btn('Konsistenz prüfen', async () => { try { await api('POST', '/pool/scrub'); toast('Prüfung gestartet'); } catch (e) { toast(e.message, true); } })),
      panel('Speicherpool', stateTag(pool.state), h('dl', { class: 'kv' },
        h('dt', null, 'Belegung'), h('dd', null, `${bytes(pool.used)} von ${bytes(pool.size)}, ${bytes(pool.available)} frei`),
        h('dt', null, 'Verschlüsselung'), h('dd', null, pool.encrypted ? 'AES-256-GCM' : 'nicht aktiv'),
        h('dt', null, 'Letzte Prüfung'), h('dd', null, pool.scan && pool.scan !== 'none requested' ? pool.scan : 'noch keine, automatisch jede Woche'),
        pool.status_msg && [h('dt', null, 'Meldung'), h('dd', null, pool.status_msg)],
        h('dt', null, 'Datenfehler'), h('dd', null, pool.errors === 'No known data errors' ? 'keine' : pool.errors || 'keine'))),
      panel('Datenträger', null, diskTable(st, (v, d) => {
        if (!can('storage')) return null;
        if (v && v.role !== 'spares' && v.role !== 'cache') return btn('Ersetzen', () => replace(v, free), 'small');
        if (!v && !d.in_use && d.id) return btn('Als Hot-Spare', () => confirm('Hot-Spare hinzufügen', `${base(d.id)} springt automatisch ein, sobald ein Datenträger ausfällt. Alle Daten darauf werden überschrieben.`, 'Hinzufügen', async () => { await api('POST', '/pool/spare', { new: d.id }); p.reload(); }), 'small');
        return null;
      })));
  }
  const locked = (p) => panel('Pool ist gesperrt', null,
    h('p', null, 'Der Schlüssel auf diesem Gerät ist nicht mehr lesbar, zum Beispiel nach einem Tausch des Mainboards. Alle Daten sind vorhanden und bleiben gesperrt. Zum Öffnen wird der Wiederherstellungsschlüssel gebraucht, der beim Anlegen angezeigt wurde.'),
    can('storage') && btn('Pool entsperren', () => dialog('Pool entsperren', field('Wiederherstellungsschlüssel', input('key', '', { required: true, autocomplete: 'off' }), '64 Zeichen'),
      { ok: 'Entsperren', submit: async (f) => { await api('POST', '/pool/import', { key: f.get('key') }); toast('Pool ist entsperrt'); p.reload(); } }), 'primary'));
  const replace = (v, free) => dialog('Datenträger ersetzen', free.length
    ? [h('p', null, 'Der Inhalt wird aus der Parität auf den neuen Datenträger übertragen. Der Pool bleibt dabei nutzbar.'), field('Neuer Datenträger', select('new', free[0].id, Object.fromEntries(free.map((d) => [d.id, `${base(d.id)} (${bytes(d.size)})`]))), 'Alle Daten auf dem neuen Datenträger werden überschrieben.')]
    : h('p', null, 'Es ist kein freier Datenträger vorhanden. Bitte zuerst einen neuen einbauen, er erscheint nach wenigen Sekunden.'),
  free.length ? { ok: 'Ersetzen', submit: async (f) => { await api('POST', '/pool/replace', { old: v.name, new: f.get('new') }); toast('Übertragung gestartet'); p.reload(); } } : {});
  await draw();
  return () => document.querySelector('dialog') ? Promise.resolve() : draw({ background: true });
}

async function wizard(p) {
  if (!can('storage')) { p.show(head('Speicher'), h('p', null, 'Der Speicher ist noch nicht eingerichtet. Dafür wird die Rolle Storage-Admin benötigt.')); return; }
  const disks = (await get('/disks')).filter((d) => !d.in_use && d.id);
  const hidden = (await get('/disks')).filter((d) => d.in_use === 'partitioned');
  const sizes = {};
  for (const d of disks) sizes[d.size] = (sizes[d.size] || 0) + 1;
  const main = Number(Object.entries(sizes).sort((a, b) => b[1] - a[1] || b[0] - a[0])[0]?.[0]);
  const role = new Map(disks.map((d) => [d.id, d.size === main ? 'data' : 'none']));
  const count = () => [...role.values()].filter((r) => r === 'data').length;
  let level = count() >= 4 ? 'raidz2' : 'mirror';
  const info = h('div', { class: 'note' }), go = btn('Speicher anlegen', create, 'primary');
  const levels = { mirror: ['Spiegelung', 2, 'Je zwei Datenträger enthalten dasselbe. Für kleine Standorte.'], raidz2: ['RAIDZ2', 4, 'Zwei beliebige Datenträger dürfen ausfallen. Empfohlen.'], raidz3: ['RAIDZ3', 5, 'Drei beliebige Datenträger dürfen ausfallen. Für große Verbünde.'] };
  function update() {
    const n = count(), smallest = Math.min(...disks.filter((d) => role.get(d.id) === 'data').map((d) => d.size));
    const groups = Math.ceil(n / 12), parity = { raidz2: 2, raidz3: 3 }[level];
    const net = n < levels[level][1] ? 0 : level === 'mirror' ? Math.floor(n / 2) * smallest : (n - groups * parity) * smallest;
    info.className = 'note' + (net ? '' : ' warning');
    info.textContent = net ? `Nutzbar sind etwa ${bytes(net * .96)} aus ${n} Datenträgern.` : `${levels[level][0]} benötigt mindestens ${levels[level][1]} Daten-Datenträger, ausgewählt sind ${n}.`;
    go.disabled = !net;
  }
  async function create() {
    const pick = (r) => disks.filter((d) => role.get(d.id) === r).map((d) => d.id);
    const spec = { level, data: pick('data'), spares: pick('spares'), slog: pick('slog'), cache: pick('cache'), special: pick('special') };
    let key;
    await confirm('Speicher anlegen', `Alle Daten auf ${spec.data.length + spec.spares.length + spec.slog.length + spec.cache.length + spec.special.length} Datenträgern werden gelöscht. Der Aufbau dauert etwa eine Minute.`, 'Löschen und anlegen',
      async () => { key = (await api('POST', '/pool', spec)).recovery_key; });
    if (!key) return;
    await dialog('Wiederherstellungsschlüssel sichern', [
      h('p', null, 'Nur mit diesem Schlüssel lassen sich die Daten lesen, falls die Systemplatte ausfällt. Er wird kein zweites Mal angezeigt. Bewahre ihn außerhalb dieses Servers auf, zum Beispiel im Kennwortmanager.'),
      secret('Schlüssel', key), check('Der Schlüssel ist sicher abgelegt', box('ok', false, { required: true }))], { ok: 'Fertig', submit: () => {}, locked: true });
    location.hash = '#/uebersicht';
  }
  p.show(head('Speicher einrichten', 'Wähle die Datenträger und die Ausfallsicherheit. Der Vorschlag passt für die meisten Server.', btn('Vorhandenen Pool importieren', importPool)),
    panel('Ausfallsicherheit', null, h('div', { class: 'cols' }, Object.entries(levels).map(([k, [t, , d]]) => check(t, h('input', { type: 'radio', name: 'level', checked: k === level, onchange: () => { level = k; update(); } }), d)))),
    panel('Datenträger', null, table(['Datenträger', 'Größe', 'Typ', 'Verwendung'], disks.map((d) => {
      const s = select('r', role.get(d.id), { data: 'Daten', spares: 'Hot-Spare', slog: 'Schreibpuffer (NVMe)', special: 'Metadaten (NVMe, 2 Stück)', cache: 'Lesecache (NVMe)', none: 'Nicht verwenden' });
      s.setAttribute('aria-label', 'Verwendung von ' + base(d.id));
      s.addEventListener('change', () => { role.set(d.id, s.value); update(); });
      return [[h('code', null, base(d.id)), h('div', { class: 'small dim' }, d.model)], bytes(d.size), d.rota ? 'Festplatte' : 'SSD/NVMe', s];
    }), 'Es wurden keine freien Datenträger gefunden.'),
      hidden.length > 0 && h('p', { class: 'small dim' }, `${hidden.length} Datenträger mit vorhandenen Partitionen werden zum Schutz nicht angeboten. Bitte vorher an einem anderen Rechner leeren.`)),
    info, h('div', null, go));
  update();
  function importPool() {
    dialog('Vorhandenen Pool importieren', [h('p', null, 'Nach dem Austausch der Systemplatte: Buckets, Objekte, Snapshots und S3-Schlüssel werden übernommen, alle Sperrfristen gelten weiter. SMB-Freigaben brauchen danach ein neues Kennwort.'),
      field('Wiederherstellungsschlüssel', input('key', '', { required: true, autocomplete: 'off' }), '64 Zeichen')], { ok: 'Importieren', submit: async (f) => { await api('POST', '/pool/import', { key: f.get('key') }); location.hash = '#/uebersicht'; } });
  }
}

// --- buckets ---
export async function buckets(p) {
  if (p.args[0]) return objects(p, p.args[0]);
  const [bs, to] = await Promise.all([get('/buckets'), get('/status').then(target)]);
  const days = (b) => b.years ? b.default_days * 365 : b.default_days || 0;
  const edit = (b) => dialog(b ? 'Bucket ' + b.name : 'Neuer Bucket', [
    !b && field('Name', input('name', '', { required: true, pattern: '[a-z0-9][a-z0-9.\\-]{1,61}[a-z0-9]' }), 'Kleinbuchstaben, Ziffern, Punkt und Bindestrich'),
    !b && check('Unveränderbarkeit (Object Lock)', box('object_lock', true), 'Kann später nicht mehr abgeschaltet werden. Für Veeam immer aktivieren.'),
    (!b || b.object_lock) && field('Standardaufbewahrung in Tagen', input('default_days', b ? days(b) : 0, { type: 'number', min: '0', max: '36500' }), 'Für Veeam 0 lassen, Veeam setzt die Frist je Objekt selbst. Für Programme ohne eigene Object-Lock-Steuerung die gewünschte Frist eintragen.'),
    (!b || b.object_lock) && field('Alte Versionen entfernen nach Tagen', input('keep_days', b?.keep_days || 0, { type: 'number', min: '0', max: '36500' }), 'Zählt ab dem Löschen oder Überschreiben, frühestens nach Ablauf der Sperre. 0 schaltet das Aufräumen ab. Für Veeam immer 0, Veeam räumt selbst auf.'),
    quotaField(b?.quota), field('Mandant', input('tenant', b?.tenant), 'Optional, nur zur Zuordnung'),
    check('Köder-Bucket', box('honeypot', b?.honeypot), 'Jeder Zugriff löst sofort einen kritischen Alarm aus.')],
  { ok: b ? 'Speichern' : 'Anlegen', submit: async (f) => {
    const d = { default_days: Number(f.get('default_days') || 0), keep_days: Number(f.get('keep_days') || 0), quota: quota(f.get('quota')), tenant: f.get('tenant'), honeypot: f.has('honeypot') };
    if (b) await api('PATCH', '/buckets/' + b.name, d); else await api('POST', '/buckets', { ...d, name: f.get('name'), object_lock: f.has('object_lock') });
    p.reload();
  } });
  const w = can('storage');
  p.show(head('S3-Buckets', 'Ziel für Veeam, Commvault, Restic und andere S3-Programme.', w && [btn('Neuer Bucket', () => edit()), h('a', { class: 'btn primary', href: '#/anbinden' }, 'Programm anbinden')]),
    panel('Verbindung', null, h('dl', { class: 'kv' }, h('dt', null, 'Endpunkt'), h('dd', null, h('code', null, to.url)), h('dt', null, 'Region'), h('dd', null, h('code', null, 'us-east-1')), h('dt', null, 'Adressierung'), h('dd', null, 'Pfad (path-style)'))),
    panel('Buckets', null, table(['Name', 'Schutz', 'Standardfrist', '#Versionen', '#Belegt', ''], bs.map((b) => [
      [h('a', { href: '#/buckets/' + b.name }, b.name), b.tenant && h('div', { class: 'small dim' }, b.tenant), b.honeypot && h('div', null, tag('warning', 'Köder'))],
      b.object_lock ? tag('lock', 'Object Lock') : tag('warning', 'Ohne Object Lock'), [days(b) ? days(b) + ' Tage' : 'vom Programm gesetzt', b.keep_days > 0 && h('div', { class: 'small dim' }, `Alte Versionen ${b.keep_days} Tage`)],
      num(b.objects), bytes(b.usage.used), w && [btn('Ändern', () => edit(b), 'small'), btn('Löschen', () => confirm('Bucket löschen', `Der Bucket ${b.name} wird nur gelöscht, wenn er leer ist.`, 'Löschen', async () => { await api('DELETE', '/buckets/' + b.name); p.reload(); }), 'small danger')]]),
    'Noch kein Bucket vorhanden. Lege den ersten an und danach einen S3-Schlüssel dafür.')));
}

async function objects(p, name) {
  const prefix = p.args.slice(1).join('/');
  let after = '', rows = [], versions = false;
  const body = h('div');
  async function more() {
    const r = await get(`/buckets/${name}/objects?prefix=${encodeURIComponent(prefix)}&after=${encodeURIComponent(after)}&versions=${versions ? 1 : 0}`);
    rows.push(...r.entries);
    after = r.next;
    fill(body, table(['Name', '#Größe', 'Geschrieben', 'Gesperrt bis', ''], rows.map((o) => o.prefix
      ? [h('a', { href: '#/buckets/' + name + '/' + o.prefix.split('/').map(encodeURIComponent).join('/') }, o.prefix.slice(prefix.length)), '', '', '', '']
      : [[h('span', null, o.key.slice(prefix.length)), versions && h('div', { class: 'small dim' }, h('code', null, o.version), o.latest ? ' aktuell' : '')], o.deleted ? 'Löschmarke' : bytes(o.size), date(o.time),
        o.retention.hold ? tag('lock', 'Legal Hold') : o.retention.mode ? [tag(new Date(o.retention.until) > Date.now() ? 'lock' : '', day(o.retention.until)), h('div', { class: 'small dim' }, left(o.retention.until))] : 'keine Sperre',
        versions && can('storage') && btn('Löschen', () => confirm('Version löschen', 'Gesperrte Versionen lehnt das System ab.', 'Löschen', async () => { await api('DELETE', `/buckets/${name}/objects?key=${encodeURIComponent(o.key)}&version=${o.version}`); p.reload(); }), 'small danger')]), 'Hier liegen keine Objekte.'),
    after && btn('Weitere laden', more));
  }
  await more();
  const parts = prefix.split('/').filter(Boolean);
  p.show(head(name, [h('a', { href: '#/buckets' }, 'Alle Buckets'), ' / ', h('a', { href: '#/buckets/' + name }, name), parts.map((x, i) => [' / ', h('a', { href: '#/buckets/' + name + '/' + parts.slice(0, i + 1).map(encodeURIComponent).join('/') + '/' }, x)])]),
    h('section', { class: 'panel' }, check('Alle Versionen zeigen', box('v', false, { onchange: (e) => { versions = e.target.checked; rows = []; after = ''; more().catch((x) => toast(x.message, true)); } })), body));
}

// --- keys ---
const permName = { readwrite: 'Lesen und Schreiben', readonly: 'Nur Lesen', writeonly: 'Nur Schreiben' };
export async function keys(p) {
  const [ks, bs, to] = await Promise.all([get('/keys'), get('/buckets'), get('/status').then(target)]);
  const edit = (k) => {
    const all = k ? k.buckets.includes('*') : false;
    return dialog(k ? 'Schlüssel ' + k.name : 'Neuer S3-Schlüssel', [
      h('div', { class: 'cols' }, field('Name', input('name', k?.name, { required: true, maxlength: '64' }), 'Zum Beispiel der Sicherungsjob'), field('Mandant', input('tenant', k?.tenant))),
      h('fieldset', { class: 'panel' }, h('legend', null, 'Erlaubte Buckets'), check('Alle Buckets', box('all', all)), bs.map((b) => check(b.name, box('bucket', k?.buckets.includes(b.name), { value: b.name })))),
      field('Berechtigung', select('perm', k?.perm || 'readwrite', permName), 'Löschen gesperrter Objekte ist mit keiner Berechtigung möglich.'),
      check('Darf Buckets anlegen und leere löschen', box('allow_create', k?.allow_create)),
      check('Darf alte Versionen nicht endgültig löschen', box('no_purge', k?.no_purge), 'Löschen blendet Dateien nur aus. Nicht für Veeam und Commvault, sie räumen selbst auf.'),
      k ? check('Gesperrt', box('disabled', k.disabled)) : [field('Gültigkeit in Tagen', input('expires_days', 0, { type: 'number', min: '0', max: '3650' }), '0 bedeutet unbegrenzt'), check('Köder-Schlüssel', box('honeypot', false), 'Hat keinerlei Rechte. Jede Verwendung löst Alarm aus.')]],
    { ok: k ? 'Speichern' : 'Anlegen', submit: async (f) => {
      const d = { name: f.get('name'), tenant: f.get('tenant'), buckets: f.has('all') ? ['*'] : f.getAll('bucket'), perm: f.get('perm'), allow_create: f.has('allow_create'), no_purge: f.has('no_purge'), disabled: f.has('disabled'), honeypot: f.has('honeypot'), expires_days: Number(f.get('expires_days') || 0) };
      if (k) { await api('PATCH', '/keys/' + k.access, d); p.reload(); return; }
      return api('POST', '/keys', d);
    } }).then(async (r) => {
      if (!r?.secret) return;
      await dialog('Zugangsdaten', [h('p', null, 'Der geheime Schlüssel wird nur jetzt angezeigt.'), secret('Endpunkt', to.url), secret('Access Key', r.access), secret('Secret Key', r.secret)]);
      p.reload();
    });
  };
  const w = can('storage');
  p.show(head('S3-Schlüssel', 'Jeder Sicherungsjob bekommt einen eigenen Schlüssel, der nur seine Buckets sieht.', w && btn('Neuer Schlüssel', () => edit(), 'primary')),
    panel('Schlüssel', null, table(['Name', 'Access Key', 'Buckets', 'Berechtigung', 'Zustand', ''], ks.map((k) => [
      [k.name, k.tenant && h('div', { class: 'small dim' }, k.tenant)], h('code', null, k.access), k.honeypot ? '–' : k.buckets.includes('*') ? 'alle' : k.buckets.join(', '), k.honeypot ? 'keine' : [permName[k.perm], k.no_purge && h('div', { class: 'small dim' }, 'ohne endgültiges Löschen')],
      k.honeypot ? tag('warning', 'Köder') : k.disabled ? tag('critical', 'Gesperrt') : tag('good', k.expires && new Date(k.expires).getFullYear() > 1 ? 'Gültig bis ' + day(k.expires) : 'Aktiv'),
      w && [btn('Ändern', () => edit(k), 'small'), btn('Löschen', () => confirm('Schlüssel löschen', `Programme mit dem Schlüssel ${k.name} verlieren sofort den Zugriff. Die Daten bleiben erhalten.`, 'Löschen', async () => { await api('DELETE', '/keys/' + k.access); p.reload(); }), 'small danger')]]),
    'Noch kein Schlüssel vorhanden.')));
}

// --- shares ---
const profiles = { wsb: 'Windows Server Backup', generic: 'Allgemeine Dateisicherung' };
const reason = { auto: 'nach Sicherungsende', forced: 'erzwungen nach 24 Stunden', daily: 'täglich', manual: 'manuell' };

export async function shares(p) {
  if (p.args[0]) return share(p, p.args[0]);
  const [ss, rs] = await Promise.all([get('/shares'), get('/recoveries')]);
  const w = can('storage');
  p.show(head('SMB-Freigaben', 'Ziel für Windows Server Backup. Nach jeder Sicherung entsteht ein Snapshot, der bis zum Ablauf seiner Frist nicht löschbar ist.', w && btn('Neue Freigabe', () => editShare(p), 'primary')),
    rs.length > 0 && panel('Recovery-Freigaben', null, table(['Pfad', 'Stand aus', 'Benutzer', 'Zugriff', ''], rs.map((r) => [h('code', null, `\\\\${host()}\\${r.name}`), [r.share, h('div', { class: 'small dim' }, r.snapshot)], h('code', null, r.user), r.writable ? tag('warning', 'Schreibbare Kopie') : tag('lock', 'Nur Lesen'),
      w && btn('Beenden', () => confirm('Recovery-Freigabe beenden', `${r.name} wird getrennt. Der Snapshot bleibt erhalten.`, 'Beenden', async () => { await api('DELETE', '/recoveries/' + r.name); p.reload(); }), 'small')]))),
    panel('Freigaben', null, table(['Name', 'Profil', 'Letzter Snapshot', '#Snapshots', 'Aufbewahrung', '#Belegt', 'Zustand'], ss.map((s) => [
      h('a', { href: '#/freigaben/' + s.name }, s.name), profiles[s.profile], date(s.last_snapshot), num(s.snapshots), s.retention_days + ' Tage', bytes(s.used), shareState(s)]),
    'Noch keine Freigabe vorhanden. Lege für jeden Windows-Server eine eigene an.')));
}
const shareState = (s) => s.disabled ? tag('critical', 'Gesperrt') : s.honeypot ? tag('warning', 'Köder') : s.open_files ? tag('', `Sicherung läuft (${s.open_files} offen)`) : s.pending ? tag('', 'Wartet auf Ruhezeit') : isNew(s) ? tag('', 'Noch leer') : tag('good', 'Gesichert');
const isNew = (s) => !s.snapshots;

function editShare(p, s) {
  return dialog(s ? 'Freigabe ' + s.name : 'Neue Freigabe', [
    !s && field('Name', input('name', '', { required: true, pattern: '[a-z0-9][a-z0-9\\-]{1,30}[a-z0-9]' }), 'Am besten der Name des Windows-Servers in Kleinbuchstaben'),
    field('Profil', select('profile', s?.profile || 'wsb', profiles), 'Das WSB-Profil stimmt Sperren, dauerhafte Handles und VHDX-Zugriffe ab.'),
    h('div', { class: 'cols' }, field('Aufbewahrung in Tagen', input('retention_days', s?.retention_days || 30, { type: 'number', min: '1', max: '3650', required: true })), field('Ruhezeit in Minuten', input('idle_minutes', s?.idle_minutes || 10, { type: 'number', min: '1', max: '720', required: true }))),
    h('p', { class: 'hint' }, 'Die Aufbewahrung gilt für künftige Snapshots. Vorhandene behalten ihre Frist. Die Ruhezeit ist die Dauer ohne Schreibzugriff, nach der eine Sicherung als beendet gilt.'),
    field('Zusätzlicher Snapshot täglich um (UTC)', input('daily_at', s?.daily_at, { type: 'time' }), 'Optional'),
    quotaField(s?.quota),
    field('Erlaubte Quelladressen', input('hosts', (s?.hosts_allow || []).join(' '), { placeholder: '192.168.1.20 oder 192.168.1.0/24' }), 'Leer lassen, um alle Adressen zuzulassen'),
    check('Köder-Freigabe', box('honeypot', s?.honeypot), 'Jeder Zugriff löst sofort einen kritischen Alarm aus.'),
    s && [check('Freigabe sperren', box('disabled', s.disabled), 'Trennt alle Verbindungen. Snapshots bleiben erhalten.'), field('Neues Kennwort', input('password', '', { type: 'password', minlength: '14', autocomplete: 'new-password' }), 'Leer lassen, um das bisherige zu behalten. Mindestens 14 Zeichen')]],
  { ok: s ? 'Speichern' : 'Anlegen', submit: async (f) => {
    const d = { share: { name: s ? s.name : f.get('name'), profile: f.get('profile'), retention_days: Number(f.get('retention_days')), idle_minutes: Number(f.get('idle_minutes')), daily_at: f.get('daily_at') || '', quota: quota(f.get('quota')), hosts_allow: f.get('hosts').split(/[\s,;]+/).filter(Boolean), honeypot: f.has('honeypot'), disabled: f.has('disabled') } };
    if (f.get('password')) d.password = f.get('password');
    if (s) { await api('PATCH', '/shares/' + s.name, d); return; }
    return { ...await api('POST', '/shares', d), name: d.share.name };
  } }).then(async (r) => {
    if (r?.password) {
      await dialog('Freigabe ist bereit', [h('p', null, 'In Windows Server Backup als „Freigegebener Netzwerkordner“ eintragen. Das Kennwort wird nur jetzt angezeigt.'),
        secret('Pfad', `\\\\${host()}\\${r.name}`), secret('Benutzer', r.user), secret('Kennwort', r.password),
        h('p', { class: 'small dim' }, 'Oder auf der Kommandozeile:'), h('code', null, `wbadmin start backup -backupTarget:\\\\${host()}\\${r.name} -allCritical -systemState -vssFull -user:${r.user} -password:<Kennwort> -quiet`)]);
    }
    if (r) p.reload();
  });
}

async function share(p, name) {
  async function draw(opt) {
    const [ss, sn] = await Promise.all([get('/shares', opt), get(`/shares/${name}/snapshots`, opt)]);
    const s = ss.find((x) => x.name === name);
    if (!s) throw new Error('Die Freigabe gibt es nicht.');
    const w = can('storage');
    sn.reverse();
    const recover = (x) => dialog('Stand bereitstellen', [h('p', null, `Der Stand vom ${date(x.created)} erscheint als eigene Freigabe mit eigenen Zugangsdaten. Der Snapshot selbst bleibt unverändert.`),
      check('Als schreibbare Kopie', box('writable', false), 'Nur nötig, falls ein Programm beim Wiederherstellen schreiben muss.')], { ok: 'Bereitstellen', submit: (f) => api('POST', '/recoveries', { share: name, snapshot: x.name, writable: f.has('writable') }) })
      .then(async (r) => { if (r?.password) { await dialog('Recovery-Freigabe ist bereit', [h('p', null, 'Das Kennwort wird nur jetzt angezeigt.'), secret('Pfad', `\\\\${host()}\\${r.name}`), secret('Benutzer', r.user), secret('Kennwort', r.password)]); location.hash = '#/freigaben'; } });
    const extend = (x) => dialog('Sperrfrist verlängern', [h('p', null, `Gesperrt bis ${date(x.retain_until)}. Eine Verlängerung lässt sich nicht zurücknehmen.`), field('Neues Ende', input('until', '', { type: 'date', required: true, min: x.retain_until.slice(0, 10) }))],
      { ok: 'Verlängern', submit: async (f) => { await api('PATCH', `/shares/${name}/snapshots/${x.name}`, { until: f.get('until') + 'T23:59:59Z' }); p.reload(); } });
    let lane = null;
    if (sn.length) {
      const a = +new Date(sn.at(-1).created), b = Date.now();
      lane = h('div', { class: 'lane' }, sn.map((x) => h('button', { type: 'button', class: x.locked ? '' : 'open', title: `${date(x.created)}, ${x.locked ? 'gesperrt bis ' + day(x.retain_until) : 'Frist abgelaufen'}`, 'aria-label': 'Stand vom ' + date(x.created), css: { left: (+new Date(x.created) - a) / (b - a || 1) * 100 + '%' }, onclick: () => w && recover(x) })),
        h('span', null, day(a)), h('span', null, 'jetzt'));
    }
    p.show(head(name, [h('a', { href: '#/freigaben' }, 'Alle Freigaben'), ' / ', name], w && [
      btn('Snapshot jetzt', async () => { try { await api('POST', `/shares/${name}/snapshots`); p.reload(); } catch (e) { toast(e.message, true); } }), btn('Ändern', () => editShare(p, s)),
      btn('Löschen', () => confirm('Freigabe löschen', 'Solange gesperrte Snapshots vorhanden sind, lehnt das System das Löschen ab.', 'Löschen', async () => { await api('DELETE', '/shares/' + name); location.hash = '#/freigaben'; }), 'danger')]),
    panel('Freigabe', shareState(s), h('dl', { class: 'kv' }, h('dt', null, 'Pfad'), h('dd', null, h('code', null, `\\\\${host()}\\${name}`)), h('dt', null, 'Benutzer'), h('dd', null, h('code', null, s.user)), h('dt', null, 'Profil'), h('dd', null, profiles[s.profile]),
      h('dt', null, 'Aufbewahrung'), h('dd', null, s.retention_days + ' Tage'), h('dt', null, 'Belegt'), h('dd', null, bytes(s.used) + (s.quota ? ' von ' + bytes(s.quota) : '')), h('dt', null, 'Quelladressen'), h('dd', null, s.hosts_allow?.join(', ') || 'alle'))),
    panel('Wiederherstellbare Stände', null, lane, table(['Erstellt', 'Anlass', 'Gesperrt bis', '#Umfang', ''], sn.map((x) => [date(x.created), reason[x.name.split('-')[0]] || '', x.locked ? [tag('lock', day(x.retain_until)), h('div', { class: 'small dim' }, left(x.retain_until))] : tag('', 'Frist abgelaufen'), bytes(x.refer),
      w && [btn('Bereitstellen', () => recover(x), 'small'), btn('Verlängern', () => extend(x), 'small')]]), 'Noch kein Snapshot. Der erste entsteht automatisch nach der ersten Sicherung.')));
  }
  await draw();
  return () => document.querySelector('dialog') ? Promise.resolve() : draw({ background: true });
}

// --- audit ---
export async function audit(p) {
  const list = h('div'), res = h('div');
  let tab = 'events', sev = '', text = '', rows = [];
  async function load(before) {
    if (tab === 'access') {
      const l = await get('/audit/access?text=' + encodeURIComponent(text));
      fill(list, l.length ? h('div', { class: 'scroll' }, h('table', null, h('tbody', null, l.map((x) => h('tr', null, h('td', null, h('code', null, x))))))) : h('p', { class: 'dim' }, 'Keine passenden Zugriffe.'));
      return;
    }
    const r = await get(`/audit?limit=100&severity=${sev}&text=${encodeURIComponent(text)}${before ? '&before=' + before : ''}`);
    rows = before ? rows.concat(r) : r;
    fill(list, table(['Zeit', 'Schwere', 'Ereignis', 'Wer', 'Quelle'], rows.map((e) => [h('span', { class: 'small' }, date(e.time)), sevTag(e.severity), e.msg, e.actor || '–', e.source ? h('code', { class: 'nowrap' }, e.source) : '–']), 'Keine passenden Ereignisse.'),
      r.length === 100 && btn('Ältere laden', () => load(rows.at(-1).seq)));
  }
  const run = () => load().catch((e) => fill(list, h('p', { class: 'err' }, e.message)));
  const sevSel = select('sev', '', { '': 'Alle Schweregrade', critical: 'Kritisch', warning: 'Warnung', info: 'Info' });
  sevSel.addEventListener('change', () => { sev = sevSel.value; run(); });
  const q = input('q', '', { type: 'search', placeholder: 'Suchen', 'aria-label': 'Protokoll durchsuchen' });
  let wait;
  q.addEventListener('input', () => { clearTimeout(wait); wait = setTimeout(() => { text = q.value; run(); }, 300); });
  sevSel.style.width = q.style.width = 'auto';
  const tabs = h('div', { class: 'tabs', role: 'tablist' }, [['events', 'Sicherheitsereignisse'], ['access', 'Datenzugriffe']].map(([k, t]) => h('button', { role: 'tab', 'aria-selected': String(k === tab), onclick: (e) => {
    tab = k; for (const b of tabs.children) b.setAttribute('aria-selected', String(b === e.target)); sevSel.hidden = k === 'access'; run();
  } }, t)));
  await load();
  const priv = can('security', 'auditor');
  p.show(head('Protokoll', 'Jeder Eintrag ist mit dem vorherigen verkettet. Änderungen oder Lücken fallen bei der Prüfung auf.', priv && btn('Kette prüfen', async () => {
    fill(res, h('p', { class: 'dim' }, 'Prüft …'));
    try { const v = await get('/audit/verify'); fill(res, h('div', { class: 'note ' + (v.ok ? '' : 'critical') }, v.ok ? `Alle ${num(v.records)} Einträge sind unverändert.` : 'Manipulation erkannt: ' + v.error)); } catch (e) { fill(res, h('p', { class: 'err' }, e.message)); }
  })), res, h('section', { class: 'panel' }, priv && tabs, h('div', { class: 'row' }, sevSel, q), list));
}

// --- users ---
const roleText = { storage: ['Storage-Admin', 'Speicher, Buckets, Schlüssel, Freigaben'], security: ['Security-Admin', 'Benutzer, Alarme, Zertifikat, Updates'], auditor: ['Auditor', 'Nur Lesen, volles Protokoll'] };
const roleBoxes = (sel, only) => h('fieldset', { class: 'panel' }, h('legend', null, 'Rollen'), Object.entries(roleText).filter(([k]) => !only || only.includes(k)).map(([k, [t, d]]) => check(t, box('role', sel?.includes(k), { value: k }), d)));

export async function users(p) {
  const sec = can('security');
  const [us, ts, me] = await Promise.all([can('security', 'auditor') ? get('/users') : [], get('/tokens'), get('/me')]);
  const once = async (name, pw) => { await dialog('Einmalkennwort für ' + name, [h('p', null, 'Bei der ersten Anmeldung wird ein eigenes Kennwort und der zweite Faktor eingerichtet. Das Einmalkennwort wird nur jetzt angezeigt.'), secret('Kennwort', pw)]); p.reload(); };
  const edit = (u) => dialog(u ? 'Benutzer ' + u.name : 'Neuer Benutzer', [!u && field('Benutzername', input('name', '', { required: true })), roleBoxes(u?.roles), u && check('Gesperrt', box('disabled', u.disabled))], { ok: u ? 'Speichern' : 'Anlegen', submit: async (f) => {
    const d = { roles: f.getAll('role') };
    if (u) { await api('PATCH', '/users/' + u.name, { ...d, disabled: f.has('disabled') }); p.reload(); return; }
    return { name: f.get('name'), ...await api('POST', '/users', { ...d, name: f.get('name') }) };
  } }).then((r) => r?.password && once(r.name, r.password));
  p.show(head('Benutzer', 'Alle Konten melden sich mit Kennwort und zweitem Faktor an. Für die Trennung der Aufgaben sollten Storage- und Security-Admin verschiedene Personen sein.', sec && btn('Neuer Benutzer', () => edit(), 'primary')),
    us.length > 0 && panel('Konten', null, table(['Name', 'Rollen', 'Letzte Anmeldung', 'Zustand', ''], us.map((u) => [u.name, u.roles.map((r) => roleText[r][0]).join(', '), date(u.last_login), u.disabled ? tag('critical', 'Gesperrt') : u.must_enroll ? tag('warning', 'Wartet auf Einrichtung') : tag('good', 'Aktiv'),
      sec && [btn('Ändern', () => edit(u), 'small'), btn('Zurücksetzen', () => confirm('Zugang zurücksetzen', `${u.name} richtet Kennwort und zweiten Faktor neu ein. Laufende Sitzungen enden.`, 'Zurücksetzen', async () => (await api('POST', `/users/${u.name}/reset`)).password).then((x) => x && once(u.name, x)), 'small'),
        btn('Löschen', () => confirm('Benutzer löschen', `${u.name} verliert sofort den Zugang.`, 'Löschen', async () => { await api('DELETE', '/users/' + u.name); p.reload(); }), 'small danger')]]), '')),
    panel('Eigenes Konto', btn('Kennwort ändern', () => dialog('Kennwort ändern', [field('Bisheriges Kennwort', input('password', '', { type: 'password', required: true, autocomplete: 'current-password' })), field('Neues Kennwort', input('new_password', '', { type: 'password', required: true, minlength: '12', autocomplete: 'new-password' }))],
      { submit: async (f) => { await api('POST', '/me/password', Object.fromEntries(f)); toast('Kennwort geändert'); } }), 'small'), h('p', null, `${me.name}: ${me.roles.map((r) => roleText[r][0]).join(', ')}`)),
    panel('API-Token', btn('Neues Token', () => dialog('Neues API-Token', [field('Name', input('name', '', { required: true, maxlength: '64' })), field('Gültigkeit in Tagen', input('days', 90, { type: 'number', min: '1', max: '365', required: true })), roleBoxes([], me.roles)],
      { ok: 'Anlegen', submit: (f) => api('POST', '/tokens', { name: f.get('name'), days: Number(f.get('days')), roles: f.getAll('role') }) }).then(async (r) => { if (r?.token) { await dialog('API-Token', [h('p', null, 'Das Token wird nur jetzt angezeigt. Es gehört in den Header „Authorization: Bearer“.'), secret('Token', r.token)]); p.reload(); } }), 'small'),
    table(['Name', 'Besitzer', 'Rollen', 'Gültig bis', ''], ts.map((t) => [t.name, t.owner, t.roles.map((r) => roleText[r][0]).join(', '), day(t.expires), btn('Widerrufen', () => confirm('Token widerrufen', `${t.name} funktioniert danach nicht mehr.`, 'Widerrufen', async () => { await api('DELETE', '/tokens/' + t.id); p.reload(); }), 'small danger')]), 'Keine Token vorhanden.')));
}

// --- system ---
export async function system(p) {
  const priv = can('security', 'auditor'), sec = can('security');
  const [st, n, t, a, s3] = await Promise.all([get('/status'), get('/network'), get('/tls'), priv ? get('/alerts/config') : null, get('/s3/settings')]);
  const { clock, update } = st.system;
  const prog = h('p', { class: 'dim' });
  const file = h('input', { type: 'file', accept: '.immuti', onchange: async () => {
    const f = file.files[0];
    if (!f) return;
    prog.textContent = 'Überträgt und prüft …';
    try { const r = await api('POST', '/update', f, { raw: true }); prog.textContent = `Version ${r.version} ist installiert und wird nach einem Neustart aktiv.`; } catch (e) { prog.textContent = ''; toast(e.message, true); }
  } });
  p.show(head('System'),
    h('div', { class: 'grid2' },
      panel('Software', null, h('dl', { class: 'kv' }, h('dt', null, 'Version'), h('dd', null, update.running), h('dt', null, 'Systempartition'), h('dd', null, update.slot ? update.slot.toUpperCase() : 'nicht installiert (Entwicklung)'), h('dt', null, 'Andere Partition'), h('dd', null, update.other_version || 'leer')),
        update.message && h('div', { class: 'note warning' }, update.message), update.pending && h('div', { class: 'note' }, 'Ein Update ist installiert und wartet auf den Neustart.'),
        sec && update.supported && [field('Update-Paket einspielen', file, 'Nur vom Hersteller signierte, neuere Pakete werden angenommen. Startet die neue Version nicht, kehrt das System selbst zur vorherigen zurück.'), prog],
        can('storage', 'security') && h('div', { class: 'row' }, [['reboot', 'Neu starten'], ['poweroff', 'Herunterfahren']].map(([k, x]) => btn(x, () => confirm(x, 'Laufende Sicherungen werden unterbrochen.', x, async () => { await api('POST', '/power/' + k); toast(x + ' ausgelöst'); }))))),
      panel('Zeit', clock.synced ? tag('good', 'NTS bestätigt') : tag('warning', 'Nicht bestätigt'), h('p', null, 'Sperrfristen richten sich nach der Vertrauenszeit. Sie lässt sich weder hier noch über die Systemuhr verstellen.'),
        h('dl', { class: 'kv' }, h('dt', null, 'Vertrauenszeit'), h('dd', null, date(clock.trusted)), h('dt', null, 'Systemuhr'), h('dd', null, date(clock.wall)), h('dt', null, 'Abgewehrte Eingriffe'), h('dd', null, `${clock.violations} seit dem Start`), clock.last_event && [h('dt', null, 'Letztes Ereignis'), h('dd', null, clock.last_event)]))),
    panel('Netzwerk', can('storage') && btn('Ändern', () => network(p, n), 'small'),
      h('dl', { class: 'kv' }, h('dt', null, 'Hostname'), h('dd', null, n.config.hostname), h('dt', null, 'Aufteilung'), h('dd', null, n.config.links?.length > 1 ? 'Management und Backup-Daten getrennt' : 'gemeinsames Netz')),
      table(['Schnittstelle', 'Link', 'Adressen', 'MAC'], n.interfaces.map((i) => [i.name, i.up ? tag('good', i.speed > 0 ? num(i.speed / 1000, 1) + ' Gbit/s' : 'aktiv') : tag('', 'kein Link'), i.addrs.join(', '), h('code', null, i.mac)]), 'Keine Schnittstellen.')),
    panel('S3-Verschlüsselung', sec && btn(s3.tls12 ? 'TLS 1.2 abschalten' : 'TLS 1.2 zulassen', () => tls12(s3.tls12, p.reload), 'small'),
      h('p', null, s3.tls12 ? 'S3 nimmt TLS 1.3 und TLS 1.2 an.' : 'S3 nimmt nur TLS 1.3 an. Programme auf Windows Server 2019, Windows 10 oder älter brauchen TLS 1.2.')),
    panel('TLS-Zertifikat', [btn('Herunterladen', () => saveCert(t), 'small'), sec && t.self_signed && btn('Neu ausstellen', () => renewCert(t.names.filter((x) => x !== 'localhost'), p.reload), 'small'), sec && btn('Ersetzen', () => dialog('Zertifikat ersetzen', [field('Zertifikat mit Zwischenzertifikaten (PEM)', h('textarea', { name: 'cert', required: true })), field('Privater Schlüssel (PEM)', h('textarea', { name: 'key', required: true }))], { submit: async (f) => { await api('PUT', '/tls', Object.fromEntries(f)); toast('Zertifikat ersetzt'); p.reload(); } }), 'small')],
      h('dl', { class: 'kv' }, h('dt', null, 'Ausgestellt für'), h('dd', null, [...t.names, ...t.ips].join(', ') || t.subject), h('dt', null, 'Gültig bis'), h('dd', null, day(t.not_after)), h('dt', null, 'Art'), h('dd', null, t.self_signed ? 'Selbst signiert' : 'Von einer Zertifizierungsstelle'), h('dt', null, 'SHA-256'), h('dd', null, h('code', null, t.sha256)))),
    a && panel('Alarmierung', sec && [btn('Test senden', async () => { try { const r = await api('POST', '/alerts/test'); const e = Object.entries(r); toast(e.length ? e.map(([k, v]) => `${k}: ${v === 'ok' ? 'gesendet' : v}`).join(', ') : 'Es ist noch kein Ziel eingerichtet', e.some((x) => x[1] !== 'ok')); } catch (e) { toast(e.message, true); } }, 'small'), btn('Ändern', () => alerting(p, a), 'small')],
      h('dl', { class: 'kv' }, h('dt', null, 'Speicherwarnung'), h('dd', null, `ab ${a.capacity_warn} %, kritisch ab ${a.capacity_crit} %`), h('dt', null, 'Syslog'), h('dd', null, a.syslog.addr ? `${a.syslog.addr} (${a.syslog.proto})` : 'nicht eingerichtet'), h('dt', null, 'Webhook'), h('dd', null, a.webhook.url || 'nicht eingerichtet'), h('dt', null, 'E-Mail'), h('dd', null, a.mail.host ? `an ${a.mail.to}` : 'nicht eingerichtet'))));
}

function alerting(p, a) {
  return dialog('Alarmierung', [
    h('div', { class: 'cols' }, field('Speicherwarnung ab %', input('warn', a.capacity_warn, { type: 'number' })), field('Kritisch ab %', input('crit', a.capacity_crit, { type: 'number' })), field('Webhook und E-Mail ab', select('min', a.min_severity, { critical: 'Kritisch', warning: 'Warnung', info: 'Info' }))),
    h('div', { class: 'cols' }, field('Syslog-Ziel', input('saddr', a.syslog.addr, { placeholder: 'siem.firma.de:6514' }), 'Erhält alle Ereignisse'), field('Protokoll', select('sproto', a.syslog.proto || 'tls', { tls: 'TLS', tcp: 'TCP', udp: 'UDP' }))),
    h('div', { class: 'cols' }, field('Webhook-Adresse', input('hook', a.webhook.url, { placeholder: 'https://' })), field('Signaturschlüssel', input('hsec', '', { type: 'password', autocomplete: 'off', placeholder: 'unverändert' }))),
    h('div', { class: 'cols' }, field('Mailserver', input('mhost', a.mail.host)), field('Port', input('mport', a.mail.port || 587, { type: 'number' })), field('Verschlüsselung', select('mtls', a.mail.tls || 'starttls', { starttls: 'STARTTLS', tls: 'TLS' }))),
    h('div', { class: 'cols' }, field('Mail-Benutzer', input('muser', a.mail.user, { autocomplete: 'off' })), field('Mail-Kennwort', input('mpass', '', { type: 'password', autocomplete: 'off', placeholder: 'unverändert' }))),
    h('div', { class: 'cols' }, field('Absender', input('from', a.mail.from)), field('Empfänger', input('to', a.mail.to), 'Mehrere mit Komma trennen'))],
  { submit: async (f) => {
    const g = (k) => f.get(k).trim();
    await api('PUT', '/alerts/config', { capacity_warn: Number(g('warn')), capacity_crit: Number(g('crit')), min_severity: g('min'), syslog: { addr: g('saddr'), proto: g('sproto') }, webhook: { url: g('hook'), secret: g('hsec') }, mail: { host: g('mhost'), port: Number(g('mport')), tls: g('mtls'), user: g('muser'), pass: g('mpass'), from: g('from'), to: g('to') } });
    p.reload();
  } });
}

function network(p, n) {
  const c = n.config, split = (c.links?.length || 0) > 1;
  const names = n.interfaces.map((i) => i.name).filter((x) => !x.startsWith('bond'));
  const of = (r) => c.links?.find((l) => l.role === r) || { members: r === 'data' ? names.slice(1, 2) : names.slice(0, 1), dhcp: true };
  const part = (r, title) => { const l = of(r); return h('fieldset', { class: 'panel' }, h('legend', null, title),
    h('div', { class: 'cols' }, field('Schnittstellen', input(r + '-if', l.members.join(' ')), 'Mehrere bilden einen Bond'), field('Bond-Modus', select(r + '-bond', l.bond_mode || '802.3ad', { '802.3ad': 'LACP (802.3ad)', 'active-backup': 'Aktiv/Reserve' }))),
    check('Adresse per DHCP', box(r + '-dhcp', l.dhcp)),
    h('div', { class: 'cols' }, field('Adresse', input(r + '-addr', l.address, { placeholder: '192.168.1.10/24' })), field('Gateway', input(r + '-gw', l.gateway)), field('MTU', input(r + '-mtu', l.mtu || 1500, { type: 'number' })))); };
  const one = part('all', 'Netzwerk'), two = h('div', { class: 'stack' }, part('management', 'Management (Web-Konsole)'), part('data', 'Backup-Daten (S3 und SMB)'));
  const sw = box('split', split, { onchange: () => { one.hidden = sw.checked; two.hidden = !sw.checked; } });
  one.hidden = split; two.hidden = !split;
  return dialog('Netzwerk', [h('div', { class: 'note warning' }, 'Eine falsche Adresse trennt diese Verbindung. An der lokalen Konsole lässt sich das Netzwerk jederzeit neu einrichten.'),
    h('div', { class: 'cols' }, field('Hostname', input('hostname', c.hostname, { required: true })), field('DNS-Server', input('dns', (c.dns || []).join(' ')))), check('Management und Backup-Daten trennen', sw, 'Die Web-Konsole ist dann nur im Management-Netz erreichbar, S3 und SMB nur im Datennetz.'), one, two],
  { submit: async (f) => {
    const link = (r) => { const m = f.get(r + '-if').split(/[\s,]+/).filter(Boolean), dhcp = f.has(r + '-dhcp'); return { role: r, members: m, bond_mode: m.length > 1 ? f.get(r + '-bond') : '', dhcp, address: dhcp ? '' : f.get(r + '-addr').trim(), gateway: dhcp ? '' : f.get(r + '-gw').trim(), mtu: Number(f.get(r + '-mtu')) }; };
    await api('PUT', '/network', { hostname: f.get('hostname'), dns: f.get('dns').split(/[\s,]+/).filter(Boolean), links: f.has('split') ? [link('management'), link('data')] : [link('all')] });
    toast('Übernommen'); p.reload();
  } });
}
