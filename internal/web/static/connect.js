// Guided setup: one bucket and key, or one share, per backup program, plus the values to enter there.
import { h, get, api, toast, btn, panel, head, field, input, dialog, confirm, secret, tag, day } from './lib.js';
import { can } from './app.js';

const bare = (a) => a.split('/')[0];
const wrap = (a) => a.includes(':') ? `[${a}]` : a;

// target finds the address for backup programs. With separate networks S3 is
// not reachable at the address the console is opened with.
export async function target(st) {
  const port = st.s3_address.split(':').pop(), n = await get('/network');
  const data = (n.config.links || []).length > 1 && n.config.links.find((l) => l.role === 'data');
  let name = location.hostname.replace(/^\[|\]$/g, '');
  if (data) {
    const dev = data.members.length > 1 ? 'bond-data' : data.members[0];
    const addrs = (n.interfaces.find((i) => i.name === dev)?.addrs || []).map(bare).filter((a) => !a.startsWith('fe80:'));
    name = (data.address && bare(data.address)) || addrs.find((a) => !a.includes(':')) || addrs[0] || name;
  }
  return { name, port, hostport: `${wrap(name)}:${port}`, url: `https://${wrap(name)}:${port}` };
}

const covers = (t, name) => name.includes(':') || /^[\d.]+$/.test(name) ? t.ips.includes(name) : t.names.some((n) => n.toLowerCase() === name.toLowerCase() || (n.startsWith('*.') && name.toLowerCase().split('.').slice(1).join('.') === n.slice(2).toLowerCase()));
const colons = (x) => x.match(/../g).join(':');
const li = (...x) => h('li', null, x);
const c = (x) => h('code', null, x);
const pre = (x) => secret('Befehl', x);
const daysField = (hint, min = 1) => field('Schutzdauer in Tagen', input('days', 30, { type: 'number', min: String(min), max: '3650', required: true }), hint);
const keepHint = 'So lange bleiben gelöschte und überschriebene Dateien mindestens wiederherstellbar. Der Speicherbedarf wächst mit der Dauer.';

// request: settings of bucket and key. steps: what to do in the program.
const apps = [
  { id: 'veeam', name: 'Veeam Backup & Replication', text: 'Veeam setzt die Sperrfrist selbst und räumt selbst auf.', bucket: 'veeam',
    request: () => ({ default_days: 0, keep_days: 0, no_purge: false }),
    steps: (x) => [
      li('In Veeam ', c('Backup Infrastructure > Backup Repositories > Add Repository > Object Storage > S3 Compatible'), ' wählen.'),
      li('Service Point, Region und Zugangsdaten von oben eintragen. Zeigt Veeam eine Zertifikatswarnung, den Fingerabdruck vergleichen und bestätigen. SHA-1: ', c(x.tls.sha1.toUpperCase()), ', SHA-256: ', c(x.tls.sha256.toUpperCase())),
      li('Den Bucket ', c(x.bucket), ' wählen und darin einen Ordner anlegen.'),
      li(h('b', null, 'Make recent backups immutable for'), ' einschalten, 1 bis 999 Tage. Ohne diese Einstellung sind die Sicherungen nicht gesperrt.'),
      li('Den Bucket ausschließlich mit Veeam nutzen und hier keine Standardaufbewahrung eintragen.')],
    url: 'Service Point' },
  { id: 'wsb', name: 'Windows Server Backup', text: 'Sichert über eine SMB-Freigabe. Immuti sperrt nach jeder Sicherung einen Stand.', smb: true },
  { id: 'commvault', name: 'Commvault', text: 'Commvault setzt die Sperrfrist selbst. Immuti entfernt übrig gebliebene alte Versionen.', bucket: 'commvault',
    request: () => ({ default_days: 0, keep_days: 7, no_purge: false }),
    steps: (x) => [
      li('Im Command Center Cloud-Speicher vom Typ ', c('S3 Compatible Storage'), ' mit den Werten von oben anlegen, Bucket ', c(x.bucket), '.'),
      li('Beim Speicher unter ', c('Configuration > Immutability'), ' den Schalter ', c('Storage lock'), ' einschalten und die Frist festlegen. Das lässt sich in Commvault nicht zurücknehmen.')],
    url: 'Service host' },
  { id: 'restic', name: 'Restic', text: 'Restic kennt keine Sperrfristen, Immuti setzt sie für jede Datei.', bucket: 'restic',
    fields: () => daysField(keepHint), request: (d) => ({ default_days: d, keep_days: d, no_purge: true }),
    steps: (x) => [
      li('Zertifikat herunterladen und auf dem Rechner ablegen, der gesichert wird.'),
      li('Zugangsdaten setzen: ', c('AWS_ACCESS_KEY_ID'), ' und ', c('AWS_SECRET_ACCESS_KEY'), '.'),
      li(pre(`restic --cacert immuti.crt -r s3:${x.to.url}/${x.bucket} init`)),
      li(c('forget'), ' und ', c('prune'), ' funktionieren wie gewohnt. Der Platz wird erst nach der Schutzdauer frei.')] },
  { id: 'kopia', name: 'Kopia', text: 'Kopia setzt und verlängert die Sperrfrist selbst.', bucket: 'kopia',
    fields: () => daysField(keepHint, 2), request: (d) => ({ default_days: 0, keep_days: d, no_purge: true }),
    steps: (x) => [
      li('Zertifikat herunterladen und auf dem Rechner ablegen, der gesichert wird.'),
      li(pre(`kopia repository create s3 --bucket=${x.bucket} --endpoint=${x.to.hostport} --region=us-east-1 --access-key=${x.access} --secret-access-key=<Secret Key> --root-ca-pem-path=immuti.crt --retention-mode=COMPLIANCE --retention-period=${x.days * 24}h`)),
      li('Damit weiter benötigte Daten gesperrt bleiben: ', pre('kopia maintenance set --extend-object-locks=true'))] },
  { id: 'pbs', name: 'Proxmox Backup Server', text: 'Ab Version 4 als S3-Datastore. Immuti setzt die Sperrfrist für jede Datei.', bucket: 'proxmox',
    fields: () => daysField(keepHint), request: (d) => ({ default_days: d, keep_days: d, no_purge: true }),
    steps: (x) => [
      li('Einen S3-Endpunkt anlegen: Endpunkt ', c(x.to.name), ', Port ', c(x.to.port), ', Region ', c('us-east-1'), ', Path Style eingeschaltet.'),
      li('Als Fingerabdruck eintragen: ', c(colons(x.tls.sha256))),
      li('Einen Datastore vom Typ S3 mit dem Bucket ', c(x.bucket), ' anlegen. Er braucht zusätzlich einen lokalen Cache.')] },
  { id: 'other', name: 'Anderes Programm mit S3', text: 'Immuti setzt die Sperrfrist. Passt für Programme ohne eigene Object-Lock-Einstellung.', bucket: 'backup',
    fields: () => daysField(keepHint), request: (d) => ({ default_days: d, keep_days: d, no_purge: true }),
    steps: (x) => [
      li('Als Ziel ', c('S3-kompatibel'), ' oder ', c('Custom S3'), ' wählen und die Werte von oben eintragen.'),
      li('Adressierung auf ', c('path-style'), ' stellen, Signatur auf Version 4.'),
      li('Prüft das Programm das Zertifikat, das heruntergeladene Zertifikat dort als vertrauenswürdig hinterlegen.'),
      li('Hat das Programm eine eigene Einstellung für Object Lock, dann deren Frist nutzen und die Standardaufbewahrung des Buckets auf 0 stellen.')] },
];

// shareReady shows the credentials of a new share, which exist only now.
export function shareReady(r, host) {
  const path = `\\\\${host}\\${r.name}`;
  return dialog('Freigabe ist bereit', [
    h('p', null, 'Das Kennwort wird nur jetzt angezeigt.'),
    secret('Pfad', path), secret('Benutzer', r.user), secret('Kennwort', r.password),
    r.profile === 'wsb' && h('ol', { class: 'steps' },
      li('Auf dem Windows-Server das Feature ', c('Windows Server-Sicherung'), ' installieren: ', pre('Install-WindowsFeature Windows-Server-Backup')),
      li('In der Windows Server-Sicherung ', c('Sicherungszeitplan'), ' wählen, als Ziel ', c('Auf einem freigegebenen Netzwerkordner sichern'), ', und Pfad, Benutzer und Kennwort eintragen.'),
      li('Oder einmalig in der PowerShell als Administrator. Der Befehl sichert alle für Windows nötigen Laufwerke: ',
        pre(`wbadmin start backup "-backupTarget:${path}" -allCritical -systemState -vssFull "-user:${r.user}" "-password:<Kennwort>" -quiet`)),
      li('Nach der ersten Sicherung unter ', h('a', { href: '#/freigaben/' + r.name, onclick: (e) => e.target.closest('dialog').close() }, 'SMB-Freigaben'), ' prüfen, ob ein Stand mit dem Anlass „nach Sicherungsende“ erscheint. Er entsteht, wenn die Ruhezeit vorbei ist.')),
  ], { ok: 'Fertig', submit: () => {}, locked: true });
}

export function saveCert(t) {
  const a = h('a', { href: 'data:application/x-pem-file,' + encodeURIComponent(t.pem), download: 'immuti.crt' });
  document.body.append(a); a.click(); a.remove();
}

export function renewCert(names, done) {
  return dialog('Zertifikat neu ausstellen', [
    h('p', null, 'Das neue Zertifikat gilt für alle aktuellen Adressen dieses Servers. Programme, die den bisherigen Fingerabdruck gespeichert haben, müssen das neue Zertifikat bestätigen. Auch der Browser warnt einmal.'),
    field('Zusätzliche Namen', input('names', names.join(' '), { placeholder: 'immuti.firma.local' }), 'DNS-Namen oder Adressen, mit Leerzeichen getrennt')],
  { ok: 'Neu ausstellen', submit: async (f) => { await api('POST', '/tls/renew', { names: f.get('names').split(/[\s,;]+/).filter(Boolean) }); toast('Zertifikat neu ausgestellt'); done(); } });
}

export const tls12 = (on, done) => on
  ? confirm('TLS 1.2 abschalten', 'Programme auf Windows Server 2019 oder Windows 10 und älter erreichen S3 danach meist nicht mehr.', 'Abschalten', async () => { await api('PUT', '/s3/settings', { tls12: false }); done(); })
  : dialog('TLS 1.2 zulassen', h('p', null, 'Gilt nur für S3, und nur mit sicheren Verfahren (ECDHE mit AES-GCM oder ChaCha20). Programme mit TLS 1.3 nutzen es weiterhin. Die Web-Konsole bleibt bei TLS 1.3.'), { ok: 'Zulassen', submit: async () => { await api('PUT', '/s3/settings', { tls12: true }); done(); } });

export async function connect(p) {
  const [st, t, s3] = await Promise.all([get('/status'), get('/tls'), get('/s3/settings')]);
  const top = head('Programm anbinden', 'Legt das Ziel passend zum Backup-Programm an und zeigt, was dort einzutragen ist.');
  if (!st.system.pool.exists) return p.show(top, h('p', null, 'Zuerst wird ein Speicherpool gebraucht.'), h('div', null, h('a', { class: 'btn primary', href: '#/speicher' }, 'Speicher einrichten')));
  const to = await target(st), sec = can('security'), fits = covers(t, to.name);
  const need = (x) => h('span', { class: 'small dim' }, x);

  const startShare = (a) => dialog(a.name, [h('p', null, a.text),
    field('Name der Freigabe', input('name', '', { required: true, pattern: '[a-z0-9][a-z0-9\\-]{1,30}[a-z0-9]' }), 'Am besten der Name des Windows-Servers in Kleinbuchstaben. Jeder Server braucht eine eigene Freigabe.'),
    h('div', { class: 'cols' }, field('Aufbewahrung in Tagen', input('days', 30, { type: 'number', min: '1', max: '3650', required: true }), 'So lange ist jeder Stand gesperrt.'),
      field('Ruhezeit in Minuten', input('idle', 10, { type: 'number', min: '1', max: '720', required: true }), 'Ohne Schreibzugriff gilt die Sicherung als beendet.')),
    field('Speicherlimit in TB', input('quota', '', { inputmode: 'decimal', placeholder: 'kein Limit' }), 'Gesperrte Daten lassen sich vor Fristende nicht löschen. Ein Limit schützt die übrigen Sicherungen.')],
  { ok: 'Anlegen', submit: async (f) => {
    const s = { name: f.get('name'), profile: 'wsb', retention_days: Number(f.get('days')), idle_minutes: Number(f.get('idle')), quota: Math.round((parseFloat(f.get('quota').replace(',', '.')) || 0) * 1e12) };
    return { ...await api('POST', '/shares', { share: s }), name: s.name, profile: 'wsb' };
  } }).then(async (r) => {
    if (!r?.password) return;
    await shareReady(r, to.name);
    if (location.hash === '#/anbinden') location.hash = '#/freigaben/' + r.name;
  });

  const start = (a) => a.smb ? startShare(a) : dialog(a.name, [h('p', null, a.text),
    field('Name für Bucket und Schlüssel', input('name', a.bucket, { required: true, pattern: '[a-z0-9][a-z0-9.\\-]{1,61}[a-z0-9]' }), 'Kleinbuchstaben, Ziffern, Punkt und Bindestrich'),
    a.fields?.(),
    field('Speicherlimit in TB', input('quota', '', { inputmode: 'decimal', placeholder: 'kein Limit' }), 'Gesperrte Daten lassen sich vor Fristende nicht löschen. Ein Limit schützt die übrigen Sicherungen.')],
  { ok: 'Anlegen', submit: async (f) => {
    const days = Number(f.get('days') || 0);
    const r = await api('POST', '/connections', { name: f.get('name'), quota: Math.round((parseFloat(f.get('quota').replace(',', '.')) || 0) * 1e12), ...a.request(days) });
    return { ...r, days };
  } }).then(async (r) => {
    if (!r?.secret) return;
    const x = { ...r, to, tls: t };
    await dialog(a.name + ' einrichten', [
      h('p', null, 'Bucket und Schlüssel sind angelegt. Der Secret Key wird nur jetzt angezeigt.'),
      secret(a.url || 'Endpunkt', to.url), secret('Region', 'us-east-1'), secret('Bucket', r.bucket), secret('Access Key', r.access), secret('Secret Key', r.secret),
      h('div', { class: 'row' }, btn('Zertifikat herunterladen', () => saveCert(t), 'small')),
      h('ol', { class: 'steps' }, a.steps(x))], { ok: 'Fertig', submit: () => {}, locked: true });
    location.hash = '#/buckets';
  });

  p.show(top,
    panel('Voraussetzungen für S3-Programme', null, h('dl', { class: 'kv' },
      h('dt', null, 'Adresse'), h('dd', null, c(to.url)),
      h('dt', null, 'Zertifikat'), h('dd', null, h('div', { class: 'row' }, fits ? tag('good', 'Passt zur Adresse') : tag('warning', `Gilt nicht für ${to.name}`), btn('Herunterladen', () => saveCert(t), 'small'),
        !fits && t.self_signed && (sec ? btn('Neu ausstellen', () => renewCert([to.name], p.reload), 'small') : need('Ein Security-Admin kann es neu ausstellen.')),
        !fits && !t.self_signed && need('Unter System ein Zertifikat für diese Adresse hinterlegen.'))),
      h('dt', null, 'TLS 1.2'), h('dd', null, h('div', { class: 'row' }, s3.tls12 ? tag('', 'Zugelassen') : tag('', 'Aus, nur TLS 1.3'),
        sec ? btn(s3.tls12 ? 'Abschalten' : 'Zulassen', () => tls12(s3.tls12, p.reload), 'small') : need('Ein Security-Admin kann das ändern.')),
        h('div', { class: 'small dim' }, 'Nötig, wenn das Backup-Programm auf Windows Server 2019, Windows 10 oder älter läuft. Diese Systeme beherrschen kein TLS 1.3.')))),
    panel('Backup-Programm wählen', null, h('div', { class: 'apps' }, apps.map((a) => h('button', { type: 'button', class: 'app', onclick: () => start(a) }, h('b', null, a.name), h('span', null, a.text))))));
}
