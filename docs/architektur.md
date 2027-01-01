# Architektur

```
Veeam, Restic ── S3 :9000 (TLS) ──────┐
Browser, API ─── HTTPS :443 ──────────┤  serve   ohne Rechte, AppArmor, eigene Sandbox
                                      │    │ schmale Schnittstelle, Unix-Socket
Windows Server ─ SMB3 :445 ─ smbd     └─ guard   root: Sperren, ZFS, Uhr, Protokoll, Updates
                               │              │
                               └──── ZFS-Pool, AES-256-GCM, RAIDZ2/3 ────┘
```

Alles, was aus dem Netz erreichbar ist, läuft ohne Rechte. Nur `guard` kann Sperren setzen, und seine Schnittstelle kennt keinen
Befehl, der eine laufende Frist verkürzt oder aufhebt. Eine Lücke in Web-Konsole oder S3-Teil reicht deshalb nicht, um Daten zu löschen.

## Unveränderbarkeit

**S3.** Jede Objektversion ist eine Datei. Bevor der Client die Erfolgsmeldung bekommt, übergibt `guard` die Datei an root, schreibt
die Frist in ein nur für den Kernel-Administrator änderbares Attribut und setzt das Immutable-Flag. Ein Zeitfenster zwischen „geschrieben“
und „gesperrt“ gibt es für bestätigte Objekte nicht. Beim Start prüft `guard`, dass Kernel und Dateisystem die Sperre
wirklich durchsetzen. Schlägt das fehl, nimmt S3 keine Daten an. GOVERNANCE wird angenommen, die Umgehung aber immer abgelehnt.

**Alte Versionen.** Programme wie Restic setzen keine Sperrfrist und entfernen alte Versionen nicht. Für solche Buckets setzt Immuti
die Frist selbst und löscht eine Version erst, wenn ihre Sperre abgelaufen ist und sie seit der eingestellten Zahl von Tagen ersetzt
oder gelöscht ist. Ein Schlüssel ohne das Recht zum endgültigen Löschen kann bis dahin nur ausblenden. Diese zweite Regel setzt
`serve` durch, nicht `guard`: Sie schützt vor einem gestohlenen Schlüssel, die Sperrfrist auch vor einer Lücke in `serve`.

**Verschlüsselung der Verbindung.** Web-Konsole und S3 nehmen TLS 1.3 an. Ein Security-Admin kann für S3 zusätzlich TLS 1.2 zulassen,
dann nur mit ECDHE und AES-GCM oder ChaCha20. Abgelehnte ältere Programme erscheinen im Protokoll.

**SMB.** Jede Freigabe ist ein eigenes ZFS-Dataset mit eigenem Konto. Nach jeder Sicherung entsteht ein Snapshot mit Frist und
ZFS-Hold. Das Snapshot-Verzeichnis ist über SMB nicht erreichbar. Der jeweils neueste Snapshot bleibt auch nach Fristende erhalten.
Bis zum Snapshot sind SMB-Daten veränderbar. Das liegt am Verfahren von Windows Server Backup, das seine Dateien fortschreibt.

**Zeit.** Fristen hängen an einer eigenen Uhr. Sie läuft mit dem Monotonzähler des Kernels weiter und darf nach einem Neustart nur
vorspringen, wenn mehrere NTS-authentifizierte Zeitserver das bestätigen. Die Zeitserver stehen fest im signierten Image. Wird die
Systemuhr verstellt, setzt `guard` sie zurück und meldet einen kritischen Vorfall.

**System.** Das Root-Dateisystem ist schreibgeschützt und über dm-verity an den signierten Kernel gebunden. Es gibt keinen
SSH-Dienst, keine Anmeldung, keine Rettungsshell, kein Python und kein Perl.

**Protokoll.** Jeder Eintrag enthält den Hash des vorigen. Lücken und Änderungen fallen bei der Prüfung auf. Für Revisionssicherheit
sollte das Protokoll zusätzlich per Syslog an ein anderes System gehen.

## Grenzen

Ehrlich benannt, damit sie in die Risikobetrachtung einfließen:

- **Physischer Zugriff.** Wer Platten ausbaut, überschreibt oder das Gerät von einem fremden Medium startet, kann Daten vernichten,
  aber bei vorhandenem TPM nicht lesen. Schutz: Serverraum, UEFI-Kennwort, Secure Boot, abgeschottetes IPMI.
- **Ohne TPM** liegt der Pool-Schlüssel auf der Systemplatte. Dann schützt die Verschlüsselung nur Datenplatten, die ohne Systemplatte abhandenkommen.
- **Kernel oder guard übernommen.** Wer Code als root ausführt, stößt auf Immutable-Flag und Hold, kann sie mit Fachwissen aber
  entfernen oder den Pool zerstören. Es gibt keinen vorgesehenen Weg dorthin, eine Sicherheitslücke in Kernel, Samba oder guard bliebe
  aber einer. Schutz: Updates zeitnah einspielen, eine zweite Kopie an einem anderen Ort halten.
- **Update-Schlüssel.** Wer ihn besitzt, kann beliebige Software auf die Geräte bringen.
