# Abnahmebericht

Stand: 22.12.2026, Version 1.0.0. Geprüft wurde das fertige Image in einer virtuellen Maschine (QEMU ohne Hardwarebeschleunigung) mit
echtem ZFS 2.2.2, sechs virtuellen Festplatten zu 8 GB (RAIDZ2 aus fünf, ein Hot-Spare) und zwei virtuellen NVMe als Schreibpuffer.

**Kein Teil lief bisher auf echter Serverhardware, gegen Veeam oder gegen einen Windows Server.** Vor dem produktiven Einsatz sind
die Prüfungen im Abschnitt „Noch durchzuführen“ nötig, ebenso eine unabhängige Sicherheitsprüfung.

## Abnahmekriterien

| Nr. | Ergebnis | Nachweis |
|---|---|---|
| AK-01 S3-Job mit Compliance-Sperre | **Teilweise.** Mit boto3 und Restic bestanden, mit Veeam offen | `s3_test.py`, 43 Prüfungen |
| AK-02 Löschen und Überschreiben vor Fristende scheitert | **Bestanden** über S3, REST-API der Konsole, Dienstkonto und einfache Befehle als root (`rm`, `mv`, `truncate`, `chmod`, `zfs destroy`) | `s3_test.py`, `vm_accept.py attack` |
| AK-03 Uhr verstellt | **Bestanden.** Uhr auf 2040 gestellt: Sperren halten, Uhr wird zurückgestellt, Vorfall protokolliert | `vm_accept.py attack` |
| AK-04 Platte im Betrieb entfernt | **In der VM bestanden.** Nach 5 bis 9 s in der Konsole sichtbar (Grenze 30 s), Hot-Spare übernimmt, kein fehlgeschlagener Zugriff | `vm_accept.py disk` |
| AK-05 Vollsicherung mit Windows Server Backup | **Offen.** Kein Windows Server verfügbar. Dateizugriffe über verschlüsseltes SMB3 mit `smbclient` geprüft | Prüfplan unten |
| AK-06 Snapshots nach Angriff intakt, Recovery unter 2 min | **Bestanden** mit nachgestelltem Angriff und 16 MB Testdaten: Recovery-Freigabe nach 4 s nutzbar | `smb_test.py`, 12 Prüfungen |

Zusätzlich in der VM bestanden: vier Arten gefälschter Update-Pakete abgelehnt, Update von 1.0.0 auf 1.0.1 mit Neustart, danach Daten,
Sperren und Protokollkette unverändert; ältere Version abgelehnt; eine absichtlich
defekte Version 1.0.2 fiel nach drei Startversuchen ohne Eingriff auf 1.0.1 zurück (`vm_update.py`). Einmalcode bei verlorenem
Administrator (`tui_test.py`) und Entsperren mit dem Wiederherstellungsschlüssel funktionieren.

Das Produktions-Image ohne Testzugang startet, bietet auf der zweiten seriellen Schnittstelle keine Shell und besteht die S3- und
SMB-Prüfungen ebenfalls. Die Prüfungen mit Root-Befehlen, Plattenausfall und Updates liefen auf Test-Images mit zusätzlicher Root-Shell;
danach kamen nur noch Anzeigetexte und die Fehlermeldung bei falschem Wiederherstellungsschlüssel dazu.

**Version 1.1.0 (01.01.2027):** Geführte Einrichtung, TLS 1.2 auf Wunsch, Zertifikat und Aufräumen alter Versionen sind dazugekommen.
Im fertigen Image in QEMU bestand `connect_test.py` alle 17 Prüfungen, darunter Restic 0.20.0 und Kopia 0.23.1. Das Aufräumen nach
Fristende prüft ein Go-Test mit vorgestellter Uhr. Die übrigen Abnahmeprüfungen wurden mit 1.1.0 nicht wiederholt.

## Anforderungen

| Nr. | Stand |
|---|---|
| F-01 S3-API, TLS 1.3, Multipart | Umgesetzt und geprüft. TLS 1.2 in der Konsole zuschaltbar. Nur Pfad-Adressierung, keine Bucket-Policies; statt Lifecycle-Regeln eine feste Frist je Bucket für alte Versionen |
| F-02, F-03 Object Lock, sofort gesperrt | Umgesetzt und geprüft, auch Abbruch während des Schreibens |
| F-04 Buckets und Schlüssel je Mandant | Umgesetzt und geprüft. Der Mandant ist ein Ordnungsmerkmal, getrennt wird über Schlüssel und Bucket |
| F-05 Veeam SOSAPI | Umgesetzt nach öffentlich bekanntem Format, nicht mit Veeam geprüft |
| F-05a bis F-05c SMB3, Snapshots, getrennte Konten | Umgesetzt und geprüft. Nur NTLMv2, **kein Kerberos und kein Beitritt zu Active Directory** |
| F-05d Profil für Windows Server Backup | Umgesetzt, Wirkung mit Windows offen |
| F-06, F-07 schreibgeschütztes System ohne SSH | Umgesetzt und geprüft |
| F-08 manipulationssichere Zeit | Umgesetzt. Der Abgleich mit echten NTS-Servern war in der Testumgebung nicht erreichbar und ist **ungeprüft** |
| F-09 lokale Konsole | Umgesetzt und geprüft |
| F-10 Dashboard | Umgesetzt. SMART-Werte nur mit virtuellen Platten geprüft |
| F-11 MFA und Rollen | Umgesetzt und geprüft mit TOTP. **WebAuthn fehlt** |
| F-12, F-12a Verwaltung im Browser | Umgesetzt und geprüft |
| F-13 signierte A/B-Updates | Umgesetzt und geprüft, siehe oben. Secure Boot mit eigenem Zertifikat ungeprüft |
| F-14 Alarme per Syslog, Webhook, E-Mail | Umgesetzt und mit einfachen Testempfängern geprüft (`alert_test.py`) |
| F-15 Cluster mit 2 bis 4 Knoten (SOLL) | **Nicht umgesetzt** |
| F-16 RAIDZ2/3, Selbstheilung, Hot-Spare | Umgesetzt. RAIDZ2 und Spare geprüft, RAIDZ3 nicht |
| F-17 Köder (KANN) | Umgesetzt für Buckets und Freigaben, für Buckets geprüft |
| 1,0 GB/s je Knoten | **Ungeprüft**, braucht echte Hardware. `test/perf_test.py` misst es |
| Verschlüsselung | AES-256-GCM im Pool, TLS 1.3 (S3 auf Wunsch auch 1.2), SMB3-Verschlüsselung erzwungen. TPM-Versiegelung ungeprüft |
| Einrichtung in 15 min | Pool und Administrator über die API in 15 s. Das Aufspielen auf echte Hardware kommt dazu |
| DSGVO, NIS2, ISO 27001 | Technische Grundlagen vorhanden (Protokoll, Rollen, Verschlüsselung). Eine Bewertung oder Zertifizierung ist nicht erfolgt |

## Noch durchzuführen

### AK-05: Windows Server 2022 und 2025

Es gibt Berichte aus älteren Samba-Versionen (2016, 2018), nach denen Windows Server Backup auf Samba-Freigaben scheitern kann,
weil Windows die VHDX-Datei mit einer Funktion öffnet, die Samba nicht kennt. Ob das mit Samba 4.19 noch gilt, zeigt nur dieser Test.
**Er sollte als Erstes laufen, weil davon der ganze SMB-Teil abhängt.** Ausweg bei einem Fehlschlag: das Backup zunächst lokal
schreiben und kopieren, oder ein iSCSI-Ziel ergänzen.

1. Freigabe mit Profil „Windows Server Backup“ anlegen, Ruhezeit 10 Minuten.
2. `wbadmin start backup` mit dem angezeigten Befehl ausführen. Erwartet: Erfolg, danach Snapshot „automatisch“.
3. Sicherung am Folgetag wiederholen. Erwartet: zweiter Snapshot, der erste unverändert.
4. Mit dem Freigabe-Konto alle Dateien überschreiben und löschen, danach den ersten Stand bereitstellen.
5. Von der Recovery-Freigabe eine einzelne Datei und auf einem leeren Rechner das ganze System wiederherstellen (Bare Metal).

### Veeam

0. **Programm anbinden** in der Konsole durchlaufen, bei Veeam auf Windows Server 2019 vorher TLS 1.2 zulassen.
1. Backup-Job mit Unveränderbarkeit gegen einen Bucket, Regel „Ältere löschen“ und GFS über mehrere Zyklen.
2. „Aus Datenträger löschen“ für einen gesperrten Punkt. Erwartet: Fehlermeldung in Veeam.
3. Vollständige Wiederherstellung einer VM. SOSAPI: Kapazität wird in Veeam angezeigt.

### Hardware

1. Platte bei laufender Sicherung ziehen, Zeit bis zur Anzeige messen, neue Platte einsetzen und ersetzen.
2. Stromausfall während einer Sicherung, danach Konsistenzprüfung.
3. Durchsatz mit `test/perf_test.py`, Ziel mindestens 1,0 GB/s.
4. NTS-Bestätigung in der Konsole, TPM: Systemplatte in einem anderen Server darf den Pool nicht öffnen.
