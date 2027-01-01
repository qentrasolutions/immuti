# Betrieb

## Backup-Programm anbinden

**Programm anbinden** in der Konsole öffnen, das Programm wählen und einen Namen vergeben. Immuti legt das Ziel passend an
und zeigt alle Werte samt Schritten für das Programm. Zugangsdaten erscheinen nur einmal. Windows Server Backup nutzt eine
SMB-Freigabe, siehe unten, alle anderen S3:

| Programm | Wer setzt die Sperrfrist | Alte Versionen entfernt | Geprüft |
|---|---|---|---|
| Veeam Backup & Replication | Veeam | Veeam | nein, nur die Schnittstelle |
| Commvault | Commvault (*Storage lock*) | Commvault, Rest nach 7 Tagen Immuti | nein |
| Kopia | Kopia | Immuti nach der Schutzdauer | ja, 0.23.1 |
| Restic | Immuti | Immuti nach der Schutzdauer | ja, 0.20.0 |
| Proxmox Backup Server ab 4 | Immuti | Immuti nach der Schutzdauer | nein |
| Andere mit S3 | Immuti | Immuti nach der Schutzdauer | je Programm testen |

Voraussetzung ist, dass das Programm einen eigenen S3-Endpunkt mit Pfad-Adressierung und Signatur Version 4 erlaubt.

### Vorher prüfen

- **TLS 1.2.** S3 nimmt ab Werk nur TLS 1.3 an. Windows Server 2019, Windows 10 und ältere beherrschen das nicht. Läuft das
  Backup-Programm, bei Veeam auch ein Gateway-Server, auf so einem System, unter **Programm anbinden** oder **System** TLS 1.2 zulassen.
  Die Einstellung wirkt sofort. Lehnt Immuti ein Programm deshalb ab, steht das im Protokoll.
- **Zertifikat.** Das mitgelieferte Zertifikat gilt für die Adressen, die das Gerät beim ersten Start hatte. Meldet die Konsole, dass es
  nicht zur Adresse passt, **Neu ausstellen** wählen oder unter **System** ein eigenes hinterlegen.

### Veeam

Im Bucket keine Standardaufbewahrung und kein Aufräumen alter Versionen einstellen, beides stört Veeam. Die Sperre entsteht erst durch
*Make recent backups immutable for* im Veeam-Repository. Prüft Veeam Sperrlisten für Zertifikate ohne Internetzugang, hilft Veeam KB4373.

### Restic und andere Programme ohne eigene Sperrfristen

Die Sperrfrist zählt ab dem Schreiben einer Datei und wird nicht verlängert. Ältere Dateien, die neuere Sicherungen noch brauchen, schützt
danach der Schlüssel: Er kann nur ausblenden, nicht endgültig löschen. Gelöschtes bleibt für die Schutzdauer erhalten. Ein Angriff muss
also innerhalb dieser Zeit auffallen. Ein Storage-Admin der Konsole kann abgelaufene Versionen weiterhin löschen.

Hat jemand mit dem Schlüssel alles gelöscht, holt rclone den Stand von vor dem Angriff zurück, danach lässt sich die Kopie normal nutzen:

```sh
rclone copy --ca-cert immuti.crt --s3-version-at 2027-01-15T06:00:00Z \
  ":s3,provider=Other,env_auth=true,region=us-east-1,endpoint='https://<Adresse>:9000':<Bucket>" /ziel
```

## Windows Server Backup

1. Unter **Programm anbinden** die Kachel **Windows Server Backup** wählen, je Windows-Server einmal. Pfad, Benutzer und Kennwort
   werden nur einmal angezeigt.
2. Im Sicherungszeitplan „Auf einem freigegebenen Netzwerkordner sichern“ wählen, oder den angezeigten `wbadmin`-Befehl nutzen.
3. Nach der ersten Sicherung prüfen, ob in der Konsole ein Snapshot mit dem Anlass „automatisch“ steht.

Der Snapshot entsteht, wenn niemand mehr schreibt und die eingestellte Ruhezeit (Standard 10 Minuten) vorbei ist. Hält ein
Client Dateien dauerhaft offen, wird spätestens nach 24 Stunden trotzdem ein Snapshot erzeugt.

## Wiederherstellen nach einem Angriff

Freigabe öffnen, beim gewünschten Stand auf **Bereitstellen** klicken. Es entsteht eine getrennte Recovery-Freigabe mit eigenem
Kennwort. Der gesperrte Stand selbst wird dabei nicht verändert. Nach der Wiederherstellung **Beenden**.

## Platte defekt

Fällt eine Platte aus, übernimmt der Hot-Spare von selbst und die Konsole meldet einen kritischen Alarm. Platte tauschen, dann
unter **Speicher** beim ausgefallenen Datenträger **Ersetzen** wählen. Die neue Platte muss mindestens gleich groß und leer sein.

## Update

Das `.immuti`-Paket unter **System** hochladen und neu starten. Es landet auf der inaktiven Systempartition. Startet die neue
Version dreimal nicht gesund, läuft automatisch die alte weiter. Ältere Versionen und falsch signierte Pakete werden abgelehnt.

## Notfälle

| Lage | Vorgehen |
|---|---|
| Administrator oder Authenticator verloren | Am Bildschirm des Servers **3 Administrator verloren**, Einmalcode im Browser eingeben. Gesperrte Daten bleiben gesperrt. |
| Pool nach Tausch des Mainboards gesperrt | **Speicher > Pool entsperren**, Wiederherstellungsschlüssel eingeben. |
| Systemplatte defekt | Neue Systemplatte mit dem Image beschreiben, einrichten, unter **Speicher** den vorhandenen Pool importieren. SMB-Freigaben brauchen neue Kennwörter. |
| Speicher voll | Vor Fristende lässt sich nichts löschen, auch nicht vom Hersteller. Platten ergänzen oder warten. Deshalb Speicherlimits je Bucket und Freigabe setzen. |
| „ohne NTS-Bestätigung“ | Firewall für UDP 123 und TCP 4460 prüfen. Solange die Bestätigung fehlt, werden Fristen nach Neustarts eher länger, nie kürzer. |
