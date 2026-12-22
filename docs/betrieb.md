# Betrieb

## Veeam Backup & Replication

1. In Immuti einen Bucket mit Object Lock anlegen, Standardaufbewahrung 0 lassen. Veeam setzt die Frist je Objekt.
2. Einen Schlüssel nur für diesen Bucket erzeugen.
3. In Veeam *Object Storage > S3 Compatible* mit Endpunkt, Region `us-east-1` und Schlüssel anlegen. Zertifikat bestätigen.
4. *Make recent backups immutable for* auf die gewünschte Zahl von Tagen setzen.

Der S3-Port nimmt nur TLS 1.3 an. Ältere Clients brauchen ein Image, in dessen `immuti.service` die Option `-s3-tls12` ergänzt ist.

## Restic und Programme ohne eigene Object-Lock-Steuerung

Beim Bucket eine Standardaufbewahrung eintragen. Restic braucht im Compliance-Modus eine Frist, die länger ist als der Abstand
zwischen zwei `prune`-Läufen; gelöschte Dateien bleiben bis zum Fristende als alte Version erhalten.

## Windows Server Backup

1. Je Windows-Server eine Freigabe mit dem Profil „Windows Server Backup“ anlegen. Pfad, Benutzer und Kennwort werden einmal angezeigt.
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
