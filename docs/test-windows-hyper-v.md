# Test: Windows Server Backup auf eine Immuti-VM in Hyper-V

Prüft, ob Windows Server Backup (WSB) mit den Immuti-Freigaben funktioniert. Die mitgelieferte Version ist nur zum Testen da.
Sie wurde in QEMU gestartet und geprüft, **noch nie unter Hyper-V**. Bleibt etwas hängen, reicht ein Foto oder Bildschirmausschnitt.

Windows Server 2019 ist ein guter erster Test. Für die Abnahme nach Pflichtenheft (AK-05) folgt er danach mit 2022 oder 2025.

## Platzbedarf auf dem Hyper-V-Host

Die Datenplatten wachsen erst mit dem Inhalt. Durch die Ausfallsicherheit belegen Backups etwa das 1,7-Fache ihrer Größe.

| | Einstellung | Nutzbar in Immuti | Frei auf dem Host |
|---|---|---|---|
| **Erst: kleiner Test** mit wenigen GB | `-DatenGB 100` (Standard) | etwa 300 GB | 50 GB |
| **Danach: ganzer Server** mit 2 TB | `-DatenGB 1500` | etwa 4,5 TB | mindestens 4 TB für die erste Sicherung, voll ausgelastet 8 TB |

Dazu 8 GB freier Arbeitsspeicher. Die VM gehört auf ein Laufwerk, das selbst **nicht** mitgesichert wird. Läuft der Speicher des
Hosts voll, hält Hyper-V alle VMs auf diesem Laufwerk an. Deshalb für den großen Test vorher den freien Platz prüfen.

## 1. VM anlegen

1. `immuti-hyperv-test.zip` auf dem Hyper-V-Host vollständig entpacken, zum Beispiel nach `D:\Immuti-Download`.
2. PowerShell **als Administrator** öffnen:

   ```powershell
   cd D:\Immuti-Download
   powershell -ExecutionPolicy Bypass -File .\Immuti-TestVM.ps1 -Ziel D:\Immuti-Test
   ```

   Das Skript legt die VM „Immuti-Test“ mit fünf Datenplatten an und startet sie. Bestehende VMs verändert es nicht. Gibt es mehrere
   externe Switches, nennt es die Namen; dann `-Switch "Name"` ergänzen.
3. Im Hyper-V-Manager die VM verbinden. Nach etwa einer Minute stehen dort die Adresse und der Einrichtungscode.
   Ohne DHCP im Netz: Taste **1** und eine feste Adresse eingeben.

## 2. Einrichten

1. Die Adresse im Browser öffnen. Die Zertifikatswarnung ist hier normal.
2. Einrichtungscode eingeben, Kennwort setzen, Authenticator-App koppeln.
3. **Speicher**: Vorschlag übernehmen, **Speicher anlegen**, Wiederherstellungsschlüssel notieren.
4. **SMB-Freigaben > Neue Freigabe**: Name des Servers in Kleinbuchstaben, Profil „Windows Server Backup“, **Aufbewahrung 1 Tag**, Ruhezeit 2 Minuten.
   Das Fenster mit Pfad, Benutzer und Kennwort offen lassen.

## 3. Kleiner Test

Auf dem Windows-Server, PowerShell als Administrator. Ein Ordner mit ein paar GB reicht:

```powershell
Install-WindowsFeature Windows-Server-Backup
wbadmin start backup "-backupTarget:\\<Adresse>\<Freigabe>" "-include:C:\Testdaten" "-user:<Benutzer>" "-password:<Kennwort>" -quiet
```

| Schritt | Erwartet |
|---|---|
| Befehl läuft durch | „Der Sicherungsvorgang wurde erfolgreich abgeschlossen“ |
| 2 bis 3 Minuten warten, in Immuti die Freigabe öffnen | Ein Stand mit Anlass „automatisch“ und Schloss |
| Befehl ein zweites Mal ausführen | Wieder erfolgreich, danach ein zweiter Stand |
| `\\<Adresse>\<Freigabe>` im Explorer öffnen (gleicher Benutzer), Ordner `WindowsImageBackup` löschen | Löschen klappt, die Stände in Immuti bleiben |
| In Immuti beim ersten Stand **Bereitstellen** | Neue Freigabe mit eigenem Kennwort |
| `wbadmin get versions "-backupTarget:\\<Adresse>\<Recovery-Freigabe>"` (vorher mit deren Zugangsdaten verbinden) | Die Sicherung wird angezeigt und lässt sich über WSB wiederherstellen |

**Schlägt schon der erste Befehl fehl**, bitte diese drei Dinge schicken: die Meldung von `wbadmin`, die neueste Datei aus
`C:\Windows\Logs\WindowsServerBackup` und einen Ausschnitt der Seite **Protokoll** in Immuti. Genau dieser Fall ist das bekannte Risiko.

## 4. Ganzer Server

Erst wenn der kleine Test klappt. VM mit `-Name Immuti-Gross -Ziel <anderer Ordner> -DatenGB 1500` neu anlegen und einrichten, dann:

```powershell
wbadmin start backup "-backupTarget:\\<Adresse>\<Freigabe>" -allCritical -systemState -vssFull "-user:<Benutzer>" "-password:<Kennwort>" -quiet
```

- `-allCritical` sichert nur die für Windows nötigen Laufwerke. Weitere mit `"-include:D:,E:"` ergänzen, aber nicht das Laufwerk mit der Immuti-VM.
- Läuft auf dem Server schon ein anderes Backup, `-vssFull` weglassen, sonst kann es dessen Protokollkette stören.
- Bei 1 Gbit/s dauern 2 TB rund 5 bis 6 Stunden. Am besten außerhalb der Arbeitszeit starten.
- Das bisherige Backup unbedingt weiterlaufen lassen. Immuti ist hier nur Testziel.

## 5. Veeam oder ein anderes S3-Programm

Braucht Version 1.1.0. Mit Veeam wurde Immuti **noch nie** getestet, deshalb zuerst mit einer kleinen Test-VM und einem Tag Sperrfrist.

1. **Programm anbinden** öffnen. Läuft Veeam auf Windows Server 2019 oder älter, dort **TLS 1.2 zulassen**.
2. Steht beim Zertifikat „Gilt nicht für …“, **Neu ausstellen** wählen und die Seite neu laden.
3. **Veeam Backup & Replication** wählen und den angezeigten Schritten folgen.

| Schritt | Erwartet |
|---|---|
| Repository in Veeam anlegen | Der Bucket erscheint in der Auswahl, die Kapazität wird angezeigt |
| *Make recent backups immutable for* mit 1 Tag, kleinen Job ausführen | Job erfolgreich, im Bucket steht bei den Objekten „Gesperrt bis“ |
| Sicherung in Veeam mit *Delete from disk* löschen | Veeam lehnt ab, weil sie noch gesperrt ist |
| Einzelne Datei und eine VM wiederherstellen | Erfolgreich |

Schlägt ein Schritt fehl, bitte die Meldung aus Veeam und aus **Protokoll** die Seiten „Sicherheitsereignisse“ und „Datenzugriffe“ schicken.

## Aufräumen

VM im Hyper-V-Manager löschen, danach den Ordner aus `-Ziel`.

## Was das Skript einstellt

- **Secure Boot aus:** Die Testversion ist nicht dafür signiert.
- **Zeitsynchronisierung von Hyper-V aus:** Immuti führt eine eigene Uhr und meldet Eingriffe des Hosts als Manipulation. Die VM braucht
  UDP 123 und TCP 4460 ins Internet. Ohne sie steht dort „ohne NTS-Bestätigung“, der Test klappt trotzdem.
- **Prüfpunkte aus:** Ein Zurücksetzen der VM würde gesperrte Daten aufheben. Wer den Hyper-V-Host verwaltet, kann die VM natürlich
  löschen. Produktiv gehört Immuti deshalb auf eigene Hardware.
