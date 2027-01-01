# Immuti

Gehärtete Backup-Appliance mit unveränderbarem Speicher. S3 mit Object Lock für Veeam, Commvault oder Restic, SMB3 mit
gesperrten ZFS-Snapshots für Windows Server Backup. Ein signiertes Image enthält Betriebssystem, Speicher, Dienste und Web-Konsole.

| Dokument | Inhalt |
|---|---|
| [Installation](docs/installation.md) | Image bauen, aufspielen, einrichten |
| [Betrieb](docs/betrieb.md) | Backup-Programme anbinden, Plattentausch, Updates, Notfälle |
| [Architektur](docs/architektur.md) | Aufbau, Schutzmechanismen, Grenzen des Schutzes |
| [Test mit Hyper-V](docs/test-windows-hyper-v.md) | Test-VM anlegen, Windows Server Backup prüfen |
| [Abnahme](docs/abnahme.md) | Pflichtenheft Punkt für Punkt: umgesetzt, geprüft, offen |

## Entwickeln

Go 1.27, für die Tests zusätzlich Python 3 mit `boto3`, `restic`, `kopia`, `rclone`, `smbclient` und QEMU.

```sh
go build -o bin/immuti ./cmd/immuti
sudo go test ./...              # WORM-Kern, Uhr, Audit-Kette, Absturz beim Schreiben
sudo test/run_s3.sh             # S3, Konsole, Rollen; ohne ZFS auf diesem Rechner
sudo VERSION=1.0.0 KEY=update.key TEST_HOOK=$PWD/test/vm_hook.sh image/build.sh build
test/vm.sh build/immuti-1.0.0.img /tmp/vm
```

In der VM laufen danach `vm_setup.py`, `s3_test.py`, `connect_test.py`, `smb_test.py`, `vm_accept.py`, `vm_update.py` und `tui_test.py` aus `test/`.
Images mit `TEST_HOOK` enthalten eine Root-Shell und dürfen nie produktiv laufen.

| Verzeichnis | Aufgabe |
|---|---|
| `internal/guard` | privilegierter Dienst: Sperren, ZFS, Samba, Uhr, Protokoll, Updates |
| `internal/s3` | S3-API und Objektspeicher |
| `internal/app`, `internal/web` | REST-API, Anmeldung, Alarme, Web-Konsole |
| `internal/tui` | lokale Konsole |
| `image` | Bau des Betriebssystem-Images |
