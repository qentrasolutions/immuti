# Installation

## Hardware

- x86-64-Server mit UEFI, mindestens 16 GB RAM
- Systemdatenträger ab 16 GB, getrennt von den Datenplatten
- Mindestens 4 Datenplatten für RAIDZ2 oder 5 für RAIDZ3, dazu 1 Platte als Hot-Spare
- Empfohlen: 2 NVMe mit Schutz gegen Stromausfall als Schreibpuffer, TPM 2.0
- Festplatten an einem HBA im IT-Modus, kein Hardware-RAID

## 1. Signaturschlüssel erzeugen

Der Schlüssel entscheidet, welche Updates die Geräte annehmen. Er gehört offline aufbewahrt, zum Beispiel auf einem
verschlüsselten USB-Stick im Tresor. Geht er verloren, sind keine Updates mehr möglich.

```sh
immuti keygen -out update.key
```

## 2. Image bauen

Auf Ubuntu 24.04 als root:

```sh
apt install debootstrap squashfs-tools cryptsetup-bin systemd-ukify systemd-boot-efi mtools dosfstools gdisk sbsigntool
VERSION=1.0.0 KEY=/pfad/update.key image/build.sh build
```

Für UEFI Secure Boot zusätzlich `SB_KEY` und `SB_CERT` setzen und das Zertifikat im UEFI des Servers hinterlegen.

Ergebnis: `immuti-1.0.0.img` für die Erstinstallation, `immuti-1.0.0.immuti` als Update-Paket.

## 3. Aufspielen

Es gibt noch kein Installationsprogramm. Das Image wird direkt auf den Systemdatenträger geschrieben, zum Beispiel von einem
Linux-Live-System aus. **Der Zieldatenträger wird vollständig überschrieben.**

```sh
lsblk -o NAME,SIZE,MODEL,SERIAL
dd if=immuti-1.0.0.img of=/dev/<Systemdatenträger> bs=4M conv=fsync status=progress
```

Danach im UEFI das Starten von anderen Medien abschalten und ein UEFI-Kennwort setzen. IPMI/iDRAC/iLO gehört in ein eigenes,
abgeschottetes Netz: Wer dort hineinkommt, kann das Gerät von einem fremden Medium starten und Platten löschen.

## 4. Einrichten

1. Am Bildschirm des Servers unter **1 Netzwerk einrichten** Adresse und Aufteilung festlegen. Management und Backup-Daten
   sollten getrennte Schnittstellen bekommen.
2. Die angezeigte Adresse im Browser öffnen, Einrichtungscode vom Bildschirm eingeben, Kennwort setzen, Authenticator-App koppeln.
3. Unter **Speicher** Platten zuordnen und Pool anlegen.
4. **Wiederherstellungsschlüssel ausdrucken und getrennt vom Gerät aufbewahren.** Er wird nur einmal angezeigt. Ohne ihn sind
   die Daten nach einem Defekt des Mainboards oder der Systemplatte verloren.
5. Unter **Benutzer** ein zweites Konto anlegen und die Rollen Storage-Admin und Security-Admin trennen.
6. Unter **System** die Alarmierung einrichten und mit **Test senden** prüfen.

Ausgehend braucht das Gerät UDP 123 und TCP 4460 zu den Zeitservern (PTB, Netnod, Cloudflare), sonst nichts außer den eigenen
Alarmzielen.
