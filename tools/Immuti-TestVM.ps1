<#
.SYNOPSIS
  Legt eine Hyper-V-VM mit der Immuti-Testversion an.
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\Immuti-TestVM.ps1 -Ziel D:\Immuti-Test -DatenGB 100
.NOTES
  Nur für Tests. Vorhandene VMs, Dateien und Switches werden nicht verändert.
#>
#Requires -Version 5.1
#Requires -RunAsAdministrator
#Requires -Modules Hyper-V
[CmdletBinding()]
param(
    # Leerer oder noch nicht vorhandener Ordner für die VM
    [Parameter(Mandatory)] [string] $Ziel,
    # Größe jeder der fünf Datenplatten; nutzbar ist etwa das Dreifache dieser Zahl
    [ValidateRange(20, 60000)] [int] $DatenGB = 100,
    [ValidateRange(4, 256)] [int] $ArbeitsspeicherGB = 8,
    [string] $Switch,
    [string] $Name = 'Immuti-Test',
    [string] $Systemplatte = (Join-Path $PSScriptRoot 'immuti-test.vhdx')
)
$ErrorActionPreference = 'Stop'

if (-not (Test-Path -LiteralPath $Systemplatte)) { throw "Die Datei $Systemplatte fehlt. Bitte die ZIP-Datei vollständig entpacken." }
if (Get-VM -Name $Name -ErrorAction SilentlyContinue) { throw "Es gibt schon eine VM mit dem Namen $Name. Bitte mit -Name einen anderen Namen angeben." }
if ((Test-Path -LiteralPath $Ziel) -and (Get-ChildItem -LiteralPath $Ziel -Force | Select-Object -First 1)) { throw "Der Ordner $Ziel ist nicht leer. Bitte einen anderen Ordner angeben." }

if (-not $Switch) {
    $extern = @(Get-VMSwitch -SwitchType External)
    if ($extern.Count -eq 0) { throw 'Es gibt keinen externen virtuellen Switch. Bitte im Hyper-V-Manager unter "Manager für virtuelle Switches" anlegen oder mit -Switch einen vorhandenen angeben.' }
    if ($extern.Count -gt 1) { throw "Es gibt mehrere externe Switches. Bitte einen mit -Switch angeben: $($extern.Name -join ', ')" }
    $Switch = $extern[0].Name
}
elseif (-not (Get-VMSwitch -Name $Switch -ErrorAction SilentlyContinue)) { throw "Den Switch $Switch gibt es nicht." }

New-Item -ItemType Directory -Path $Ziel -Force | Out-Null
Write-Host 'Systemplatte wird kopiert ...'
$system = Join-Path $Ziel 'system.vhdx'
Copy-Item -LiteralPath $Systemplatte -Destination $system

$vm = New-VM -Name $Name -Generation 2 -MemoryStartupBytes ($ArbeitsspeicherGB * 1GB) -VHDPath $system -SwitchName $Switch -Path $Ziel
Set-VMMemory -VM $vm -DynamicMemoryEnabled $false
Set-VMProcessor -VM $vm -Count ([Math]::Min(4, [Environment]::ProcessorCount))

# Fünf Platten für RAIDZ2. Dynamisch: Sie belegen nur, was wirklich geschrieben wird.
foreach ($i in 1..5) {
    $datei = Join-Path $Ziel "daten$i.vhdx"
    New-VHD -Path $datei -SizeBytes ($DatenGB * 1GB) -Dynamic | Out-Null
    Add-VMHardDiskDrive -VM $vm -ControllerType SCSI -Path $datei
}

# Die Testversion ist nicht für Secure Boot signiert.
$erste = Get-VMHardDiskDrive -VM $vm | Where-Object { $_.Path -eq $system }
Set-VMFirmware -VM $vm -EnableSecureBoot Off -FirstBootDevice $erste

# Keine Prüfpunkte: Ein Zurücksetzen würde gesperrte Daten aufheben.
Set-VM -VM $vm -CheckpointType Disabled -AutomaticStopAction ShutDown

# Immuti führt seine eigene Uhr und wertet Eingriffe des Hosts als Manipulation. Die Dienste heißen
# je nach Sprache anders, deshalb Auswahl über die feste Kennung der Zeitsynchronisierung.
Get-VMIntegrationService -VM $vm | Where-Object { $_.Id -like '*2497F4DE-E9FA-4204-80E4-4B75C46419C0*' } | Disable-VMIntegrationService

Start-VM -VM $vm
Write-Host ''
Write-Host "Die VM $Name läuft (Switch: $Switch, nutzbar etwa $([int](2.8 * $DatenGB)) GB)."
Write-Host 'Nach etwa einer Minute zeigt ihr Bildschirm die Adresse der Web-Konsole und den Einrichtungscode:'
Write-Host "  vmconnect.exe localhost `"$Name`""
