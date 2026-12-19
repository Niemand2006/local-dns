<#
.SYNOPSIS
  LocalDNS 1-Klick-Installer fuer Windows (laedt das neueste GitHub-Release, prueft SHA256 und richtet LocalDNS ein).
.EXAMPLE
  irm https://raw.githubusercontent.com/Niemand2006/local-dns/main/install.ps1 | iex
#>

[CmdletBinding()]
param(
    [string]$Repo = "Niemand2006/local-dns",
    [string]$Version = "",
    [string]$InstallDir = "",
    [switch]$CreateAutostart = $true
)

$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)

if (-not $InstallDir) {
    if ($isAdmin) {
        $InstallDir = Join-Path $env:ProgramFiles "LocalDNS"
    } else {
        $InstallDir = Join-Path $env:LOCALAPPDATA "LocalDNS"
    }
}

Write-Host "==> Suche neuestes LocalDNS-Release auf GitHub ($Repo)..." -ForegroundColor Cyan
$headers = @{
    "User-Agent" = "LocalDNS-Windows-Installer"
    "Accept"     = "application/vnd.github+json"
}

if (-not $Version) {
    $rel = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers $headers
    $tag = [string]$rel.tag_name
    if (-not $tag) {
        throw "Kein Release unter https://github.com/$Repo/releases gefunden."
    }
    $Version = $tag.TrimStart("v")
} else {
    $Version = $Version.TrimStart("v")
    $tag = "v$Version"
}

$exeName = "local-dns_${Version}_windows_amd64.exe"
$baseUrl = "https://github.com/$Repo/releases/download/$tag"
$tmpDir = Join-Path $env:TEMP ("local-dns-install-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null

try {
    $sumsPath = Join-Path $tmpDir "SHA256SUMS.txt"
    $exeTmp = Join-Path $tmpDir $exeName

    Write-Host "==> Lade SHA256SUMS.txt & $exeName (v$Version)..." -ForegroundColor Cyan
    Invoke-WebRequest -Uri "$baseUrl/SHA256SUMS.txt" -Headers $headers -OutFile $sumsPath -UseBasicParsing
    Invoke-WebRequest -Uri "$baseUrl/$exeName" -Headers $headers -OutFile $exeTmp -UseBasicParsing

    # SHA256 pruefen
    $expected = $null
    foreach ($line in (Get-Content $sumsPath)) {
        $parts = ($line.Trim() -split '\s+')
        if ($parts.Length -ge 2) {
            $fname = $parts[1].TrimStart("*")
            if ($fname -eq $exeName) {
                $expected = $parts[0].ToLowerInvariant()
                break
            }
        }
    }
    if (-not $expected) {
        throw "Keine SHA256-Pruefsumme fuer '$exeName' in SHA256SUMS.txt gefunden!"
    }
    $actual = (Get-FileHash -Algorithm SHA256 -Path $exeTmp).Hash.ToLowerInvariant()
    if ($actual -ne $expected) {
        throw "SHA256-Pruefung fehlgeschlagen! Erwartet: $expected, Erhalten: $actual"
    }
    Write-Host "    SHA256 verifiziert ($($actual.Substring(0,16))...)" -ForegroundColor Green

    # Laufende Instanz ggf. sauber beenden
    Get-Process -Name "local-dns" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 500

    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    $targetExe = Join-Path $InstallDir "local-dns.exe"
    Copy-Item -Force $exeTmp $targetExe

    # Start-Skript anlegen (mit Admin-Rechten Port 53, sonst Port 1053)
    $dnsPort = if ($isAdmin) { ":53" } else { ":1053" }
    $startBat = Join-Path $InstallDir "start-local-dns.bat"
    @"
@echo off
cd /d "$InstallDir"
"$targetExe" -config "$InstallDir\config.json" -dns $dnsPort -web :8080
"@ | Set-Content -Path $startBat -Encoding Ascii

    # Startmenue- & optional Autostart-Verknuepfung
    $wsh = New-Object -ComObject WScript.Shell
    $startMenu = Join-Path ([Environment]::GetFolderPath("StartMenu")) "Programs\LocalDNS.lnk"
    $sc = $wsh.CreateShortcut($startMenu)
    $sc.TargetPath = $targetExe
    $sc.Arguments = "-config `"$InstallDir\config.json`" -dns $dnsPort -web :8080"
    $sc.WorkingDirectory = $InstallDir
    $sc.WindowStyle = 7
    $sc.Save()

    if ($CreateAutostart) {
        $startupLink = Join-Path ([Environment]::GetFolderPath("Startup")) "LocalDNS.lnk"
        Copy-Item -Force $startMenu $startupLink
    }

    # Direkt im Hintergrund starten
    Start-Process -FilePath $targetExe -ArgumentList "-config", "`"$InstallDir\config.json`"", "-dns", $dnsPort, "-web", ":8080" -WorkingDirectory $InstallDir -WindowStyle Minimized

    Write-Host ""
    Write-Host "============================================================" -ForegroundColor Green
    Write-Host " LocalDNS v$Version wurde erfolgreich installiert!" -ForegroundColor Green
    Write-Host "------------------------------------------------------------" -ForegroundColor Green
    Write-Host " Ordner:        $InstallDir"
    Write-Host " Webinterface:  http://localhost:8080"
    Write-Host " DNS-Port:      $dnsPort $(if (-not $isAdmin) { '(fuer Port 53 als Administrator ausfuehren)' })"
    Write-Host " Autostart:     Aktiviert (Startmenue & Autostart-Ordner)"
    Write-Host "============================================================" -ForegroundColor Green
} finally {
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $tmpDir
}
