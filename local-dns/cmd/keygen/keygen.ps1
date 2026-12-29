param(
    [string]$KeyPath = (Join-Path $env:USERPROFILE "localdns-license-private.key")
)

function Normalize-KeyPath {
    param([string]$Raw)
    if ([string]::IsNullOrWhiteSpace($Raw)) {
        return ""
    }
    return $Raw.Trim().Trim('"', "'").Trim()
}

$ConfigDir = if ($env:APPDATA) { Join-Path $env:APPDATA "LocalDNS" } else { $env:USERPROFILE }
$ConfigPath = Join-Path $ConfigDir "keygen-config.json"

function Load-SavedKeyPath {
    if (-not (Test-Path -LiteralPath $ConfigPath)) {
        return ""
    }
    try {
        $cfg = Get-Content -LiteralPath $ConfigPath -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($cfg -and $cfg.key_path) {
            return Normalize-KeyPath ([string]$cfg.key_path)
        }
    } catch {
        # Ignore malformed config file and fall back to default path.
    }
    return ""
}

function Save-SavedKeyPath {
    param([string]$Path)
    $clean = Normalize-KeyPath $Path
    if ([string]::IsNullOrWhiteSpace($clean)) {
        return
    }
    try {
        if (-not (Test-Path -LiteralPath $ConfigDir)) {
            New-Item -ItemType Directory -Path $ConfigDir -Force | Out-Null
        }
        @{ key_path = $clean } | ConvertTo-Json | Set-Content -LiteralPath $ConfigPath -Encoding UTF8
    } catch {
        Write-Host "Warnung: Pfad konnte nicht gespeichert werden: $($_.Exception.Message)" -ForegroundColor Yellow
    }
}

if ($PSBoundParameters.ContainsKey("KeyPath")) {
    $KeyPath = Normalize-KeyPath $KeyPath
    Save-SavedKeyPath $KeyPath
} else {
    $savedPath = Load-SavedKeyPath
    if ($savedPath) {
        $KeyPath = $savedPath
    } else {
        $KeyPath = Normalize-KeyPath $KeyPath
    }
}
$ErrorActionPreference = "Continue"
$LocalDnsDir = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path

function Wait-Enter {
    Write-Host ""
    [void](Read-Host "Weiter mit Enter")
}

function Copy-ToClipboardSafe {
    param([string]$Value)
    if ([string]::IsNullOrEmpty($Value)) {
        return $false
    }
    try {
        Set-Clipboard -Value $Value
        return $true
    } catch {
        return $false
    }
}

if (-not (Get-Command go -ErrorAction SilentlyContinue)) {
    Write-Host "FEHLER: 'go' wurde im PATH nicht gefunden. Bitte Go installieren und ein neues PowerShell-Fenster oeffnen." -ForegroundColor Red
    Wait-Enter
    exit 1
}

function Invoke-Keygen {
    param([string[]]$KeygenArgs)
    Push-Location $LocalDnsDir
    $prevEAP = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $output = & go run ./cmd/keygen @KeygenArgs 2>&1
        $code = $LASTEXITCODE
        $text = ($output | ForEach-Object {
            if ($_ -is [System.Management.Automation.ErrorRecord]) {
                $_.ToString()
            } else {
                "$_"
            }
        }) -join "`n"
        return [PSCustomObject]@{
            ExitCode = $code
            Output   = $text
        }
    } finally {
        $ErrorActionPreference = $prevEAP
        Pop-Location
    }
}

function Get-ActivePubKey {
    if (-not (Test-Path -LiteralPath $KeyPath)) {
        return ""
    }
    $res = Invoke-Keygen @("pubkey", "-key", $KeyPath)
    if ($res.ExitCode -eq 0) {
        return $res.Output.Trim()
    }
    return ""
}

function Read-ExpiryDate {
    param([string]$Label = "Ablaufdatum (Enter = Lifetime, 1 = +1 Jahr, 2 = +30 Tage, oder YYYY-MM-DD)")
    $raw = (Read-Host $Label).Trim()
    if ([string]::IsNullOrWhiteSpace($raw)) {
        return ""
    }
    if ($raw -eq "1") {
        return (Get-Date).AddYears(1).ToString("yyyy-MM-dd")
    }
    if ($raw -eq "2") {
        return (Get-Date).AddDays(30).ToString("yyyy-MM-dd")
    }
    return $raw
}

while ($true) {
    try {
    Clear-Host
    $hasKey = Test-Path -LiteralPath $KeyPath
    $pubKey = if ($hasKey) { Get-ActivePubKey } else { "" }

    Write-Host "============================================================" -ForegroundColor Cyan
    Write-Host " LocalDNS Offline-Lizenzkey-Generator (PowerShell)" -ForegroundColor Cyan
    Write-Host "============================================================" -ForegroundColor Cyan
    Write-Host " Private Key: $KeyPath"
    if ($pubKey) {
        Write-Host " Status:      Key vorhanden" -ForegroundColor Green
        Write-Host " Public Key:  $pubKey" -ForegroundColor DarkGray
    } elseif ($hasKey) {
        Write-Host " Status:      Datei vorhanden, aber kein gueltiger Ed25519 Key" -ForegroundColor Yellow
    } else {
        Write-Host " Status:      Noch kein Key unter diesem Pfad" -ForegroundColor Yellow
    }
    Write-Host "------------------------------------------------------------"
    Write-Host " [1] Neues Schluesselpaar erzeugen"
    Write-Host " [2] Einzelnen Lizenzkey erstellen (Pro / Business / Owner)"
    Write-Host " [3] Key-Pool als .txt erstellen (Batch in Downloads)"
    Write-Host " [4] Lizenzkey pruefen"
    Write-Host " [5] Private-Key-Pfad aendern"
    Write-Host " [6] Public Key + Build-Befehl kopieren"
    Write-Host " [0] Beenden"
    Write-Host "------------------------------------------------------------"

    $choice = (Read-Host "Auswahl").Trim()

    switch ($choice) {
        "1" {
            Write-Host ""
            $force = $false
            if (Test-Path -LiteralPath $KeyPath) {
                $confirm = (Read-Host "ACHTUNG: $KeyPath existiert bereits! Ueberschreiben? Alte Keys werden ungueltig! (ja/nein)").Trim().ToLower()
                if ($confirm -ne "ja" -and $confirm -ne "j") {
                    Write-Host "Abgebrochen." -ForegroundColor Yellow
                    Wait-Enter
                    continue
                }
                $force = $true
            }
            $parent = Split-Path -Parent $KeyPath
            if ($parent -and -not (Test-Path -LiteralPath $parent)) {
                New-Item -ItemType Directory -Path $parent -Force | Out-Null
            }
            $argsList = @("init", "-out", $KeyPath)
            if ($force) { $argsList += "-force" }
            $res = Invoke-Keygen $argsList
            Write-Host $res.Output
            if ($res.ExitCode -eq 0) {
                Save-SavedKeyPath $KeyPath
                $newPub = Get-ActivePubKey
                if ($newPub -and (Copy-ToClipboardSafe -Value $newPub)) {
                    Write-Host ""
                    Write-Host "Public Key wurde in die Zwischenablage kopiert." -ForegroundColor Green
                }
            }
            Wait-Enter
        }

        "2" {
            Write-Host ""
            if (-not $pubKey) {
                Write-Host "Kein gueltiger Private Key geladen. Bitte zuerst [1] oder [5] waehlen." -ForegroundColor Red
                Wait-Enter
                continue
            }
            Write-Host "Tarif waehlen: [1] Pro (Standard)   [2] Business   [3] Owner (unbegrenzt)"
            $tierChoice = (Read-Host "Tarif").Trim()
            $tier = switch ($tierChoice) {
                "2" { "business" }
                "3" { "owner" }
                default { "pro" }
            }
            $email = (Read-Host "Inhaber / E-Mail (optional, Enter zum Ueberspringen)").Trim()
            $licId = (Read-Host "Lizenz-ID (optional, Enter = automatisch)").Trim()
            $expires = ""
            if ($tier -ne "owner") {
                $expires = Read-ExpiryDate
            }

            $argsList = @("sign", "-key", $KeyPath, "-tier", $tier)
            if ($email) { $argsList += @("-email", $email) }
            if ($licId) { $argsList += @("-id", $licId) }
            if ($expires) { $argsList += @("-expires", $expires) }

            $res = Invoke-Keygen $argsList
            if ($res.ExitCode -eq 0) {
                $signedKey = $res.Output.Trim()
                Write-Host ""
                Write-Host "Erzeugter $tier-Key:" -ForegroundColor Green
                Write-Host $signedKey -ForegroundColor White
                if (Copy-ToClipboardSafe -Value $signedKey) {
                    Write-Host ""
                    Write-Host "Der Lizenzkey wurde direkt in die Zwischenablage kopiert." -ForegroundColor Green
                }
            } else {
                Write-Host $res.Output -ForegroundColor Red
            }
            Wait-Enter
        }

        "3" {
            Write-Host ""
            if (-not $pubKey) {
                Write-Host "Kein gueltiger Private Key geladen. Bitte zuerst [1] oder [5] waehlen." -ForegroundColor Red
                Wait-Enter
                continue
            }
            Write-Host "Tarif waehlen: [1] Pro (Standard)   [2] Business"
            $tierChoice = (Read-Host "Tarif").Trim()
            $tier = if ($tierChoice -eq "2") { "business" } else { "pro" }

            $countRaw = (Read-Host "Anzahl Keys (Enter = 500)").Trim()
            $count = if ([string]::IsNullOrWhiteSpace($countRaw)) { 500 } else { [int]$countRaw }

            $prefix = (Read-Host "ID-Praefix (Enter = LDNS)").Trim()
            if ([string]::IsNullOrWhiteSpace($prefix)) { $prefix = "LDNS" }

            $expires = Read-ExpiryDate
            $downloadsDir = Join-Path $env:USERPROFILE "Downloads"
            if (-not (Test-Path -LiteralPath $downloadsDir)) {
                New-Item -ItemType Directory -Path $downloadsDir -Force | Out-Null
            }
            $outFile = Join-Path $downloadsDir "license-keys-$tier-$count.txt"

            $argsList = @("batch", "-key", $KeyPath, "-tier", $tier, "-count", "$count", "-prefix", $prefix, "-out", $outFile)
            if ($expires) { $argsList += @("-expires", $expires) }

            $res = Invoke-Keygen $argsList
            if ($res.ExitCode -eq 0) {
                Write-Host $res.Output -ForegroundColor Green
                Write-Host "Gespeichert ausserhalb des Repos: $outFile" -ForegroundColor Cyan
            } else {
                Write-Host $res.Output -ForegroundColor Red
            }
            Wait-Enter
        }

        "4" {
            Write-Host ""
            $lic = (Read-Host "Lizenzkey (LDNS1....)").Trim()
            if ([string]::IsNullOrWhiteSpace($lic)) {
                Write-Host "Kein Key eingegeben." -ForegroundColor Yellow
                Wait-Enter
                continue
            }
            $pubInput = (Read-Host "Public Key Hex (Enter = aktiver Key)").Trim()
            if ([string]::IsNullOrWhiteSpace($pubInput)) {
                $pubInput = $pubKey
            }
            if ([string]::IsNullOrWhiteSpace($pubInput)) {
                Write-Host "Kein Public Key verfuegbar." -ForegroundColor Red
                Wait-Enter
                continue
            }
            $res = Invoke-Keygen @("verify", "-pub", $pubInput, "-license", $lic)
            Write-Host ""
            if ($res.ExitCode -eq 0) {
                Write-Host "GUELTIG:" -ForegroundColor Green
                Write-Host $res.Output
            } else {
                Write-Host "UNGUELTIG:" -ForegroundColor Red
                Write-Host $res.Output
            }
            Wait-Enter
        }

        "5" {
            Write-Host ""
            $newPath = Normalize-KeyPath (Read-Host "Neuer Pfad zur Private-Key-Datei")
            if (-not [string]::IsNullOrWhiteSpace($newPath)) {
                $KeyPath = $newPath
                Save-SavedKeyPath $KeyPath
                Write-Host "Pfad aktualisiert und gespeichert: $KeyPath" -ForegroundColor Green
            }
            Wait-Enter
        }

        "6" {
            Write-Host ""
            if (-not $pubKey) {
                Write-Host "Kein gueltiger Private Key geladen." -ForegroundColor Red
            } else {
                $copied = Copy-ToClipboardSafe -Value $pubKey
                $label = if ($copied) { "Public Key (in Zwischenablage kopiert):" } else { "Public Key:" }
                Write-Host $label -ForegroundColor Green
                Write-Host $pubKey
                Write-Host ""
                Write-Host "Laufzeit-Umgebungsvariable:" -ForegroundColor Cyan
                Write-Host "LOCALDNS_LICENSE_PUBKEY=$pubKey"
                Write-Host ""
                Write-Host "Build-Flag:" -ForegroundColor Cyan
                Write-Host "go build -ldflags `"-X local-dns/internal/license.defaultPublicKeyHex=$pubKey`" ."
            }
            Wait-Enter
        }

        "0" {
            exit 0
        }

        default {
            Write-Host "Ungueltige Auswahl." -ForegroundColor Yellow
            Start-Sleep -Milliseconds 800
        }
    }
    } catch {
        Write-Host ""
        Write-Host "FEHLER: $($_.Exception.Message)" -ForegroundColor Red
        Wait-Enter
    }
}
