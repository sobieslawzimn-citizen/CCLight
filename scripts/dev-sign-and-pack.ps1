<#
.SYNOPSIS
    Local development Code Signing + Portable ZIP packaging script for CClight.
.DESCRIPTION
    1. Resolves repository root via $PSScriptRoot (safe from any working directory, e.g. System32).
    2. Unless -SkipSign is provided:
       - Checks if a valid "CN=CClight Local Dev" Code Signing certificate with private key exists
         in Cert:\CurrentUser\My AND its Thumbprint is trusted in Cert:\LocalMachine\Root and
         Cert:\LocalMachine\TrustedPublisher.
       - If YES: signs directly as a standard user (no Administrator elevation needed).
       - If NO: requires Administrator privileges once to create/migrate the cert in
         Cert:\CurrentUser\My and install its public key into LocalMachine\Root & TrustedPublisher.
    3. Builds Release configuration (AnyCPU, .NET Framework 4.6.2).
    4. Signs CClight.exe with signtool.exe (or Set-AuthenticodeSignature fallback) using SHA-256 +
       RFC 3161 timestamp (with graceful offline fallback) and verifies Status == Valid.
    5. Packages CClight.exe, rules\junk_rules.json, README.md, LICENSE into
       dist\CClight-vX.Y.Z-portable.zip and generates dist\SHA256SUMS.txt.
#>
[CmdletBinding()]
param(
    [string]$Version = "1.0.0",
    [string]$BuildComment = "hotfix",
    [switch]$SkipSign
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $RepoRoot

try {
    $certSubject = "CN=CClight Local Dev"
    $now = Get-Date
    $signingCert = $null
    $needsAdminSetup = $false

    if (-not $SkipSign) {
        $userCert = Get-ChildItem Cert:\CurrentUser\My -ErrorAction SilentlyContinue |
            Where-Object {
                $_.Subject -eq $certSubject -and
                $_.HasPrivateKey -and
                $_.NotAfter -gt $now
            } |
            Sort-Object NotAfter -Descending |
            Select-Object -First 1

        $trustedInMachine = $false
        if ($userCert) {
            $inRoot = Get-ChildItem Cert:\LocalMachine\Root -ErrorAction SilentlyContinue |
                Where-Object { $_.Thumbprint -eq $userCert.Thumbprint }
            $inPublisher = Get-ChildItem Cert:\LocalMachine\TrustedPublisher -ErrorAction SilentlyContinue |
                Where-Object { $_.Thumbprint -eq $userCert.Thumbprint }
            if ($inRoot -and $inPublisher) {
                $trustedInMachine = $true
            }
        }

        if ($userCert -and $trustedInMachine) {
            $signingCert = $userCert
            Write-Host "Znaleziono gotowy certyfikat w Cert:\CurrentUser\My z zaufaniem w LocalMachine (podpis bez uprawnień Administratora)." -ForegroundColor Green
        } else {
            $needsAdminSetup = $true
            $currentIdentity = [Security.Principal.WindowsIdentity]::GetCurrent()
            $principal = New-Object Security.Principal.WindowsPrincipal($currentIdentity)
            $isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

            if (-not $isAdmin) {
                $legacyMachineCert = Get-ChildItem Cert:\LocalMachine\My -ErrorAction SilentlyContinue |
                    Where-Object { $_.Subject -eq $certSubject -and $_.HasPrivateKey } |
                    Select-Object -First 1

                if ($legacyMachineCert) {
                    Write-Host "WYMAGANA JEDNORAZOWA MIGRACJA CERTYFIKATU:" -ForegroundColor Yellow
                    Write-Host "Poprzedni certyfikat '$certSubject' znajduje się w Cert:\LocalMachine\My (klucz prywatny wymaga Admina)." -ForegroundColor Yellow
                    Write-Host "Uruchom ten skrypt JEDEN OSTATNI RAZ jako Administrator, aby utworzyć certyfikat w Cert:\CurrentUser\My i zaufać mu w LocalMachine." -ForegroundColor Yellow
                } else {
                    Write-Host "WYMAGANA JEDNORAZOWA KONFIGURACJA CERTYFIKATU:" -ForegroundColor Yellow
                    Write-Host "Brak zaufanego certyfikatu '$certSubject' w Cert:\CurrentUser\My + LocalMachine\Root/TrustedPublisher." -ForegroundColor Yellow
                    Write-Host "Uruchom ten skrypt JEDEN RAZ jako Administrator (kolejne buildy podpiszą się już jako zwykły użytkownik)." -ForegroundColor Yellow
                }

                Write-Host "Możesz też użyć parametru -SkipSign (np. w CI/GitHub Actions) do samego spakowania paczki." -ForegroundColor DarkGray
                exit 1
            }
        }
    }

    # Locate dotnet CLI (system PATH or user-local SDK install)
    $dotnetCmd = Get-Command dotnet -ErrorAction SilentlyContinue
    if ($dotnetCmd -and (& $dotnetCmd.Source --list-sdks 2>$null)) {
        $dotnetExe = $dotnetCmd.Source
    } elseif (Test-Path "$env:LOCALAPPDATA\Microsoft\dotnet-sdk\dotnet.exe") {
        $dotnetExe = "$env:LOCALAPPDATA\Microsoft\dotnet-sdk\dotnet.exe"
    } else {
        throw "Brak .NET SDK. Zainstaluj .NET 8 SDK lub uruchom w Visual Studio Developer PowerShell."
    }

    Write-Host "[1/4] Kompilacja CClight (Release, wersja $Version-dev, build: $BuildComment)..." -ForegroundColor Cyan
    & $dotnetExe build (Join-Path $RepoRoot "src\CClight\CClight.csproj") -c Release
    if ($LASTEXITCODE -ne 0) {
        throw "Kompilacja Release nie powiodła się."
    }

    $exePath = Join-Path $RepoRoot "src\CClight\bin\Release\net462\CClight.exe"
    $rulesPath = Join-Path $RepoRoot "src\CClight\bin\Release\net462\rules\junk_rules.json"`r`n    if (!(Test-Path $rulesPath)) { $rulesPath = Join-Path $RepoRoot "rules\junk_rules.json" }
    if (!(Test-Path $exePath)) {
        throw "Nie znaleziono pliku wykonywalnego: $exePath"
    }

    if (-not $SkipSign) {
        if ($needsAdminSetup) {
            Write-Host "[2/4] Jednorazowa konfiguracja certyfikatu w CurrentUser\My + zaufania w LocalMachine..." -ForegroundColor Cyan
            if (-not $signingCert) {
                $signingCert = $userCert
            }
            if (-not $signingCert) {
                $signingCert = New-SelfSignedCertificate `
                    -Type CodeSigningCert `
                    -Subject $certSubject `
                    -CertStoreLocation "Cert:\CurrentUser\My" `
                    -NotAfter (Get-Date).AddYears(3)
            }

            $cerTemp = Join-Path $env:TEMP "CClightLocalDev.cer"
            Export-Certificate -Cert $signingCert -FilePath $cerTemp -Force | Out-Null

            if (!(Get-ChildItem Cert:\LocalMachine\Root | Where-Object { $_.Thumbprint -eq $signingCert.Thumbprint })) {
                Import-Certificate -FilePath $cerTemp -CertStoreLocation "Cert:\LocalMachine\Root" | Out-Null
            }
            if (!(Get-ChildItem Cert:\LocalMachine\TrustedPublisher | Where-Object { $_.Thumbprint -eq $signingCert.Thumbprint })) {
                Import-Certificate -FilePath $cerTemp -CertStoreLocation "Cert:\LocalMachine\TrustedPublisher" | Out-Null
            }
            Remove-Item $cerTemp -Force -ErrorAction SilentlyContinue
            Write-Host "Certyfikat zainstalowany! Kolejne buildy nie będą wymagały Administratora." -ForegroundColor Green
        } else {
            Write-Host "[2/4] Certyfikat gotowy (pominięto instalację w LocalMachine)." -ForegroundColor Cyan
        }

        Write-Host "[3/4] Podpisywanie CClight.exe (SHA-256 + RFC 3161)..." -ForegroundColor Cyan
        $kitsBinRoot = "C:\Program Files (x86)\Windows Kits\10\bin"
        $signtool = $null
        if (Test-Path $kitsBinRoot) {
            $signtool = Get-ChildItem -Path $kitsBinRoot -Recurse -Filter "signtool.exe" -ErrorAction SilentlyContinue |
                Where-Object { $_.FullName -match "\\x64\\signtool\.exe$" } |
                Sort-Object FullName -Descending |
                Select-Object -First 1

            if (-not $signtool) {
                $signtool = Get-ChildItem -Path $kitsBinRoot -Recurse -Filter "signtool.exe" -ErrorAction SilentlyContinue |
                    Where-Object { $_.FullName -match "\\x86\\signtool\.exe$" } |
                    Sort-Object FullName -Descending |
                    Select-Object -First 1
            }
        }

        $timestampUrl = "http://timestamp.digicert.com"
        if ($signtool) {
            Write-Host "Używam signtool.exe: $($signtool.FullName)" -ForegroundColor DarkGray
            & $signtool.FullName sign /fd SHA256 /sha1 $signingCert.Thumbprint /tr $timestampUrl /td SHA256 $exePath
            if ($LASTEXITCODE -ne 0) {
                Write-Host "OSTRZEŻENIE: Serwer czasu RFC 3161 ($timestampUrl) niedostępny — podpisuję lokalnie bez znacznika czasu." -ForegroundColor Yellow
                & $signtool.FullName sign /fd SHA256 /sha1 $signingCert.Thumbprint $exePath
                if ($LASTEXITCODE -ne 0) {
                    throw "Podpisywanie za pomocą signtool.exe nie powiodło się."
                }
            }
        } else {
            Write-Host "Nie znaleziono signtool.exe — używam wbudowanego Set-AuthenticodeSignature." -ForegroundColor Yellow
            $sigResult = Set-AuthenticodeSignature -FilePath $exePath -Certificate $signingCert -HashAlgorithm SHA256 -TimestampServer $timestampUrl
            if ($sigResult.Status -ne "Valid") {
                Write-Host "OSTRZEŻENIE: Serwer czasu ($timestampUrl) niedostępny (status: $($sigResult.Status)) — wykonuję awaryjny podpis lokalny bez znacznika czasu." -ForegroundColor Yellow
                $sigResult = Set-AuthenticodeSignature -FilePath $exePath -Certificate $signingCert -HashAlgorithm SHA256
            }
        }

        $sig = Get-AuthenticodeSignature -FilePath $exePath
        Write-Host "Status podpisu: $($sig.Status) ($($sig.SignerCertificate.Subject))" -ForegroundColor Green
        if ($sig.Status -ne "Valid") {
            throw "Podpis Authenticode nie ma statusu Valid (aktualny: $($sig.Status))."
        }
    } else {
        Write-Host "[2-3/4] Pominięto podpisywanie (-SkipSign)." -ForegroundColor Yellow
    }

    Write-Host "[4/4] Pakowanie Portable .zip i generowanie SHA256SUMS.txt..." -ForegroundColor Cyan
    $distDir = Join-Path $RepoRoot "dist"
    $stagingDir = Join-Path $distDir "staging"
    $zipName = "CClight-v$Version-portable.zip"
    $zipPath = Join-Path $distDir $zipName

    if (Test-Path $stagingDir) { Remove-Item -Recurse -Force $stagingDir }
    New-Item -ItemType Directory -Force -Path $stagingDir, (Join-Path $stagingDir "rules"), $distDir | Out-Null

    Copy-Item $exePath $stagingDir
    Copy-Item $rulesPath (Join-Path $stagingDir "rules")
    Copy-Item (Join-Path $RepoRoot "README.md") $stagingDir
    Copy-Item (Join-Path $RepoRoot "LICENSE") $stagingDir

    if (Test-Path $zipPath) { Remove-Item -Force $zipPath }
    Compress-Archive -Path (Join-Path $stagingDir "*") -DestinationPath $zipPath -Force
    Remove-Item -Recurse -Force $stagingDir

    $zipHash = (Get-FileHash $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $exeHash = (Get-FileHash $exePath -Algorithm SHA256).Hash.ToLowerInvariant()
    $sumsPath = Join-Path $distDir "SHA256SUMS.txt"
    @(
        "$zipHash  $zipName"
        "$exeHash  CClight.exe"
    ) | Set-Content -Path $sumsPath -Encoding ASCII

    $buildInfoPath = Join-Path $distDir "BUILD_INFO.txt"
    @(
        "Version=$Version"
        "Channel=dev"
        "BuildComment=$BuildComment"
        "DisplayLabel=v$Version-dev ($BuildComment)"
        "TimestampUtc=$((Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))"
    ) | Set-Content -Path $buildInfoPath -Encoding UTF8

    Write-Host "Gotowe! ($Version-dev / $BuildComment)" -ForegroundColor Green
    Write-Host "  Paczka: $zipPath"
    Write-Host "  Sumy:   $sumsPath"
    Write-Host "  Info:   $buildInfoPath"
}
finally {
    Pop-Location
}
