# Instalador opcional do erim-ftp (Windows x64)
# Copia erim-ftp-cli.exe e erim-ftp-gui.exe para %LOCALAPPDATA%\ErimCompany\erim-ftp\bin,
# adiciona ao PATH do usuario e cria atalho no Menu Iniciar.

$ErrorActionPreference = "Stop"

$srcDir  = Split-Path -Parent $MyInvocation.MyCommand.Path
$destDir = Join-Path $env:LOCALAPPDATA "ErimCompany\erim-ftp\bin"

New-Item -ItemType Directory -Force -Path $destDir | Out-Null

foreach ($bin in @("erim-ftp-cli.exe", "erim-ftp-gui.exe")) {
    $src = Join-Path $srcDir $bin
    if (-not (Test-Path $src)) {
        throw "Arquivo nao encontrado: $src (execute install.ps1 dentro da pasta extraida do zip)"
    }
    Copy-Item $src (Join-Path $destDir $bin) -Force
}

$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
$parts = @()
if ($userPath) {
    $parts = $userPath -split ";" | Where-Object { $_ -ne "" }
}
if ($parts -notcontains $destDir) {
    $newPath = ($parts + $destDir) -join ";"
    [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
    Write-Host "[OK] Adicionado ao PATH do usuario: $destDir" -ForegroundColor Green
} else {
    Write-Host "[OK] Ja estava no PATH do usuario: $destDir" -ForegroundColor Cyan
}

# Atalho no Menu Iniciar para erim-ftp-gui
$startMenu = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs"
$lnkPath   = Join-Path $startMenu "erim-ftp.lnk"
$wsh       = New-Object -ComObject WScript.Shell
$sc        = $wsh.CreateShortcut($lnkPath)
$sc.TargetPath       = Join-Path $destDir "erim-ftp-gui.exe"
$sc.WorkingDirectory = $destDir
$sc.Description      = "erim-ftp — Servidor nativo FTP / FTPS / SFTP"
$sc.Save()

Write-Host "[OK] Atalho criado no Menu Iniciar: erim-ftp" -ForegroundColor Green
Write-Host ""
Write-Host "Instalacao concluida! Abra um terminal novo para usar 'erim-ftp-cli' ou procure 'erim-ftp' no Menu Iniciar." -ForegroundColor Cyan
