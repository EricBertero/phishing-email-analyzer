# Code Created by: Eric Bertero
#
# [2026-12-27]
# * try_installer.ps1
# * Installs the app without questions, checks that it runs, and removes it again.

$ErrorActionPreference = "Stop"
$name = "Phishing Email Analyzer"
$app = "$env:LOCALAPPDATA\Programs\$name"
$data = "$env:LOCALAPPDATA\$name"

# Run a program, wait for it, and stop if it fails
function Invoke-Checked($file, $arguments) {
    $process = Start-Process $file -ArgumentList $arguments -PassThru -Wait
    if ($process.ExitCode) { throw "$file ended with code $($process.ExitCode)" }
}

$setup = (Get-ChildItem dist\PhishingEmailAnalyzer-Setup-*.exe).FullName
Invoke-Checked $setup "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /TASKS=startup"

# Every part of the app has to work from the installed files
Invoke-Checked "$app\$name.exe" "--check"
Write-Output "The installed app is complete"

# Windows has to start it again after the next sign-in
$startup = [Environment]::GetFolderPath("Startup")
if (-not (Test-Path "$startup\$name.lnk")) { throw "It won't start with Windows" }

# Start it with example emails and wait for the page
Start-Process "$app\$name.exe" -ArgumentList "--demo --background"
$page = $null
foreach ($try in 1..60) {
    Start-Sleep 1
    if (-not (Test-Path "$data\address.txt")) { continue }
    try {
        $page = Invoke-WebRequest (Get-Content "$data\address.txt") -UseBasicParsing -TimeoutSec 5
        break
    } catch { continue }
}
if (-not $page -or $page.StatusCode -ne 200) {
    Get-Content "$data\app.log" -ErrorAction SilentlyContinue
    throw "The dashboard did not start"
}
Write-Output "The dashboard answers"

# A second start must not open a second copy
Start-Process "$app\$name.exe" -ArgumentList "--background" -Wait
$running = @(Get-Process $name).Count
if ($running -ne 1) { throw "$running copies are running" }

# Installing again while it runs is what an update does
Invoke-Checked $setup "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART"
Invoke-Checked "$app\$name.exe" "--check"
Write-Output "Installing over a running copy works"

Invoke-Checked "$app\unins000.exe" "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART"
Start-Sleep 3
if (Test-Path "$app\$name.exe") { throw "Uninstalling left the program behind" }
if (Test-Path "$startup\$name.lnk") { throw "Uninstalling left the start-up shortcut" }
Write-Output "Uninstalling works"
