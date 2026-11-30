# Builds the Rayscope desktop app and CLI into build\bin.
#   .\build.ps1            vet + test + build both
#   .\build.ps1 -SkipTests build only
#   .\build.ps1 -CliOnly   rebuild just rayscope-cli.exe
param([switch]$SkipTests, [switch]$CliOnly)
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot

function Invoke-Step($name, [scriptblock]$cmd) {
    Write-Host "==> $name" -ForegroundColor Cyan
    & $cmd
    if ($LASTEXITCODE -ne 0) { throw "$name failed (exit $LASTEXITCODE)" }
}

if (-not $SkipTests) {
    Invoke-Step 'gofmt' {
        $unformatted = gofmt -l main.go cmd internal frontend
        if ($unformatted) {
            Write-Host "Not gofmt-formatted (run: gofmt -w <file>):" -ForegroundColor Red
            $unformatted | ForEach-Object { Write-Host "  $_" }
            $global:LASTEXITCODE = 1
        }
    }
    Invoke-Step 'go vet' { go vet ./... }
    Invoke-Step 'go test' { go test ./... }
}

# Running binaries are locked on Windows. The CLI may be running as Claude Code's MCP server.
$running = Get-Process rayscope, rayscope-cli -ErrorAction SilentlyContinue
if ($running) {
    Write-Host "Stopping running Rayscope processes (Claude Code will restart the MCP server on next use)..." -ForegroundColor Yellow
    $running | Stop-Process -Force
    Start-Sleep -Milliseconds 300
}

Invoke-Step 'build rayscope-cli.exe' { go build -trimpath -ldflags '-s -w' -o build\bin\rayscope-cli.exe .\cmd\rayscope-cli }

if (-not $CliOnly) {
    if (-not (Get-Command wails -ErrorAction SilentlyContinue)) {
        Invoke-Step 'install wails CLI' { go install github.com/wailsapp/wails/v2/cmd/wails@v2.17.1 }
    }
    Invoke-Step 'build rayscope.exe (Wails)' { wails build -trimpath -ldflags '-s -w' }
}

Write-Host ""
Write-Host "Built:" -ForegroundColor Green
Get-ChildItem build\bin\*.exe | ForEach-Object { "  {0}  ({1:N1} MB)" -f $_.FullName, ($_.Length / 1MB) }
Write-Host ""
Write-Host "Register with Claude Code (all projects):" -ForegroundColor Green
Write-Host ("  claude mcp add --scope user rayscope -- `"{0}`" mcp" -f (Resolve-Path build\bin\rayscope-cli.exe))
