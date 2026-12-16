<#
.SYNOPSIS
  One-step helper to initialize Git, verify all Asa tests pass, and push to GitHub.
.USAGE
  .\publish_to_github.ps1 -RepoUrl "https://github.com/YOUR_USERNAME/asa.git"
#>
param(
    [Parameter(Mandatory = $true)]
    [string]$RepoUrl
)

$ErrorActionPreference = "Stop"

Write-Host "`n[1/4] Running Asa automated security test suite..." -ForegroundColor Cyan
py -m unittest discover -s tests -v
if ($LASTEXITCODE -ne 0) { throw "Tests failed! Aborting publish." }

Write-Host "`n[2/4] Running live MCP HTTP + stdio proxy verification..." -ForegroundColor Cyan
py asa_cli.py live-test
if ($LASTEXITCODE -ne 0) { throw "Live proxy test failed! Aborting publish." }

Write-Host "`n[3/4] Initializing Git repository & committing Asa v0.2..." -ForegroundColor Cyan
if (-not (Test-Path ".git")) {
    git init -b main
}
git add .
git commit -m "feat: release Asa v0.2 - Agentic Policy Engine & MCP 2026-07-28 Runtime Gateway"

Write-Host "`n[4/4] Linking remote and pushing to GitHub..." -ForegroundColor Cyan
git remote remove origin 2>$null
git remote add origin $RepoUrl
git push -u origin main

Write-Host "`n[DONE] Asa v0.2 is live on GitHub! Check the Actions tab to see green CI checks." -ForegroundColor Green
