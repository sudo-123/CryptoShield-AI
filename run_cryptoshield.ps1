<#
.SYNOPSIS
    CyberEDT CryptoShield AI - Quick Launcher & Verification Script
.EXAMPLE
    .\run_cryptoshield.ps1 -Action dashboard
    .\run_cryptoshield.ps1 -Action test
    .\run_cryptoshield.ps1 -Action eval
    .\run_cryptoshield.ps1 -Action demo
#>
param(
    [ValidateSet("dashboard", "test", "eval", "demo")]
    [string]$Action = "dashboard",
    [int]$Port = 8000
)

$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

switch ($Action) {
    "test" {
        Write-Host "[CryptoShield AI] Running pytest suite..." -ForegroundColor Cyan
        python -m pytest -v
    }
    "eval" {
        Write-Host "[CryptoShield AI] Running 40-case frozen evaluation benchmark..." -ForegroundColor Cyan
        python -m evaluation.run_evaluation
    }
    "demo" {
        Write-Host "[CryptoShield AI] Running Demo A/B/C scans and Before/After verification..." -ForegroundColor Cyan
        New-Item -ItemType Directory -Force "data\sample_exports" | Out-Null
        python -m backend.cli scan "samples\synthetic-projects\demo_a_conventional" `
            --sensitivity 85 --lifetime 90 --exposure 75 `
            --cbom-out "data\sample_exports\demo_a_cbom.json" `
            --report-html "data\sample_exports\demo_a_report.html" `
            --report-pdf "data\sample_exports\demo_a_report.pdf"
        python -m backend.cli verify-remediation `
            "samples\synthetic-projects\demo_b_weak" `
            "samples\synthetic-projects\demo_d_remediated"
    }
    "dashboard" {
        Write-Host "[CryptoShield AI] Starting local dashboard at http://127.0.0.1:$Port ..." -ForegroundColor Green
        python -m backend.cli serve --host 127.0.0.1 --port $Port
    }
}
