<#
    One-command setup for the Agentic DAST Scanner (Windows x64, PowerShell).

    Creates a virtual environment, installs the package, fetches the browser, the
    local LLM model and the external scanner components, so a fresh clone is ready
    to run. Re-runnable.

    Usage:   powershell -ExecutionPolicy Bypass -File scripts\setup.ps1
#>
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

Write-Host "== 1/5  Python virtual environment =="
if (-not (Test-Path ".venv")) { python -m venv .venv }
$py = Join-Path $root ".venv\Scripts\python.exe"
& $py -m pip install --upgrade pip

Write-Host "== 2/5  Python dependencies =="
# Core package + the optional features (browser login, ZAP engine) + dev tools.
& $py -m pip install -e ".[dev]"
& $py -m pip install playwright zaproxy

Write-Host "== 3/5  Headless browser (for the login sequence) =="
& $py -m playwright install chromium

Write-Host "== 4/5  Local LLM model =="
if (Get-Command ollama -ErrorAction SilentlyContinue) {
    ollama pull qwen2.5:3b
} else {
    Write-Warning "Ollama not found. Install it from https://ollama.com, then run: ollama pull qwen2.5:3b"
}

Write-Host "== 5/5  External scanner components =="
& (Join-Path $PSScriptRoot "get-tools.ps1")

Write-Host "`nSetup complete. Start the console with:"
Write-Host "    .venv\Scripts\dast ui"
