<#
    Downloads the external scanner components into ./tools (Windows x64).

    They are fetched from their official release pages rather than committed to the
    repository: several exceed GitHub's file-size limit, and one (sqlmap) is GPLv2,
    so each user obtains it directly from the source under its own licence.

    Re-run any time to refresh. Bump the versions below to upgrade a component.
#>
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

# Pinned versions (override by editing here).
$V = @{ httpx = "1.13.1"; katana = "1.9.0"; nuclei = "3.11.1"; ffuf = "2.3.0"; dalfox = "3.3.0" }

$root  = Split-Path -Parent $PSScriptRoot
$tools = Join-Path $root "tools"
New-Item -ItemType Directory -Force -Path $tools | Out-Null

function Get-Zip($url, $dest) {
    $tmp = New-TemporaryFile
    Write-Host "  downloading $url"
    Invoke-WebRequest -Uri $url -OutFile $tmp
    New-Item -ItemType Directory -Force -Path $dest | Out-Null
    Expand-Archive -Path $tmp -DestinationPath $dest -Force
    Remove-Item $tmp -Force
}

# ProjectDiscovery tools: asset name is <tool>_<ver>_windows_amd64.zip, exe at the zip root.
foreach ($t in "httpx", "katana", "nuclei") {
    Write-Host "[$t $($V[$t])]"
    Get-Zip "https://github.com/projectdiscovery/$t/releases/download/v$($V[$t])/${t}_$($V[$t])_windows_amd64.zip" (Join-Path $tools $t)
}

# ffuf: same naming, different org.
Write-Host "[ffuf $($V.ffuf)]"
Get-Zip "https://github.com/ffuf/ffuf/releases/download/v$($V.ffuf)/ffuf_$($V.ffuf)_windows_amd64.zip" (Join-Path $tools "ffuf")

# dalfox v3 (Rust): asset extracts to a versioned subfolder; lift the exe to tools/dalfox.
Write-Host "[dalfox $($V.dalfox)]"
$dx = Join-Path $tools "dalfox"
Get-Zip "https://github.com/hahwul/dalfox/releases/download/v$($V.dalfox)/dalfox-v$($V.dalfox)-windows-x86_64.zip" $dx
$exe = Get-ChildItem -Path $dx -Recurse -Filter "dalfox.exe" | Select-Object -First 1
if ($exe) { Copy-Item $exe.FullName (Join-Path $dx "dalfox.exe") -Force }

# sqlmap (GPLv2): cloned from source.
Write-Host "[sqlmap]"
$sq = Join-Path $tools "sqlmap"
if (Test-Path (Join-Path $sq ".git")) { git -C $sq pull --ff-only }
else { git clone --depth 1 https://github.com/sqlmapproject/sqlmap.git $sq }

# nuclei templates (into tools/nuclei-templates).
Write-Host "[nuclei-templates]"
& (Join-Path $tools "nuclei\nuclei.exe") -update-templates -ud (Join-Path $tools "nuclei-templates") -silent

Write-Host "`nDone. Components are in $tools"
