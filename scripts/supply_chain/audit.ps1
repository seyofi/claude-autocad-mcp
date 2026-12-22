<#
.SYNOPSIS
    Reproducible dependency vulnerability audit (pip-audit in an isolated, hash-installed tools venv).

.PARAMETER Bootstrap
    Create .tools\audit-venv (inside the project, git-ignored) and install pip-audit and its dependencies with
    --require-hashes --only-binary=:all: from scripts\supply_chain\requirements-audit-hashed.txt.

.DESCRIPTION
    Audits, writing timestamped JSON under docs\audit\:
      * requirements-hashed.txt (runtime + dev packages)   against the PyPI advisory service AND the OSV database
      * requirements-build-hashed.txt (pip, setuptools)    against PyPI
      * the audit tool's own hashed lock                   against PyPI
      * the INSTALLED runtime environment (.venv)          against PyPI and OSV
    Only public package names and versions leave the machine (to pypi.org / api.osv.dev). Caches stay in .tools\.
    Exit code: 0 = no vulnerabilities in any result, 1 = at least one finding, 2 = tooling problem.
#>
param([switch]$Bootstrap)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\..')).Path
$tools = Join-Path $root '.tools\audit-venv'
$toolsPy = Join-Path $tools 'Scripts\python.exe'
$runtimePy = Join-Path $root '.venv\Scripts\python.exe'
$cache = Join-Path $root '.tools\pip-audit-cache'
$sc = Join-Path $root 'scripts\supply_chain'

if ($Bootstrap) {
    if (-not (Test-Path -LiteralPath $toolsPy)) {
        $base = Get-Command python -ErrorAction Stop
        New-Item -ItemType Directory -Force (Join-Path $root '.tools') | Out-Null
        & $base.Source -m venv $tools
    }
    $pipInstall = @('-m', 'pip', 'install', '--disable-pip-version-check', '--no-cache-dir', '--require-hashes', '--only-binary=:all:', '--no-deps')
    & $toolsPy @pipInstall -r (Join-Path $root 'requirements-build-hashed.txt')   # pip itself (>= 26.2) + setuptools
    if ($LASTEXITCODE -ne 0) { exit 2 }
    & $toolsPy @pipInstall -r (Join-Path $sc 'requirements-audit-hashed.txt')
    if ($LASTEXITCODE -ne 0) { exit 2 }
}
if (-not (Test-Path -LiteralPath $toolsPy)) { [Console]::Error.WriteLine('audit tools venv missing; run: scripts\supply_chain\audit.ps1 -Bootstrap'); exit 2 }

$auditVersion = & $toolsPy -m pip_audit --version
$stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMdd-HHmmss') + 'Z'
Write-Host "tool: $auditVersion | UTC stamp: $stamp"
New-Item -ItemType Directory -Force (Join-Path $root 'docs\audit') | Out-Null
$sitePackages = Join-Path $root '.venv\Lib\site-packages'
$runs = @(
    @{ n = 'runtime-lock-pypi'; a = @('-r', (Join-Path $root 'requirements-hashed.txt'), '--require-hashes', '--disable-pip', '-s', 'pypi') },
    @{ n = 'runtime-lock-osv'; a = @('-r', (Join-Path $root 'requirements-hashed.txt'), '--require-hashes', '--disable-pip', '-s', 'osv') },
    @{ n = 'build-lock-pypi'; a = @('-r', (Join-Path $root 'requirements-build-hashed.txt'), '--require-hashes', '--disable-pip', '-s', 'pypi') },
    @{ n = 'audit-tool-lock-pypi'; a = @('-r', (Join-Path $sc 'requirements-audit-hashed.txt'), '--require-hashes', '--disable-pip', '-s', 'pypi') },
    @{ n = 'installed-runtime-env-pypi'; a = @('--path', $sitePackages, '-s', 'pypi') },
    @{ n = 'installed-runtime-env-osv'; a = @('--path', $sitePackages, '-s', 'osv') }
)
$ErrorActionPreference = 'Continue'   # pip-audit writes warnings to stderr; Windows PowerShell 5.1 would turn them into errors under 'Stop'
foreach ($r in $runs) {
    $out = Join-Path $root "docs\audit\pip-audit-$($r.n)-$stamp.json"
    & $toolsPy -m pip_audit @($r.a) -f json --desc on --aliases on --progress-spinner off --cache-dir $cache --timeout 60 -o $out 2>$null
    if (-not (Test-Path -LiteralPath $out)) { [Console]::Error.WriteLine("no output for $($r.n) (network or tooling problem)"); exit 2 }
}
& $runtimePy -I (Join-Path $sc 'summarize_audit.py') $stamp --fail-on-vulns
exit $LASTEXITCODE
