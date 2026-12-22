<#
.SYNOPSIS
    Create or verify the project-local virtual environment and install the hash-pinned dependencies.

.PARAMETER CheckOnly
    Verify the environment and change nothing (no venv creation, no installs).

.PARAMETER Deep
    With the verification: also re-hash every installed file of every locked package against its
    dist-info/RECORD (detects post-install tampering; takes ~30 s).

.DESCRIPTION
    Safety guarantees:
      * Only ever installs into <project>\.venv (always calls "<venv>\Scripts\python.exe -m pip").
      * Never installs system-wide software, never touches PATH, environment variables,
        the registry or the PowerShell execution policy, and never needs administrator rights.
      * Supply chain: every package is installed with --require-hashes --only-binary=:all: --no-deps from
        requirements-build-hashed.txt (pip + setuptools) and requirements-hashed.txt (runtime + dev). A tampered or
        unexpected file fails the install, and nothing is built from source (no setup.py code runs at install time).
        The project itself is installed in editable mode with --no-build-isolation, so its build backend is the
        pinned+hashed setuptools rather than a fresh unpinned download.
#>
param(
    [switch]$CheckOnly,
    [switch]$Deep
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$venv = Join-Path $root '.venv'
$venvPython = Join-Path $venv 'Scripts\python.exe'
$buildLock = Join-Path $root 'requirements-build-hashed.txt'
$hashedLock = Join-Path $root 'requirements-hashed.txt'
$verifier = Join-Path $root 'scripts\supply_chain\verify_environment.py'

function Stop-Setup([string]$Message, [int]$Code = 1) {
    [Console]::Error.WriteLine("setup.ps1: $Message")
    exit $Code
}

function Invoke-Python([string]$Exe, [string[]]$PyArgs) {
    $output = & $Exe @PyArgs
    if ($LASTEXITCODE -ne 0) { Stop-Setup "command failed: $Exe $($PyArgs -join ' ')" 2 }
    return $output
}

# --- 1. Virtual environment ---------------------------------------------------
if (-not (Test-Path -LiteralPath $venvPython)) {
    if ($CheckOnly) { Stop-Setup "virtual environment missing at '$venv' (CheckOnly: not creating it)." 3 }

    $basePython = Get-Command python -ErrorAction SilentlyContinue
    if (-not $basePython) { Stop-Setup "no 'python' found on PATH; install Python 3.11+ (owner approval required)." 4 }
    # NOTE: no double quotes inside inline Python - Windows PowerShell 5.1 strips them from native arguments.
    $probe = Invoke-Python $basePython.Source @('-c', 'import sys; print(sys.version_info[0], sys.version_info[1], int(sys.maxsize > 2**32))')
    $parts = ($probe -join ' ').Trim().Split(' ')
    if ([int]$parts[0] -ne 3 -or [int]$parts[1] -lt 11 -or [int]$parts[2] -ne 1) {
        Stop-Setup "Python 3.11+ (64-bit) required, found: $probe" 4
    }
    Write-Host "Creating virtual environment in $venv"
    Invoke-Python $basePython.Source @('-m', 'venv', $venv) | Out-Null
}

# Confirm the interpreter really is an isolated venv located inside the project.
$prefix = (Invoke-Python $venvPython @('-c', 'import sys; print(sys.prefix); print(sys.base_prefix)'))
if ($prefix[0].TrimEnd('\') -ine $venv.TrimEnd('\')) { Stop-Setup "venv interpreter reports prefix '$($prefix[0])', expected '$venv'." 5 }
if ($prefix[0] -ieq $prefix[1]) { Stop-Setup "interpreter is not running inside a virtual environment." 5 }

# --- 2. Dependencies (hash-enforced) ---------------------------------------------
if (-not $CheckOnly) {
    foreach ($f in $buildLock, $hashedLock) { if (-not (Test-Path -LiteralPath $f)) { Stop-Setup "missing $f" 6 } }
    Write-Host "Installing hash-pinned dependencies into the project venv only"
    # --no-cache-dir: do not write pip's per-user HTTP/wheel cache outside the project directory.
    $pipInstall = @('-m', 'pip', 'install', '--disable-pip-version-check', '--no-cache-dir', '--require-hashes', '--only-binary=:all:', '--no-deps')
    Invoke-Python $venvPython ($pipInstall + @('-r', $buildLock)) | Out-Null     # pip + setuptools first (pip upgrades itself)
    Invoke-Python $venvPython ($pipInstall + @('-r', $hashedLock)) | Out-Null    # runtime + dev packages
    Invoke-Python $venvPython @('-m', 'pip', 'install', '--disable-pip-version-check', '--no-cache-dir', '--no-deps', '--no-build-isolation', '-e', $root) | Out-Null
}

# --- 3. Verification ------------------------------------------------------------
Invoke-Python $venvPython @('-m', 'pip', 'check') | Out-Null
$verifyArgs = @('-I', $verifier)
if (-not $Deep) { $verifyArgs += '--skip-records' }
Invoke-Python $venvPython $verifyArgs | ForEach-Object { Write-Host $_ }
# Single-line, single-quote-only Python (see the PowerShell 5.1 quoting note above).
$check = "import importlib.metadata as m, sys; import claude_cad_bridge; print('python', sys.version.split()[0], '| mcp', m.version('mcp'), '| pip', m.version('pip'), '| claude-cad-bridge', m.version('claude-cad-bridge'))"
Invoke-Python $venvPython @('-I', '-c', $check) | ForEach-Object { Write-Host $_ }
Write-Host "Environment OK."
exit 0
