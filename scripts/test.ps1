<#
.SYNOPSIS
    Run the full automated test suite with the project-local virtual environment.

.PARAMETER PytestArgs
    Extra arguments forwarded to pytest, e.g.  .\scripts\test.ps1 -k security -x

.DESCRIPTION
    Runs without administrator privileges. Exit code is pytest's exit code.
#>
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$python = Join-Path $root '.venv\Scripts\python.exe'

if (-not (Test-Path -LiteralPath $python)) {
    Write-Error "Project virtual environment not found at '$python'. Run scripts\setup.ps1 first."
    exit 3
}

Set-Location -LiteralPath $root
& $python -I -m pytest @args
exit $LASTEXITCODE
