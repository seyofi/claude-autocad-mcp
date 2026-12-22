<#
.SYNOPSIS
    Launch the Claude CAD Bridge POC-01 MCP server over STDIO using the project-local virtual environment.

.DESCRIPTION
    stdout is reserved for MCP protocol messages, so this script prints NOTHING to stdout.
    Any problem is reported on stderr only. All arguments are forwarded to the server,
    which accepts only --version and rejects everything else.

    Note: for Claude Desktop integration the recommended launch is the venv python.exe directly
    (see docs/CLAUDE_DESKTOP_INTEGRATION.md); wrapping in PowerShell re-encodes the pipe and is
    intended for manual/developer runs and for the automated environment tests.

    No admin rights, PATH changes, environment changes or execution-policy changes are needed.
#>
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$python = Join-Path $root '.venv\Scripts\python.exe'

if (-not (Test-Path -LiteralPath $python)) {
    [Console]::Error.WriteLine("run.ps1: project virtual environment not found at '$python'. Run scripts\setup.ps1 first.")
    exit 3
}

Set-Location -LiteralPath $root
# -I: isolated mode (ignores PYTHON* variables, user site-packages and the current directory).
& $python -I -m claude_cad_bridge.server @args
exit $LASTEXITCODE
