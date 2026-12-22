#requires -Version 5.1
<#
.SYNOPSIS
  Compiles the read-only AutoCAD 2026 plug-in (ClaudeCadBridge.dll) from connector\src.
.DESCRIPTION
  Uses the C# compiler of any installed .NET SDK and compiles against the installed .NET 8 runtime and the managed
  assemblies of the installed AutoCAD 2026. Downloads nothing, installs nothing, changes no setting.
  -Test builds the test variant (adds CCB_TEST_SERVE) into connector\dist-test. It is for the automated tests only.
#>
param(
    [switch]$Test,
    [string]$AutoCadDir = 'C:\Program Files\Autodesk\AutoCAD 2026',
    [string]$OutDir
)
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $OutDir) { $OutDir = Join-Path $here $(if ($Test) { 'dist-test' } else { 'dist' }) }

$dotnetRoot = Join-Path $env:ProgramFiles 'dotnet'
function Get-LatestFolder([string]$Parent, [string]$Pattern) {
    Get-ChildItem -LiteralPath $Parent -Directory -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match $Pattern } |
        Sort-Object { [version]($_.Name -replace '-.*$', '') } | Select-Object -Last 1
}
$runtime = Get-LatestFolder (Join-Path $dotnetRoot 'shared\Microsoft.NETCore.App') '^8\.\d+\.\d+$'
$desktop = Get-LatestFolder (Join-Path $dotnetRoot 'shared\Microsoft.WindowsDesktop.App') '^8\.\d+\.\d+$'
if (-not $runtime -or -not $desktop) { throw '.NET 8 runtime (NETCore.App and WindowsDesktop.App 8.0.x) not found.' }
$csc = Get-ChildItem -LiteralPath (Join-Path $dotnetRoot 'sdk') -Directory | Sort-Object { [version]($_.Name -replace '-.*$', '') } -Descending |
    ForEach-Object { Join-Path $_.FullName 'Roslyn\bincore\csc.dll' } | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
if (-not $csc) { throw 'No .NET SDK with the C# compiler was found.' }

$refs = New-Object System.Collections.Generic.List[string]
foreach ($file in Get-ChildItem -LiteralPath $runtime.FullName -Filter *.dll) {
    try { [void][System.Reflection.AssemblyName]::GetAssemblyName($file.FullName); $refs.Add($file.FullName) } catch {}
}
foreach ($name in 'System.Windows.Forms.dll', 'System.Windows.Forms.Primitives.dll', 'System.Drawing.Common.dll') {
    $path = Join-Path $desktop.FullName $name
    if (Test-Path -LiteralPath $path) {
        for ($i = $refs.Count - 1; $i -ge 0; $i--) { if ((Split-Path -Leaf $refs[$i]) -ieq $name) { $refs.RemoveAt($i) } }
        $refs.Add($path)
    }
}
foreach ($name in 'accoremgd.dll', 'acdbmgd.dll') {
    $path = Join-Path $AutoCadDir $name
    if (-not (Test-Path -LiteralPath $path)) { throw "AutoCAD 2026 assembly not found: $path" }
    $refs.Add($path)
}

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$output = Join-Path $OutDir 'ClaudeCadBridge.dll'
$lines = @($refs | ForEach-Object { "-r:`"$_`"" })
$lines += '-nologo', '-nostdlib', '-target:library', '-platform:x64', '-langversion:12', '-optimize+', '-deterministic+', '-utf8output'
if ($Test) { $lines += '-define:CCB_TEST' }
$lines += "-out:`"$output`""
$lines += Get-ChildItem -LiteralPath (Join-Path $here 'src') -Filter *.cs | Sort-Object Name | ForEach-Object { "`"$($_.FullName)`"" }
$rsp = Join-Path $OutDir 'build.rsp'
$lines | Set-Content -LiteralPath $rsp -Encoding utf8
& (Join-Path $dotnetRoot 'dotnet.exe') $csc -noconfig "@$rsp"
if ($LASTEXITCODE -ne 0) { throw "Compilation failed (exit $LASTEXITCODE)." }
Remove-Item -LiteralPath $rsp
"Built: $output"
"SHA-256: $((Get-FileHash -LiteralPath $output -Algorithm SHA256).Hash)"
