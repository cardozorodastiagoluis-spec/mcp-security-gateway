#Requires -Version 5.1
<#
    Compila mcp-gateway en modo release.

    Toolchain: x86_64-pc-windows-gnu (MinGW-w64).

    w64devkit se busca en el PATH y en estas rutas:
        C:\Rust\tools\w64devkit\w64devkit
        C:\w64devkit
        %LOCALAPPDATA%\w64devkit

    Si no aparece, se usa el toolchain GNU que ya tenga rustup
    (rustup default stable-x86_64-pc-windows-gnu).

    Uso:
        powershell -ExecutionPolicy Bypass -File .\build.ps1
        powershell -ExecutionPolicy Bypass -File .\build.ps1 -- --verbose
#>
$ErrorActionPreference = 'Stop'

function Find-W64Devkit {
    $candidates = @(
        'C:\Rust\tools\w64devkit\w64devkit',
        'C:\w64devkit',
        (Join-Path $env:LOCALAPPDATA 'w64devkit')
    )
    foreach ($candidate in $candidates) {
        if (Test-Path (Join-Path $candidate 'bin\gcc.exe')) {
            return $candidate
        }
    }
    return $null
}

# w64devkit 16.x no trae libgcc_eh.a; rustc lo pide al enlazar.
# Se genera un shim local en TEMP en lugar de tocar la instalación.
function New-GccEhShim {
    param([string]$W64, [string]$ShimDir)

    if (Test-Path (Join-Path $ShimDir 'libgcc_eh.a')) {
        return $ShimDir
    }

    $gccLib = Get-ChildItem (Join-Path $W64 'lib\gcc\x86_64-w64-mingw32') -Directory -ErrorAction SilentlyContinue |
        Sort-Object Name -Descending |
        Select-Object -First 1

    if (-not $gccLib) {
        return $null
    }

    $libgcc = Join-Path $gccLib.FullName 'libgcc.a'
    if (-not (Test-Path $libgcc)) {
        return $null
    }

    New-Item -ItemType Directory -Path $ShimDir -Force | Out-Null
    Copy-Item $libgcc (Join-Path $ShimDir 'libgcc_eh.a') -Force
    return $ShimDir
}

$w64 = Find-W64Devkit
$sysroot = (& rustc --print sysroot).Trim()

$pathParts = @()
$rustflags = @()

if ($w64) {
    $pathParts += (Join-Path $w64 'bin')
    # -C link-self-contained=no evita mezclar crt2.o de rustup con libs de MinGW.
    $rustflags += '-C link-self-contained=no'
    $rustflags += "-L native=$(Join-Path $w64 'lib')"

    $gccLib = Get-ChildItem (Join-Path $w64 'lib\gcc\x86_64-w64-mingw32') -Directory -ErrorAction SilentlyContinue |
        Sort-Object Name -Descending |
        Select-Object -First 1
    if ($gccLib) {
        $rustflags += "-L native=$($gccLib.FullName)"
    }

    $shim = New-GccEhShim -W64 $w64 -ShimDir (Join-Path $env:TEMP 'mcp-gateway-gcc-shim')
    if ($shim) {
        $rustflags += "-L native=$shim"
    }
}
else {
    Write-Host 'w64devkit no encontrado; se usa el toolchain GNU de rustup.' -ForegroundColor Yellow
}

$selfContained = Join-Path $sysroot 'lib\rustlib\x86_64-pc-windows-gnu\bin\self-contained'
if (Test-Path $selfContained) {
    $pathParts += $selfContained
}

if ($pathParts.Count -gt 0) {
    $env:PATH = ($pathParts -join ';') + ';' + $env:PATH
}
if ($rustflags.Count -gt 0) {
    $env:RUSTFLAGS = ($rustflags -join ' ')
}

& cargo build --release @args
exit $LASTEXITCODE