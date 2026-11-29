$ErrorActionPreference = 'Stop'

# Full MinGW binutils/gcc (crt2.o, crtbegin.o, libgcc_eh.a) for build scripts
# and the final link. Falls back to rustup's self-contained binutils.
$w64 = 'C:\Rust\tools\w64devkit\w64devkit'
$shim = 'C:\Rust\tools\binutils-shim'
$sysroot = (rustc --print sysroot)
$selfContained = Join-Path $sysroot 'lib\rustlib\x86_64-pc-windows-gnu\bin\self-contained'
$selfContainedLib = Join-Path $sysroot 'lib\rustlib\x86_64-pc-windows-gnu\lib\self-contained'
$gccShim = 'C:\Rust\tools\gcc-shim'

$pathParts = @()
if (Test-Path (Join-Path $w64 'bin')) {
    $pathParts += (Join-Path $w64 'bin')
}
elseif (Test-Path (Join-Path $shim 'dlltool.exe')) {
    $pathParts += $shim
}
if (Test-Path $selfContained) {
    $pathParts += $selfContained
}
$env:PATH = ($pathParts -join ';') + ';' + $env:PATH

$rustflags = @('-C link-self-contained=no')
if (Test-Path (Join-Path $w64 'lib')) {
    $rustflags += "-L native=$(Join-Path $w64 'lib')"
    $gccLib = Get-ChildItem (Join-Path $w64 'lib\gcc\x86_64-w64-mingw32') -Directory -ErrorAction SilentlyContinue |
        Sort-Object Name -Descending | Select-Object -First 1
    if ($gccLib) {
        $rustflags += "-L native=$($gccLib.FullName)"
    }
}
if (Test-Path (Join-Path $gccShim 'libgcc_eh.a')) {
    $rustflags += "-L native=$gccShim"
}
if ($rustflags.Count -gt 0) {
    $env:RUSTFLAGS = ($rustflags -join ' ')
}

cargo build --release @args