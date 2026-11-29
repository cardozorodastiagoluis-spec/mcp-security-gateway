$ErrorActionPreference = 'Stop'

$w64 = 'C:\Rust\tools\w64devkit\w64devkit'
$env:PATH = "$w64\bin;$env:PATH"
$env:RUSTFLAGS = "-C link-self-contained=no -L native=$w64\lib -L native=$w64\lib\gcc\x86_64-w64-mingw32\16.2.0 -L native=C:\Rust\tools\gcc-shim"

cargo test --release @args