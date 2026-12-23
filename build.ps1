# Rootbeer-Mochi -- build the temp-root binary for arm64 Android (Windows host).
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path

$ndk = $env:NDK
if (-not $ndk) { $ndk = $env:ANDROID_NDK_HOME }
if (-not $ndk) { $ndk = $env:ANDROID_NDK_ROOT }
if (-not $ndk) {
    $candidates = @(
        "$env:LOCALAPPDATA\Android\Sdk\ndk\27.0.12077973",
        "$env:TEMP\ndk\android-ndk-r27d",
        "C:\android-ndk-r27d"
    )
    foreach ($c in $candidates) {
        if (Test-Path $c) { $ndk = $c; break }
    }
}
if (-not $ndk -or -not (Test-Path $ndk)) {
    throw "set NDK to the Android NDK root"
}

$pre = Join-Path $ndk 'toolchains\llvm\prebuilt\windows-x86_64'
$cc = Join-Path $pre 'bin\clang.exe'
$sysroot = Join-Path $pre 'sysroot'
if (-not (Test-Path $cc)) { throw "no clang at $cc" }

New-Item -ItemType Directory -Force -Path (Join-Path $root 'build') | Out-Null
$targets = @(
    @{ Src = 'src\mochi_q2.c'; Out = 'build\mochi' },
    @{ Src = 'src\mochi_magisk.c'; Out = 'build\mochi_magisk' }
)
foreach ($t in $targets) {
    & $cc --target=aarch64-linux-android21 "--sysroot=$sysroot" `
        -static -fno-emulated-tls -O2 -std=gnu11 -Wall -Wextra -Wno-unused-parameter `
        -Wno-sign-compare -s -o (Join-Path $root $t.Out) `
        (Join-Path $root $t.Src)
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    Write-Host "built $(Join-Path $root $t.Out)"
}
