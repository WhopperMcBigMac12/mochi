#!/bin/sh
# Rootbeer-Mochi -- build the temp-root binary for arm64 Android.
# Requires Android NDK r27 (or any NDK with an aarch64-linux-android21 clang).
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ndk=${NDK:-${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-}}}
if [ -z "${ndk:-}" ]; then
	for c in "$HOME/android-ndk-r27d" /opt/android-ndk-r27d \
		 /usr/local/android-ndk-r27d; do
		if [ -d "$c" ]; then
			ndk=$c
			break
		fi
	done
fi
if [ -z "${ndk:-}" ] || [ ! -d "$ndk" ]; then
	echo "build.sh: set NDK to the Android NDK root" >&2
	exit 1
fi

case $(uname -s) in
Linux)  host=linux-x86_64 ;;
Darwin) host=darwin-x86_64 ;;
*)      echo "build.sh: use build.ps1 on this host" >&2; exit 1 ;;
esac

cc=$ndk/toolchains/llvm/prebuilt/$host/bin/clang
sysroot=$ndk/toolchains/llvm/prebuilt/$host/sysroot
[ -x "$cc" ] || { echo "build.sh: no clang at $cc" >&2; exit 1; }

mkdir -p "$root/build"
for entry in mochi_q2:mochi mochi_magisk:mochi_magisk; do
	src=${entry%%:*}
	out=${entry##*:}
	"$cc" --target=aarch64-linux-android21 --sysroot="$sysroot" \
		-static -fno-emulated-tls -O2 -std=gnu11 -Wall -Wextra -Wno-unused-parameter \
		-Wno-sign-compare -o "$root/build/$out" "$root/src/$src.c"
	echo "built $root/build/$out"
done
