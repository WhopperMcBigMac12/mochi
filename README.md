# Mochi

Quest 2 (`hollywood`) root research for **CVE-2026-98276** â€” the non-atomic
`__set_bit` on `sk_flags` in the UDP timestamp path.

- Kernel: `4.19.325-cip132-st16-g78e749c3966f`
- Firmware: HorizonOS 2.10, builds `52371960021400150` and `52371960023100150`
- Userland: Android 14 (API 34), arm64, SELinux Enforcing

This repository is the full source behind a payload that has previously shipped
sealed inside an APK. Nothing here is encrypted or stripped: the two binaries
under `payload/` are the exact plaintexts, and `src/` builds them.

## Status â€” read this first

**The race is not landing.** Two instrumented runs on `52371960023100150`:

| run | attempts | duration | rate | result |
|---|---|---|---|---|
| 1 | 8,704 | 7m43s | 18â€“20/s | no win, ended by its own watch window |
| 2 | 33,792 | 25m | 22/s | no win, ended by its own watch window |

Everything upstream is confirmed working: the KASLR leak resolves `commit_creds`,
`init_cred` and `tasklet`; the reclaim send takes the designed `cerr=104`
(ECONNRESET) / `cerr=32` (EPIPE) path; the close lands inside the measured packet
train. What is not confirmed is that the groomed free ever loses the
`SOCK_RCU_FREE` bit under the current sweep geometry.

The kernel is verified unpatched. `sock_get_timestamp` at `0xffffff8008d42898`
(0x114 bytes) updates `sk_flags` with a plain `ldr` / `orr` / `str` and contains
no `lock_sock`; the 5.10 fix never reached the 4.19 branch. The bug is there â€”
the trigger is what is under investigation.

Treat this as a research tree, not a working root.

## Layout

```
src/mochi_q2.c        exploit: UDP sock race, tasklet payload, KASLR leak
src/mochi_magisk.c    post-root layer: module overlay, /system/bin/su, daemon
src/targets/*.json    offset tables, one per supported build
tools/asuid.c         exec as another uid (CAP_SETUID is all the plant leaves)
tools/fixdir.c        chmod a directory tree the plant cannot chmod itself
tools/submount.c      in-memory bind mirror of /system/bin
tools/rb_daemon.c     uid-0 fallback daemon for hosts where Magisk cannot run
tools/rb_su.c         client for that daemon
tools/librootbeer_su.c  LD_PRELOAD shim for Magisk's su prompt FIFO
examples/mochi-hello   minimal module (module.prop + scripts + a system file)
payload/mochi          unsealed exploit binary
payload/mochi_magisk   unsealed layer binary
docs/RUN-1.3.1.txt     field record: what was measured, what changed, why
```

## Build

NDK r27. The scripts resolve `$NDK` / `%NDK%`, then `ANDROID_NDK_HOME`, then
`ANDROID_NDK_ROOT`, then common install paths.

```sh
./build.sh
```

```powershell
.\build.ps1
```

Both binaries are static `aarch64` ELF for Android 21. Manual command for the
exploit:

```sh
$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/clang \
  --target=aarch64-linux-android21 \
  --sysroot=$NDK/toolchains/llvm/prebuilt/linux-x86_64/sysroot \
  -static -O2 -std=gnu11 -Wall -Wextra \
  -o build/mochi src/mochi_q2.c
```

Tool builds live in the same script and use `--target=aarch64-linux-android34`
against `tools/*.c`.

## Run

Push both binaries and start from an `adb shell` so the tracefs KASLR leak is
available; `untrusted_app` cannot read it.

```sh
adb push build/mochi build/mochi_magisk /data/local/tmp/
adb shell chmod 755 /data/local/tmp/mochi /data/local/tmp/mochi_magisk
adb shell /data/local/tmp/mochi -b 52371960023100150 \
    -c "/data/local/tmp/mochi_magisk --post-root" \
    -l /data/local/tmp/mochi.log
```

`-c` runs after `commit_creds`, so the layer starts with root and SELinux
already permissive. On a win the exploit stays alive and serves a line shell on
`127.0.0.1:4444`.

If the base is already known, `-k <hex>` skips the leak.

Options that matter when tuning: `-a` attempts, `-n` groom sockets, `-f` park
filter length, `-B` burst, `-S` / `-P` close-delay step and period, `-V` bind
phase width, `-x` pressure threads per racer CPU, `-p` preflight only.

`-x` exists because both sides of this race are three-instruction
read-modify-writes of `sk_flags` (verified in the Dec 7 image at
`sock_get_timestampns 0xffffff8008d429ac` and `udp_lib_get_port
0xffffff8008e3312c`). That is a ~2 ns window, so a lost update requires the
racer to be preempted between its load and its store; the spinners force CFS to
rotate it. Rate drops â€” that is the trade.

## Sealed payloads â€” how they open

The APK variant shipped both binaries as AES-256-GCM blobs in
`12-byte IV || ciphertext || 16-byte tag` form, keyed from two `int[8]` arrays
XORed at runtime. The key is:

```
34d2939179380850a8445fa185e9bf7a85e97fdfabfc667a1ee1e112f0804106
```

Digests of the plaintexts, unchanged from the sealed build:

```
mochi         463176  sha256 688ef86136e50864f49d9f7fbd6f1dcd0245ba479d581131ff45dc44320672cb
mochi_magisk  460680  sha256 3bc9a893cd0c62c78a4b2b61cf0157a871d71e682c9cc9ffc1449b5e0ea4f200
```

`payload/` holds those plaintexts. The binaries are stripped, but `src/` is the
same code and builds byte-comparable output with the toolchain above.

## Layer behaviour

`mochi_magisk --post-root` does, in order:

1. creates `/data/adb/{modules,post-fs-data.d,service.d,mochi}`;
2. joins init's mount namespace (`setns` on `/proc/1/ns/mnt`);
3. for each of `system, system_ext, product, vendor, odm`: merges every enabled
   module's subtree into a staging upper and mounts an overlay over the live
   partition, always adding `su` to `system/bin` and `system/xbin`;
4. runs `post-fs-data.d/*`, then each module's `post-fs-data.sh`, then
   `service.d/*`, `service.sh`, `boot-completed.sh`;
5. starts the su daemon on `/dev/mochi_su`.

`su` policy lives in `/data/adb/mochi/config`. Default allows uid 0 and 2000
(shell). `allow_apps=1` opens it to every app uid â€” that is a real trust
boundary, not a convenience flag.

## Limits

- One boot. Reboot drops root, the overlay and the su daemon.
- One kernel. Offsets are compiled in; the build string is only a guard.
- The module layer needs SELinux permissive for arbitrary module content.
  `--post-root` does not set it; the exploit's `root_payload()` does.
- A failed plant parks the parent holding a zombie whose stale timer is only
  erased when that zombie is released. Reboot before any retry.

