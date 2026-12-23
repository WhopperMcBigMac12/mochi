# 🍡 Mochi! 1.6 — app 1.3.3 (34)

App `versionName`: **1.3.3** (`versionCode`: **34**)
Quest 2 (`hollywood`) · kernel `4.19.325-cip132-st16-g78e749c3966f` · CVE-2026-98276

**Experimental. The race now targets the thing that was actually blocking it: preemption inside the flag update.**

## The finding

Disassembled from the shipped Dec 7 kernel:

```
sock_get_timestampns   0xffffff8008d429ac
0x…29d0  ldr  x8, [x0, #0x60]
0x…29dc  orr  x10, x8, #0x80
0x…29e4  str  x10, [x20, #0x60]      ; 3 instructions after the load

udp_lib_get_port       0xffffff8008e3312c
0x…312c  ldr  x8, [x19, #0x60]
0x…3134  orr  x8, x8, #0x1000000
0x…3138  str  x8, [x19, #0x60]       ; 3 instructions after the load
```

The bug is real and unpatched. The problem is the size of the window: the ioctl's load-to-store gap is about two nanoseconds. No amount of sweep precision puts a store inside two nanoseconds when the jitter in the competing syscall is measured in microseconds — which is exactly what 82,000 attempts across three runs produced: nothing.

## What changed

A lost update on a bare read-modify-write requires the racing thread to be **preempted between its load and its store**. That widens the gap from ~2 ns to a scheduling quantum. Mochi previously did the opposite — every racer pinned, one pair at a time, so the scheduler had no reason to interrupt mid-sequence.

- New `-x <n>` pressure option: spinner threads pinned to the ioctl and bind CPUs that yield constantly, forcing the scheduler to rotate the racers.
- The app now launches with `-x 2`.
- The kernel is `CONFIG_PREEMPT=y`, so preemption inside the sequence is possible; that is what this build leans on.

## What to expect

```
[INFO] Mochi tuning: -a 8000 -n 512 -f 1023 -x 2
[*] pressure: 2 thread(s) per racer CPU (preempt the RMW)
[*] attempt=512 ... rate=NN/s
```

Rate will be lower than 1.3.2 — the spinners cost CPU, that is the point. Judge it on wins per attempt, not attempts per second.

If it misses, the next lever is `-x 4`, then `-B 32 -S 25 -P 9000` for a 25 ns close sweep.

## Honest status

This is an experiment with a specific mechanism behind it, not a verified fix. It could still fail, and if it does the answer is a different primitive rather than more tuning. Reboot before every retry.

## Install

```
adb reboot
adb wait-for-device
adb install -r app-release.apk
```

Same signing key. `SonaCreator216/Rootbeer-Updates` receives the same build as version alignment; the Quest 3 / 3S path is unchanged.
