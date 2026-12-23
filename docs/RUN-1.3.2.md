# 🍡 Mochi! 1.5 — app 1.3.2 (33)

App `versionName`: **1.3.2** (`versionCode`: **33**)
Quest 2 (`hollywood`) · kernel `4.19.325-cip132-st16-g78e749c3966f` · CVE-2026-98276

**The rate fix worked. The race still did not land. This release changes what the run spends its attempts on.**

## What the 1.3.1 run showed

33,792 attempts in 25 minutes at 22/s — 3.9× the previous attempt count — with no win. The log also showed the run degrading as it went:

- rate fell 45/s → 22/s over the session
- `gr` climbed 14 ms → 45–74 ms
- closer releases failed in bursts: six inside four seconds at 21:32:14
- `bt` spiked to 1.44 ms once, `rel` to −192 µs

Two runs and 42,000 attempts have now produced no hit, so attempt count is not the limiting factor. Per-attempt quality is.

## What changed in 1.3.2

| | 1.3.1 | 1.3.2 |
|---|---|---|
| attempts | 40,000 | **8,000** |
| groom sockets | 256 | **512** |
| park filter | 1023 | 1023 |
| watch window | 25 min | **12 min** |

- **Groom goes back to 512.** It is not only setup cost: it shapes the slab the freed socket is reclaimed into. Trimming it bought ~40% off setup and an unknown amount of reliability, which is the wrong trade.
- **Budget drops to 8,000.** The payload was built for ~2-minute runs; at 45/s that budget is three minutes of the good regime instead of twenty-five minutes of the degraded one.
- **Window 12 min** so the run cannot outlive the device's stamina.
- Reboot between runs. The parked parent holds a zombie whose stale timer only clears on release.

## What to watch

```
[INFO] Mochi tuning: -a 8000 -n 512 -f 1023
[INFO] [+] preflight ok build=52371960023100150 filt=1023 groom=512 burst=32 ctl_len=20479
[INFO] [*] attempt=512 ... rate=45/s
```

If a run still misses, the next lever is not more attempts — it is `-B 32 -S 25 -P 9000`, which forces a 25 ns close sweep instead of the nine 3.2 µs steps the current auto-sweep produces against a ~19 µs train.

## Honest status

This is the next experiment, not a verified fix. The kernel is confirmed unpatched (`sock_get_timestamp` at `0xffffff8008d42898` takes no socket lock), the KASLR leak is confirmed, and the reclaim path is confirmed by its designed errno. The missing piece is the groomed free landing in the forged control buffer, and that has not been observed yet on this build.

## Install

```
adb reboot
adb wait-for-device
adb install -r app-release.apk
```

Same signing key as every earlier release, so this updates in place. `SonaCreator216/Rootbeer-Updates` stays on 1.3.0 — nothing here touches the Quest 3 / 3S path.
