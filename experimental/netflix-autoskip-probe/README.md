# Netflix TV AutoSkip — runtime recon probe (device: TCL C6K / Realtek G15)

Read-only Frida-gadget probe (`autoskip_probe.js`) that locates the appboot JS markers behind
Skip Intro / Skip Recap / Next Episode on Netflix TV. The mobile Compose anchors do not exist in
the TV DEX (APK sweep: `../../docs/netflix-autoskip-port-analysis.md`); this probe finds the
JS-heap equivalents so the kill can be designed like the shipped ad-kills (seam-lock per
`../netflix-adprobe/adprobe-jsvm-tap.js`).

## Device facts (target)

- TCL C6K, Realtek SoC (RTD6748-class, G15 platform, 2026 batches).
- Silicon is arm64-v8a, but the system userspace is **armeabi-v7a** -> the `armeabi-v7a` .apkm
  split and the template's armeabi-v7a frida-gadget are the correct pair. No ABI barrier.
- Verify on device anyway before the run (branch below if it contradicts this).

## 0. Connect the TV over ADB

1. On the TV: Settings -> Device Preferences -> About -> select **Android TV OS / Build** and
   tap 7x to enable Developer options. (Realtek/TCL firmware labels vary slightly by build.)
2. Device Preferences -> Developer options -> enable **USB debugging** and
   **Network debugging** (a.k.a. Wireless debugging). If the wireless flow shows a pairing
   code/IP:port, use `adb pair <ip>:<port> <code>` first, then `adb connect <ip>:5555`.
   A USB cable to the PC also works and skips pairing.
3. From the PC (adb from the scrcpy bundle is on PATH in this environment):

   ```sh
   adb connect <TV_IP>:5555
   adb devices                       # expect: device (not unauthorized/offline)
   adb shell getprop ro.product.cpu.abi       # expect: armeabi-v7a
   adb shell getprop ro.product.cpu.abilist   # expect armeabi-v7a first
   adb shell getprop ro.build.version.release
   adb shell dumpsys package com.netflix.ninja | grep -E 'versionName|versionCode'
   ```

   **STOP branch:** if `abilist` is arm64-first, the v7a split/gadget pair is wrong for this
   firmware — report back before proceeding (an arm64 .apkm + arm64 gadget would be needed).

## 1. Build the recon APK (patched 13.2.2, probe instead of killads.js)

Recon runs on **13.2.2 (27250)** first: its CertCheck anchor resolves, so a re-signed build
launches. (13.2.5's anchor is statically absent — blocked pending its own recon.)

1. In this repo, for the recon build only, replace the bundled script content with the probe:

   ```sh
   cp patches/src/main/resources/netflix/native/killads.js /tmp/killads.js.bak
   cp experimental/netflix-autoskip-probe/autoskip_probe.js \
      patches/src/main/resources/netflix/native/killads.js
   ```

   (On Windows/MSYS adapt paths; restore with the .bak / `git checkout -- <path>` afterwards.
   Do not commit the swapped script.)
2. Build the bundle and patch the stock 13.2.2 .apkm, selecting the gadget chain
   (the loader patch `loadGadgetPatch` depends on `bundleGadgetPatch`; the cert-check patch
   must also be on). Use Morphe CLI's own selection/help — exact flags vary by CLI version:

   ```sh
   ./gradlew :patches:build
   morphe patch --help
   morphe patch ../APKS/com.netflix.ninja_13.2.2-27250_*.apkm   # select: cert-check + gadget loader/bundle
   ```

   If the CLI wants each split, pass base + `split_config.armeabi_v7a.apk` from the .apkm.
3. If a newer Netflix is already installed on the TV, downgrade first (same signer):
   `adb uninstall com.netflix.ninja` then install the patched output
   (`adb install-multiple base.apk split_config.armeabi_v7a.apk` per CLI output layout),
   or let Morphe's install flow do it.

## 2. Capture

```sh
adb logcat -s ASKIP:*        # live: ring buffer rolls fast on Netflix — do not rely on logcat -d
```

Then on the TV: launch Netflix -> pick a series episode with a known intro
(the Skip Intro button appears in the first ~1-2 minutes) -> let it play through the intro.
For the next-episode/post-play markers, afterwards play a short episode (or a title whose
credits roll quickly) to the end-of-episode screen. The probe runs ~6 minutes (360 passes).

Expected logcat shape:

```
ASKIP armed: ...
ASKIP HIT [skipIntro] @0x... :: <sanitized JS context containing the marker>
ASKIP pass12 counts={"skipIntro":2,...} captured={...} bundleDumped=true
ASKIP DUMP /sdcard/Android/data/com.netflix.ninja/files/nfdump/0_bundle_JS.bin (4194304 bytes, JS)
```

A hit only counts as JS-source when the sanitized context contains the marker (binary/network
buffers are filtered out — the CLCS_PROBE lesson). Count-only keys (`gibbon.load`, `appboot`)
confirm bundle residency.

## 3. Pull and analyze offline

```sh
adb pull /sdcard/Android/data/com.netflix.ninja/files/nfdump ./captures
# on the PC: grep the bundle dump for the captured markers + neighbours to seam-lock:
#   consumer (branches on the marker) -> upstream segment source (single edit point)
```

Deliverable from recon: the exact consumer anchor + upstream source form (code-form vs data-form),
which decides the shipped kill shape in `killads.js` behind a default-OFF `AUTOSKIP_ENABLED`
flag flipped by a `resourcePatch` (household-suppression pattern) in the Netflix patch set.

## Safety

The probe is read-only: `Memory.scanSync` + bounded `readCString` windows + file writes only
inside the app's own external files dir. It never writes to Netflix memory. Heavy scans are
pass-capped; if the UI stutters, stop the capture — partial counts + one bundle dump are enough.
