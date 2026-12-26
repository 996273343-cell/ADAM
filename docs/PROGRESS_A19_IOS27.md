# ADAM Research Progress on A19 / iOS 27.0

**Subtitle:** Borrowed Root on iPhone Air — Terminus KRW → Sandbox Extensions → RemoteCall into an Unsandboxed Root Daemon, Without an SPTM Bypass

- **Date:** December 26, 2026
- **Device:** iPhone Air (`iPhone18,4`), A19 Pro (`T8150`), arm64e
- **OS build:** iOS 27.0 (`24A437`), Darwin 27.0.0 (`xnu-13432.2.10~2/RELEASE_ARM64_T8150`)
- **Status:** Partial research chain. **Not** a full jailbreak, **not** a public release, **not** a rootless bootstrap with working Sileo yet.
- **Language:** **English** · [简体中文](PROGRESS_A19_IOS27.zh-CN.md)

---

## 1. Executive Summary

ADAM currently demonstrates the following chain on a physical iPhone Air running iOS 27.0 (`24A437`):

1. **Kernel read/write (KRW)** using the Terminus ANE vulnerability, ported to the exact `iPhone18,4` / `24A437` kernelcache and memory layout.
2. **Filesystem sandbox escape** by issuing and consuming sandbox file extensions for `/` and `/private/var`, cached per boot.
3. **Borrowed root execution**: instead of modifying SPTM-protected process credentials (which fault), ADAM uses userland RemoteCall to hijack a thread inside **`dtdeviceinfod`**, a running daemon that has **`uid=0` and no sandbox** (`label->sandbox == 0xffffffffffffffff`).
4. Inside `dtdeviceinfod`, ADAM executes arbitrary libc calls and `posix_spawn`s **Apple platform binaries as root** (verified with `/sbin/mount` writing a `uid=0` output file), then **restores the hijacked thread cleanly** (`remote getpid passed=1`).
5. Custom (non-Apple-trusted) Mach-O binaries are still blocked by **AMFI**: both an Ad Hoc distribution-signed binary with an embedded provisioning profile and an ad-hoc binary with `get-task-allow=true` fail `posix_spawn` with `EPERM (1)`, and `DYLD_INSERT_LIBRARIES` injection into a platform binary fails at dyld load time.

**What this means:** on A19 Pro with SPTM intact and *no SPTM bypass*, we have a reproducible bridge from an app-level kernel read/write primitive to **root child-process execution of Apple-signed platform tools**. We have not crossed the boundary to running arbitrary third-party executables or installing a working rootless bootstrap + Sileo.

**Public landscape context (as of December 26, 2026):** there is no public full jailbreak for iOS 27 on any device, and no public jailbreak of any iOS version for A18/A19 devices. The Terminus authors themselves state that Terminus is a KRW primitive and that they do not have an SPTM bypass. We therefore believe the "borrowed root daemon + platform binary spawn" stage documented here is a useful, concrete data point for the community — without claiming that private research groups do not already hold further progress.

---

## 2. Credits and Prior Art

ADAM stands on public work. Specific components and their origins:

- **Terminus kernel exploit (ANE KRW primitive):** The Revealer Project, credited publicly to `@0xjohnny` with help from `@forcequitOS`, `@htrowii`, and `@weezerOSINT`. Terminus publicly announced support/testing across devices from iPhone 11 to iPhone Duo on iOS 27.0–27.2.1; its public offset table did **not** include `iPhone18,4` on `24A437`. Terminus is fixed in iOS 27.3.
- **RemoteCall userland thread hijacking:** built on the RemoteCall mechanism present in the codebase Terminus demo lineage (exception-port based thread control and remote function invocation), extended by ADAM to arbitrary non-SpringBoard daemon targets and non-destructive thread restoration.
- **Patchfinder (`kpf`) and sandbox token issuance:** derived from the FilzaJailed27 / FilzaSlop line of codebases. Used to locate `allproc`, `proc`/`ucred`/`label` layout offsets on-device and issue file sandbox extensions.
- **Apple platform security references:** Apple Platform Security documentation on SPTM/TXM, and XNU open-source headers (`EXTERNAL_HEADERS/CoreTrust/CTEvaluate.h`, `bsd/kern/kern_codesigning.c`).

ADAM's own contributions described in this document are the **`24A437` / `iPhone18,4` port**, the **SPTM data-write exclusion matrix**, the **generalization of RemoteCall to unsandboxed root daemons (`dtdeviceinfod`)**, the **borrowed-root file and `posix_spawn` execution chain with verified thread restoration**, and the **24A437 AMFI policy analysis**.

---

## 3. End-to-End Chain Diagram

```
┌─────────────────────────────────────────────────────────────────────┐
│ ADAM app (mobile, uid=501, sandboxed, Developer-signed bundle)      │
└───────────────┬─────────────────────────────────────────────────────┘
                │ 1. Terminus ANE KRW (ported to iPhone18,4 / 24A437)
                ▼
┌─────────────────────────────────────────────────────────────────────┐
│ Kernel read/write (physical/virtual kernel memory via ANE carrier)  │
│   - KASLR slide recovery (~1.2s on settled boot)                    │
│   - Bulk read/write session + exact H18 offsets                     │
└───────────────┬─────────────────────────────────────────────────────┘
                │ 2. kpf offsets + sandbox_extension_issue_file
                ▼
┌─────────────────────────────────────────────────────────────────────┐
│ Sandbox file extensions consumed by ADAM                            │
│   - "/" rw, "/private/var" rw (cached in .sbx_tokens.plist)          │
│   - Read root filesystem, read/write /private/var                   │
│   - CANNOT posix_spawn in own app (process-exec still denied)        │
└───────────────┬─────────────────────────────────────────────────────┘
                │ 3. RemoteCall (AST + thread exception port hijack)
                ▼
┌─────────────────────────────────────────────────────────────────────┐
│ Target: dtdeviceinfod (uid=0, euid=0, sandbox slot = -1 / none)     │
│   - Remote libc: getuid, malloc, memset, open, write, chown, ...     │
│   - Remote posix_spawn("/sbin/mount") -> rc=0, uid=0 child output    │
│   - Remote posix_spawn(custom jbtool)   -> rc=1 EPERM (AMFI block)  │
│   - Original thread state restored (remote getpid passed=1)         │
└─────────────────────────────────────────────────────────────────────┘
```

---

## 4. Stage 1 — Terminus KRW Ported to `iPhone18,4` / `24A437`

### 4.1 Exact build resolution

The stock Terminus profile table did not ship exact offsets for `iPhone18,4` on `24A437`. We added a dedicated target enum `KRWDuoRemoteCallTarget24A437H18` in `demo/app/remotecall/offsets_24a94425.h`, resolved from ADRP/LDR cross-references in the exact `24A437` kernelcache and cross-checked against the neighboring `24A94425` / `24B156` sites.

Selected exact offsets (unslid kernel virtual addresses unless noted):

| Item | Value on `24A437` (`iPhone18,4`) | Notes |
| --- | --- | --- |
| `allproc` | `0xfffffe000b7f8840` | Resolved from `24A437` instruction sites |
| `pid_hash_descriptor` | `0xfffffe000b8af618` | Exact build global |
| `platform_task_policy` | `0xfffffe0007ea5600` | Exact build global |
| `task_shared_region_slide` | `0x644` | `task+0x644` (H18 layout; differs from `0x640` on some peers) |
| `thread_task_threads` | `0x410` | H18 thread layout |
| `thread_t_tro` | `0x420` | Thread read-only region pointer |
| `thread_control_port` | `0x458` | — |
| `thread_ast` | `0x43c` | AST injection field |
| `thread_size` | `0x5e0` | Logical thread size |
| `thread_zone_element_size` | `0x7e0` | Zone element stride |
| `thread_mach_exc_type` | `0x3c4` | Mach exception state |
| `thread_mach_exc_code` | `0x3c8` | — |

Kernel layout offsets derived at runtime by `kpf` (`sources/kpf/kpf.c`) for process credential/sandbox inspection:

| Item | Offset |
| --- | --- |
| `proc -> proc_ro` | `0x18` |
| `proc_ro -> ucred` | `0x30` |
| `ucred -> cr_label` | `0x78` |
| `label -> sandbox` | `0x10` |

### 4.2 Operational findings (important for reproduction)

- **One clean KRW run per boot is the reliable model.** A second `krw_init` after `krw_deinit` in the same boot degrades badly (ANE write carrier stalls in `write64_max` or `THROTTLE pending=4` with no forward progress). Reboot before a fresh run.
- **Post-boot settle time matters.** Running KASLR timing disclosure immediately at first unlock can fail under boot-time CPU/IO load. Waiting ~45–60 seconds after `unlockedSinceBoot=true` made KASLR complete in ~1.2 seconds consistently.
- **WeChat interferes with the bulk read/write channel.** A running WeChat process periodically triggers `host_statistics64` contention on the bulk cache slots. Terminating WeChat before launching the probe significantly improves reliability.
- **Keep KRW alive across token issuance.** `EnsureSandboxTokens()` previously called `krw_deinit()` after first-time token issuance; calling `EnsureKRW()` right after that failed with `exact Duo KRW is not ready`. Removing that `krw_deinit()` (and ensuring `EnsureKRW()` is called before RemoteCall worker connect) fixed first-run-of-boot RemoteCall setup. `krw_init` is idempotent when `ready == YES`.
- The raw `24A437` kernelcache is bundled gzip-compressed (~24 MB) and decompressed on first launch to `Caches/Kernelcaches/kernelcache.iphone18,4-24a437.im4p` for `kpf`.

---

## 5. Stage 2 — Sandbox Escape and Process Census

Using the kernel read primitive and `kpf` offsets:

- Issued `sandbox_extension_issue_file` tokens for `"/"` and `"/private/var"` (`com.apple.app-sandbox.read-write`) and consumed them in the ADAM process.
- Cached issued tokens per boot in `Documents/.sbx_tokens.plist` (keyed by boot/session so later runs skip re-issuing and skip KRW init altogether for pure file probes).
- Verified results:
  - Full read access across the root filesystem and read/write access under `/private/var`.
  - After root chowned `/private/var/jb` to `501:501`, ADAM itself can write files and set `0755` modes directly inside `/private/var/jb` without root assistance.

### What the sandbox escape does *not* grant

1. **No `process-exec` inside the ADAM app sandbox.** Every attempt to `posix_spawn` tools from ADAM failed with `rc=1` (`EPERM`), including `/sbin/mount`, `/usr/libexec` tools, and `jbtool-dev` inside our own `.app` bundle (both before and after consuming sandbox extensions).
2. **`com.apple.sandbox.executable` extension requests are refused.** Calling `sandbox_extension_issue_file` with that class returns failure with `errno=1` (`EPERM`). `com.apple.app-sandbox.read-write` tokens succeed and allow file I/O, but do not lift the executable-code policy.
3. **App-container bundle resources get mode `0644` on device.** Loose helper binaries placed in the root of `Demo.app` (outside `Frameworks`/plugin Mach-O conventions that Xcode/installer treats as code) were installed with mode `0644`. That explains why spawning a bundle-root helper sometimes returned `EACCES (13)` rather than an AMFI `EPERM (1)`. All clean AMFI spawn tests below therefore use pre-staged files with **verified `stat` mode `0755`**.

### Process census insight: `sandbox == 0xffffffffffffffff` means "no sandbox"

An early census script filtered for `label->sandbox == 0` and found `noSandbox=0` processes — wrong assumption. Reading `launchd` (pid 1) alongside `dtdeviceinfod` showed that on 24A437 processes without a sandbox profile store **`0xffffffffffffffff`** in `label+0x10` (`-1` sentinel). A full census of ~500 processes confirmed:

- `dtdeviceinfod`: `uid=0`, `label->sandbox = 0xffffffffffffffff` → **root and completely unsandboxed**.
- `launchd` (pid 1): `uid=0`, same sentinel.

This made `dtdeviceinfod` the ideal RemoteCall host: root credentials **without** an additional sandbox profile restricting `posix_spawn` or file paths.

---

## 6. Stage 3 — Excluded Paths (Verified Negative Results)

Before settling on borrowed-root execution, we tested the classic data-only privilege-escalation and AMFI-bypass techniques. All are closed on A19 Pro / iOS 27.0 by SPTM or AMFI policy:

| Attempt | Method | Observed result | Conclusion |
| --- | --- | --- | --- |
| Direct `uid` overwrite | Write `0` to `ucred + 0x18` via ANE carrier | Kernel permission fault (PC in ANE write carrier path) | `ucred` pages are read-only to kernel writes (SPTM) |
| `ucred` pointer swap | Write `proc_ro + 0x30` to point to launchd's `ucred` (`--jb-cred-swap`) | Permission fault | `proc_ro` is SPTM read-only |
| Sandbox label clear | Zero `label + 0x10` (`--jb-label-apply`) | Permission fault level 3 (self `label` ownership confirmed exclusive first) | `label` is SPTM read-only |
| AMFI trustcache list injection | Research + public Dopamine/jailbreak literature | List root (`ppl_trust_cache_rt` / `txm_trustcache_root`) lives in SPTM-protected memory | Without an SPTM bypass, kernel KRW cannot append CDHashes to trustcache |
| `posix_spawn` from own app | Tested system binaries + dev/adhoc/raw signed helpers | All `rc=1 (EPERM)` | App sandbox `process-exec` denies non-main executables |
| RemoteCall into `launchd` (pid 1) | `--rc-target-name launchd --rc-thread-index 1` | Device dropped off USB and rebooted (watchdog / pid-1 destabilization) | **Do not hijack launchd threads.** Use a non-critical daemon like `dtdeviceinfod` |

Apple's security documentation explicitly explains why: SPTM and TXM run at a higher privilege level than the XNU kernel and protect page tables and trust-enforcing data structures even when an attacker has arbitrary kernel memory read/write and bypasses control-flow protections.

---

## 7. Stage 4 — Borrowed Root via RemoteCall in `dtdeviceinfod`

### 7.1 Mechanism

We extended RemoteCall beyond `SpringBoard` to arbitrary process names and thread indices (`--rc-target-name`, `--rc-thread-index`, `--rc-root-ops`):

1. Resolve target `proc` by name from `allproc` (`dtdeviceinfod`), pick target thread index (empirically **thread index 1** is reliable; thread index 0 frequently never took the exception).
2. Install our exception port on the target thread's exception actions and inject an AST to force a trap (`INJECT ast=...`).
3. `dtdeviceinfod` threads often sleep in idle waits — a lightweight external `xcrun devicectl device info processes` poll after `INJECT ast=` reliably pokes the daemon into handling XPC/work, triggering our exception within the 60 s first-trap window.
4. Once the thread traps into our exception handler, run remote libc functions by setting up userland thread state (registers + stack), redirecting execution to the target function address, and trapping on return.
5. Stage larger buffers (`>80` bytes, such as paths and `argv`/`envp` pointer arrays) in a remote `malloc(0x4000)` block via **`RCDuoWriteTargetBuffer`**: write chunks through repeated `setjmp` calls that spill controlled arguments into callee-saved registers in the target stack frame, without needing arbitrary memory write primitives in the target.
6. Restore the exact original exception-thread state and reply, verified by reading back state (`RESTORE verified=1`) and subsequently running a clean remote `getpid` to prove the thread is alive and executing normally (`remote getpid passed=1`).

### 7.2 Verified in-target libc execution

With `--jb-remote-probe --rc-target-name dtdeviceinfod --rc-thread-index 1 --rc-root-ops` after a clean reboot:

```text
RC DUO ROOT uid=0 euid=0
RC DUO ROOT chown=0
RC DUO ROOT OPS DONE buffer=0x7692c90000 mkdir=-1 chown=0 fd=3 write=8
...
check /private/var/jb: exists mode=0755 uid=501
check /private/var/jb/.rootok: exists mode=0540 uid=0 size=8
content .rootok >>>
root-ok
```

Notes:
- `mkdir("/private/var/jb", 0755)` returned `-1` on subsequent runs because the directory already existed (`EEXIST`).
- `/private/var/jb/.rootok` is owned by **`uid=0`** and its content (`root-ok`) **persists across device reboots** (the `/private/var` filesystem itself is persistent; only our in-memory privileges are not).
- `/private/var/jb` is owned `501:501` (`mobile:mobile`), allowing ADAM (running as uid 501 with sandbox extensions) to pre-stage binaries/dylibs there directly.

### 7.3 `posix_spawn` matrix inside `dtdeviceinfod` (the core result)

We spawned several candidates from `dtdeviceinfod` and captured return codes (direct return value of `posix_spawn`, which returns errno numbers directly rather than setting `errno`) plus filesystem side effects:

| Target & signature | On-disk mode | `posix_spawn` return | Side effects / outcome |
| --- | --- | --- | --- |
| **`/sbin/mount`** (Apple platform binary) | system `0755` | **`0` (`rc=0`)** | **Success.** Stdout+stderr redirected via `posix_spawn_file_actions_addopen` to `/private/var/jb/mount.txt` (`uid=0`, `0644`, ~960 bytes). |
| `/usr/sbin/netstat` (Apple platform binary) + `DYLD_INSERT_LIBRARIES=/private/var/jb/libjbtool.dylib` | system `0755` + dylib `0755` (`uid=501`, Ad Hoc-signed with profile) | `0` for spawn itself | Output file `dylib.txt` created by root (`uid=0`, **`0` bytes**); constructor marker `.jbtool_dylib` **never written**. Child process started and died inside dyld during AMFI library validation. |
| `/private/var/jb/jbtool` — **Ad Hoc** (`iPhone Distribution` cert) + matching embedded `embedded.mobileprovision` (`application-identifier` + team ID, UDID present in `ProvisionedDevices`) | **`0755`** (verified by `stat` in the same run) | **`1` (`EPERM`)** | Not executed. |
| `/private/var/jb/jbtool-gta` — **ad-hoc signature (`codesign -s -`) + `get-task-allow=true` entitlement** | **`0755`** (verified by `stat` in the same run) | **`1` (`EPERM`)** | Not executed. Ad-hoc signing carries no CoreTrust certificate policy bits and no provisioning profile; `get-task-allow` alone does not suffice. |
| Bundle-root `jbtool-dev` inside `Demo.app` | `0644` on device (installer resource mode) | `13` (`EACCES`) | Inconclusive for AMFI due to missing execute bit; clean conclusion comes from `/private/var/jb/jbtool` (`0755`) above. |

Target thread restoration succeeded at the end of both full batch runs (`remote getpid passed=1`), and the device stayed up normally. `dtdeviceinfod` continuing to run afterwards is unaffected because we restore its hijacked thread context.

### 7.4 Mount table evidence (captured by root `/sbin/mount`)

```
com.apple.os.update-...@/dev/disk2s1 on / (apfs, sealed, local, nosuid, read-only, journaled)
devfs on /dev (devfs, local, nosuid, nobrowse)
/dev/disk2s6 on /private/preboot (apfs, local, nosuid, journaled, noatime, nobrowse)
/dev/disk2s3 on /private/xarts (apfs, local, nodev, nosuid, journaled, noatime, nobrowse)
/dev/disk2s2 on /private/var (apfs, local, nodev, nosuid, journaled, noatime, protect)
...
/dev/disk5s1 on /System/Developer (apfs, sealed, local, nosuid, read-only, journaled, noatime, nobrowse)
```

Key takeaways:
- **`/private/var` and `/private/preboot` are NOT mounted `noexec`.** `EPERM` on our custom binary is therefore **not** a mount `noexec` flag and not a POSIX mode/ownership problem — it is AMFI code-signing policy.
- The root volume `/` is sealed and read-only (`sealed, read-only`), so persistent bootstrap placement belongs on data/preboot volumes (e.g., `/private/var/jb` or `/private/preboot`), consistent with rootless jailbreak layouts.
- A sealed Developer Disk Image is mounted at `/System/Developer`.

### 7.5 Binary availability on stock iOS 27

Probed via remote `access(X_OK)` and directory listing: `/usr/libexec/xpcproxy` and `/sbin/mount` exist and are executable; `/usr/sbin/netstat` exists and spawns; **`/bin/sh`, `/usr/bin/id`, and `/usr/bin/env` do not exist on stock iOS** — important to remember when testing borrowed-root execution (you cannot test with `sh -c id`, you must test with binaries that actually exist or redirect stdout via `posix_spawn` file actions).

---

## 8. Stage 5 — AMFI Policy Analysis on `24A437` (Static Reversing)

We extracted `com.apple.driver.AppleMobileFileIntegrity` (AMFI) from the exact `24A437` kernelcache and disassembled its policy functions to understand where `EPERM` originates and which doors are actually open. All addresses below are **unslid kernel VAs on `24A437`**:

### 8.1 Developer Mode state is monitor-owned, not normal kernel `__DATA`

- AMFI's `canRunInvalid` helper at `0xfffffe0009238110` checks developer mode by calling an imported function (stub `0xfffffe0009251678`, resolved via chained fixups to kernel function `0xfffffe000b191728`).
- That kernel function loads a global byte pointer (`developer_mode_enabled`) and reads bit 0 of `*ptr`. Per XNU headers, this pointer points into **monitor/CSM shared memory** (initialized at boot by the monitor, not stored in writable kernel `__DATA`).
- `get-task-allow` alone therefore only unlocks AMFI's developer-signature branch when Developer Mode is enabled *and* other signature/profile checks pass.
- **On our test device, Developer Mode is already enabled** (`developerModeStatus: enabled` in device details).

### 8.2 CoreTrust policy bits and the developer branch

Inside AMFI's `vnode_check_signature` (`0xfffffe00092357d8`):

- There is a CT policy allow-mask check:
  `x8 = 0x18000001ff80; tst x9, x8` → mismatch logs `AMFI: '%s': unsuitable CT policy ...` and rejects.
- Comparing against XNU's public `CTEvaluate.h` enum:
  - `CORETRUST_POLICY_IPHONE_DEVELOPER = 1 << 7 = 0x80`
  - `CORETRUST_POLICY_IPHONE_APP_PROD = 1 << 8` … `CORETRUST_POLICY_TEST_FLIGHT_DEV = 1 << 15`
  - `CORETRUST_POLICY_IPHONE_DISTRIBUTION = 1 << 16 = 0x10000`
  - Bits `7..16` sum to `0x1ff80`, so **both `IPHONE_DEVELOPER` and `IPHONE_DISTRIBUTION` are inside the mask**. Our Ad Hoc `EPERM` is therefore **not** explained by that single mask test alone; rejection happens in downstream CoreTrust policy / signature / profile combination checks.
- Nearby at `0x9236658` there is a specific check against mask **`0x90`** (`MAC_DEVELOPER 0x10 | IPHONE_DEVELOPER 0x80`) — the developer-signature branch, guarded by Developer Mode (if off, logs `has developer signature ... but developer mode is not enabled`).
- The `profile` check code accepts profiles when `ProvisionedDevices` contains the device UDID (or under developer-mode conditions).

### 8.3 Launch-type policy and dead "root installed" exceptions

- AMFI's launch-type policy objects are chosen by launch type:
  - **Launch type 0 (`None`, default for plain `posix_spawn`)**: its policy method is literally `mov w0, #1; ret` (always allow). So **default `posix_spawn` launch-type policy is NOT what blocked `jbtool`**.
  - Setting the **Application** launch type is restricted to `launchd` (`Only launchd can set the application launch type`), and non-`launchd` processes spawning an application-class binary trip `System process was launched as an application unexpectedly`. Using plain launch type 0 avoids those specific branches.
- AMFI contains log strings that look promising at first glance — `"Root installed system service allowed: %s"` and `"Root installed sysdiagnose helper allowed: %s"` — but disassembling their gate function `0xfffffe0009228990` shows it is compiled to **`mov w0, #0; ret`** (dead code in production kernels). Checking this offline saved us from burning phone reboots on a non-existent bypass.

### 8.4 System binary entitlement scan

We ran an on-device `pread`-based CodeSignature DER superblob scanner over 448 system executables (`/sbin`, `/bin`, `/usr/sbin`, `/usr/bin`, `/usr/libexec`, plus shallow `/System/Developer`):

- **Zero** system executables had `allow-jit=true`, `allow-unsigned-executable-memory=true`, or `disable-library-validation=true`.
- Exactly **one** (`/usr/libexec/dasd`, an Apple platform daemon) carried `get-task-allow=true`. (A platform binary's entitlements alone do not imply its library-validation rules allow unsigned dylib injection.)

### 8.5 Current interpretation of the AMFI wall

The clean, repeatable `EPERM (1)` on a `0755` Mach-O signed with an **`iPhone Distribution` (Ad Hoc distribution)** certificate + embedded matching profile tells us:

1. Ad Hoc *distribution* signing (`CORETRUST_POLICY_IPHONE_DISTRIBUTION`, `get-task-allow=false` in profile) is not accepted for non-launchd spawn of custom code outside the normal app install flow in this context.
2. Bare ad-hoc (`codesign -s -`) + `get-task-allow=true` is not accepted either (no CT certificate chain / profile).
3. The most credible **untested** branch left in AMFI's policy tree is a genuine **Apple Development** certificate (which maps to `CORETRUST_POLICY_IPHONE_DEVELOPER = 0x80`) paired with a matching **Development `.mobileprovision`** containing `get-task-allow=true`, on a device with **Developer Mode enabled** (already true here).

We could not auto-fetch a Development profile because Xcode on the test Mac had no signed-in Apple ID account session (`xcodebuild` returned `No Accounts`). Generating or downloading a Development profile whose signing certificate matches the private key in the keychain is a prerequisite for that test.

---

## 9. Remaining Roadmap to True Rootless Bootstrap + Sileo

We explicitly refuse jailed/sandboxed Sileo (Procursus Jailed / Switzach / Nyxian-style containers), which do not escape the app sandbox or run real system tweaks. To reach real rootless bootstrap + Sileo, three gates remain:

1. **Code execution trust (AMFI / CoreTrust)** — *current primary blocker*
   - **Path A (cheapest next test):** Obtain a Development certificate + matching Development profile (with the private key installed) → sign a minimal `jbtool` (`get-task-allow=true`, embedded `mobileprovision`, `0755` on `/private/var/jb`) → run the existing RemoteCall `posix_spawn` test in `dtdeviceinfod`. One clean boot gives a definitive answer in ~2 minutes.
   - **Path B (precise AMFI denial line):** Capture AMFI's exact `IOLog` reason string for `jbtool` instead of guessing branches. Our first attempt to scan the whole 3 MB `__DATA` segment over bulk KRW was too slow (small-step reads timed out); the right way is locating the kernel log ring-buffer pointer directly and reading only the live ring tail.
   - **Path C (strongest, hardest):** An **SPTM/TXM bypass** (or trustcache/code-signing monitor compromise). Without it, trustcache list injection and credential patching remain off the table.
2. **Bootstrap deployment as root**
   - Once custom binaries can execute (or if a usable set of trusted platform tools suffices), root file operations via `dtdeviceinfod` already work. Bootstrap layout can be staged under `/private/var/jb` (or rootless preboot locations), with correct ownership, permissions, and `uicache` registration of Sileo via platform tooling.
   - Note that stock iOS lacks `/bin/sh` and coreutils; bootstrap must bring its own Procursus binaries — which circles back to gate 1.
3. **Userspace bootstrap / launchd integration and Sileo**
   - Registering launch daemons / `posix_spawn` from trusted contexts, injection into apps/SpringBoard (SpringBoard RemoteCall already works on this device), and surviving a userspace reboot cleanly.

---

## 10. Reproduction Commands and Source Pointers

All work lives in branch `air-27-bootstrap` / `main` of this repository (`Zichao-xu/ADAM`), under `demo/app` and `sources/krw` / `sources/kpf`.

### Build & sign

- Xcode project: `demo/Demo.xcodeproj`, scheme `Demo`, `ARCHS=arm64e`, `CODE_SIGNING_ALLOWED=NO` at build time.
- Requires `OTHER_SWIFT_FLAGS='$(inherited) -Xfrontend -disable-sandbox'` (Swift sandbox blocks build plugin/shell operations in some environments).
- Sign script (local helper, `/tmp/terminus-air-sign.sh` on our bench): signs `Demo.app` with the Ad Hoc profile, embeds gzip kernelcache, compiles/embeds `jbtool` helpers and `libjbtool.dylib`. Ensure `codesign` runs with `--generate-entitlement-der` when using DER entitlements.

### Run modes (launched via `xcrun devicectl device process launch ... --console`)

| Flag | Purpose | Needs fresh KRW? |
| --- | --- | --- |
| `--jb-probe` | KRW smoke test + sandbox token issuance / verification | Yes on first run |
| `--jb-exec-probe` | List `/bin`, `/sbin`, `/usr/*` candidates, test local spawn and executable token classes | No if `.sbx_tokens.plist` cached for current boot |
| `--jb-census` | Walk `allproc`, dump `pid / uid / comm / sandbox label slot` to `Documents/census.txt` | Yes |
| `--jb-ent-scan` | `pread` scan of system Mach-O CodeSignature DER entitlements → `Documents/ent_scan.txt` | No (uses cached tokens) |
| `--jb-remote-probe --rc-target-name dtdeviceinfod --rc-thread-index 1 --rc-root-ops` | Full borrowed-root libc + `posix_spawn` batch test and thread restoration | Yes — **run once on a clean boot** |

Recommended run sequence on a clean boot:
1. Reboot device; unlock; wait ~45–60 seconds after `unlockedSinceBoot=true`.
2. Kill `WeChat` via `devicectl device process terminate --pid <pid> --kill` if running.
3. Launch ADAM with the `--jb-remote-probe ... --rc-root-ops` flags.
4. When logs print `INJECT ast=`, run `xcrun devicectl device info processes` repeatedly (once per second) to wake `dtdeviceinfod` until remote calls complete.
5. Look for `RC DUO ROOT BATCH ...` and `remote getpid passed=1`. Avoid killing the host `devicectl` console mid-call (that leaves the target thread in an exception frame and forces another reboot).

---

## 11. Risks and Ethics

- This research is conducted on a device we own, using local app sandboxed execution and USB pairing. Terminus itself is **not** a remote exploit.
- Modifying or injecting into system daemons can panic or watchdog-reboot the device (as happened with `launchd`). Our chosen host `dtdeviceinfod` recovered cleanly in repeated runs and has no persistent side effects other than the files we explicitly wrote in `/private/var/jb`.
- Terminus is patched in iOS 27.3 (Apple security advisories list two Neural Engine memory-corruption fixes in that release). Keeping a test device on a vulnerable build has real security tradeoffs; do not use an unpatched daily-driver device for untrusted apps.

---

## 12. Bottom Line

On A19 Pro / iOS 27.0 (`24A437`) with **SPTM fully intact**:

- **Kernel KRW:** working.
- **Filesystem sandbox escape:** working.
- **Root file operations:** working via borrowed daemon context.
- **Root child-process execution of Apple platform binaries:** working and verified.
- **Arbitrary third-party binary / dylib execution:** still blocked by AMFI. Testing an Apple Development (`IPHONE_DEVELOPER`) profile + certificate on this Developer-Mode-enabled device is the next concrete experiment.
