# AI Handoff — A7C II Firmware Stability & Anti-Freeze Work

> **Last updated**: 2026-12-03
> **Repository**: `https://github.com/JackZhou16/a7c2-tools` (fork of `https://github.com/QAQLeonard/a7c2-tools`)
> **Active branch**: `fix/firmware-input-bounds` (branched from upstream `main` `af4228d` — 3.11)
> **Primary goal**: Audit and harden on-camera firmware stability, prioritizing bugs that can cause the camera to freeze/lock up during use (typically only recoverable by removing the battery) or fail during shutdown/look-switching/updates.

---

## 1. Current Branch & Commit History

Commits on `fix/firmware-input-bounds` (oldest → newest):

1. `af4228d` *(base / `origin/main`)* — Fix custom-look Gamma migration and release 3.11
2. `62513d6` — Reject truncated FDAT inputs and bound firmware section reads
3. `f15e575` — Pin recovery imports to a validated cache generation
4. `5fb1a99` — Validate A7C II recovery snapshot identity and update container boundaries
5. `a752226` — Reject zero-endpoint Gamma curves and free unchanged icon banks *(committed from previously staged work)*
6. `17e7fae` — Harden on-camera daemon, API teardown, fixedbank curves and add `HANDOFF.md` *(Pass 1)*
7. `d39c1b9` — Harden AArch64 native workers, atomic audio readback, API guards and sound reset interop *(Pass 2)*
8. `ef1f5b7` — Harden image parsers, USB temp guards, AArch64 workers, DCP tone and UI scroll *(Pass 3)*
9. `df1195b` — Deepen on-camera API durability, signal/FD/close hygiene, daemon kill fallback, and SSH/API client resilience *(Pass 4)*
10. `6e80209` — Harden audio codec, macOS icons/auth, backup ZIPs, FDAT/FilePart and store cleanup *(Pass 5)*
11. `460da16` — Harden `BODYDATA.DAT` composition/ext2/FAT/SquashFS/signing, boot scripts, `wifi-ssh` tmpfs cleanup, `a7c2-api` process-group/FD/gamma isolation, FL23 `photofull`/`fixedbank` gamma refresh, cross-namespace `api`/`trust` protection, checkpoints, and `fwtool` WBI/CramFS/LZPT bounds *(Pass 6 & 7)*
12. `4da7311` — Deep anti-freeze hardening from `chocotan/a7c2-qemu` hardware/boot cross-audit (`wifi_ssh.c` daemon detach & unexpected-exit tmpfs cleanup, `usb_command.c` `SIGCHLD`/`SIGPIPE` `rt_sigaction` reset & VFAT `fsync`, `command.c` pre-RO directory sync & `O_NOFOLLOW`/bounds/line-truncation guards, freestanding AArch64 `/proc/self/mem` `EINTR`/short-read & `O_CLOEXEC`/`O_NOFOLLOW` hardening, `-mno-outline-atomics`, `startup.py` zero-fork short-circuit, `sshupdates.py` fail-fast disconnect & temp cleanup, and non-`assert` invariants) *(Pass 8)*
13. `cd23a00` — Cross-audit against `ArcaneLantern/a7cii-open-gate-test`, `YuuLuo/a7c2-service-preload`, `ma1co/Sony-PMCA-RE`, and `ma1co/fwtool.py` (`fl23/transport.py` length-delimited Senser reader, `camera_runtime/transport.py` empty-read stall/overshoot/handle-leak fixes, `fl23/usbdev.py` `0x0e8a` `auth.stop()` removal, `usbservice.py` macOS/120s re-enumeration, `usb_drivers.py`/`windows_pnp.py`/`exiftool.py`/`identity.py`/`trustinstall.py`/`jobs.py`/`usbrecovery.py`/`usbsettings.py`/`fl23/{core,backup}.py`/`devicejob.py`/`sound_state.py` & `fwtool` `lz77`/`axfs`/`cpio`/`tar`/`mbr` hardening) *(Pass 9)*
14. *(Pass 10)* — Real-2.01 AP/CP disassembly & dual-CPU Unicorn audit (`targeted_sound.py`/`cameraapi.py`/`command.c` `SHARE_OPEN_HELPER` calling `dmm_open` after `dmm_alloc_share` with stock/v1/v2→v3 compat, `boot_sound.py`/`direct.py` 3-tier power-loss-safe AP+CP hook disarm ordering, complete metadata-only `factory-layout-2.01.json` + `build_factory_reference.py`, and real-2.01 ground-truth closure of §4.1 CP/AP audit items)
15. `cd182e5` — Make the handoff regression tests reproducible on macOS.
16. `bb4ce85` — Dispatch the optional startup hook in the background after `bootin.elf`.
17. `73a8794` — Clean up Wi-Fi SSH sessions when their listener exits.
18. `6770e9b` — Read complete mount tables in the FL23 installer and rebuild both shipped copies.
19. `6bf68c7` — Keep WBI confirmation reliable during kernel-log overruns and interrupted reads.
20. `c3f483f` — Correct the bundled portrait alias workers’ AArch64 flags and restrict the recovery variant.
21. `1e78497` — Revalidate portrait frame files before on-camera writes.
22. `948552d` — Require process isolation before camera API writes.

## Verified since Pass 10 (2026-12-03)

- The optional `/log/a7c2-start.sh` no longer blocks `init2` while waiting for later initialization. Both SSH configurations passed the simulated wait and shell syntax checks against the stock 2.01 `init2`.
- Wi-Fi SSH observes listener exit while its PID is reserved, then stops the remaining group before reaping. Host tests cover active teardown, unexpected listener exit, and preservation of a detached transaction. The production binary cross-compiles for AArch64.
- The local `chocotan/a7c2-qemu` checkout at `b3ad9f3` passed 35 host-side shutdown and QMP tests. The full guest boot still requires the documented Linux setup and custom QEMU build. [QEMU project](https://github.com/chocotan/a7c2-qemu/tree/b3ad9f3)
- Extract the factory fixture from official 2.01 `BODYDATA.DAT` and point `A7C2_FIRMWARE_ROOT` at a directory containing `a7c2-2.01/components` with `appFw.so`, `cpapp-b.bin`, and `CX89700_ALLLANG.bin`. The factory binding test and six additional FL23 tests passed. The last regional-template test still needs its private historical manifest and source snapshot. A separate public-baseline comparison matched all 12 templates for the tested voice and portrait settings.
- The post-SSH regression run passed 210 tests with one optional historical fixture skipped. Startup, SSH cleanup, and the factory fixture checks are complete at the stated offline coverage. Physical wake, shutdown and shooting lockups remain open.
- The installer and restore worker now read `/proc/mounts` to EOF within the existing 8 KiB bound, retry interrupted reads, and reject incomplete lines. Corrected the brace syntax in the bundled build manifest and rebuilt both `installer.so` assets with Zig 0.13.0. Compared all 40 embedded windows and both hash tables against the previous binary. Ten AArch64-emulated tests passed, including a late `/usr` entry, a duplicate after the first read, and interruption and truncation cases.
- The WBI worker now assembles bounded sysfs text across short reads, retries interrupted reads, and continues after a kernel-log overrun within the existing 32-read limit. It stops the scan on the first fresh drop marker and reports missing evidence if the marker is lost. The vendor's write order and the 192-byte report ABI were checked in AArch64 emulation. Both `wbi.so` copies rebuild byte-for-byte with Zig 0.13.0 and ship with updated digests. The combined installer and WBI worker suite passed 22 tests. Linux guest and physical warm-resume behavior remain open. [Linux kernel log ABI](https://www.kernel.org/doc/Documentation/ABI/testing/dev-kmsg)
- Both portrait alias workers use the Linux AArch64 flags for reading original banks and syncing their directory. Directory close errors are included in the transaction result. The recovery variant rejects add requests before it tries to remount or create links. Both bundled workers were rebuilt reproducibly with Zig 0.13.0, and `dev/vertical/test_aliases.py` exercised the shipped binaries, including directory-close failure and add rejection. The physical display and read-only remount checks remain open. [Linux AArch64 file flags](https://github.com/torvalds/linux/blob/master/arch/arm64/include/uapi/asm/fcntl.h)
- The portrait-frame simulator now expects the existing AArch64 result-file flags. The combined portrait, installer and WBI emulation run passed 29 tests. A focused host regression passed 110 tests. Two legacy desktop checks still refer to the absent `desktopapp.vertical_native` module and were outside that run. Current GUI installation selects portrait assets when building firmware and writes the corresponding setting separately.
- The dynamically compiled portrait-frame worker now verifies device, inode, size, edited windows, and appended data on every writable descriptor before its first write. An early mapping refusal only checks the existing `/usr` mount state. An attempted writable remount always reaches read-only recovery. The combined emulation suite passed 34 tests, including a late replacement, truncation, changed window, changed restore tail, and failed writable-mount confirmation. The focused host regression again passed 110 tests. Physical portrait behavior and camera freezes during shooting still need hardware verification.
- The on-camera API now verifies process-group isolation before starting a write transaction. With `setpgid` forced to fail and the command still in its caller's group, the old API successfully wrote the synthetic firmware fixture. Both look and sound writes now return `transaction-process-group` before creating the lock or journal. The sound update also passed when invoked as a session leader. The focused host run passed 91 tests and the sound-enabled stock 2.01 configuration cross-compiled for AArch64. Physical Wi-Fi disconnects during writes and shooting-time freezes remain unverified.
- A verified look rollback now restores any earlier same-boot `pending_reload` task while reporting the current write failure. An injected failure after the first CP write proved that the old code overwrote a pending sound task with `rolled_back look`. The regression checks CP byte and length recovery, preservation of prior sound and look tasks, and refusal of another sound write until the boot ID changes. The desktop stores global task status as an observation for an unresolved write in the same workspace, keeping its original evidence for review. The focused suite passed 116 tests. Linux AArch64 compilation using the sound-enabled 2.01 configuration and the unified desktop smoke check with a synthetic look also passed. No physical shooting or cold restart results are available for this change.

---

## 2. Upstream Issue Triage (`QAQLeonard/a7c2-tools/issues`)

Fetched and audited all 89 upstream issues + 173 comments on 2026-12-01. Key stability/freeze/brick issues and current status:

| Upstream Issue | Symptom / Report | Root Cause / Status in This Repo |
| --- | --- | --- |
| **#31** (open, 20c) | Camera fails to boot after standard flash (LED 2-3-5 blink, HID `054C:0D68`); switching Still/Movie/S&Q to Movie boots & recovers | Still-mode creative-look / WBI / pre-flash settings interaction on 3.0.x. 3.10+ switched to card-flash + WBI2→WBI3 invalidation (`firmwarewbi.py`) + fixed CP storage (`fixedregion.py`/`fixedbankcode.py`). **Still needs CP null-guard audit & physical cold-boot qualification** (see §4). |
| **#32** (closed, 7c) | Black preview when adjusting creative look parameters on custom A7Look | (1) Upstream fixed null ST curve fallback in `custom_gamma_rows`; (2) Commit `a752226` + this pass additionally reject zero-endpoint Gamma curves (`gain=-1024`) and validate all 14 stored Gamma curves per slot in both Python (`fixedbank.py`/`photoformat.py`) and C (`full_look.h`/`fixed_look.h`). |
| **#58** / **#34** (closed) | Fast dial switching to custom look slot freezes live-view preview until switching away and back | Upstream fixed via `uploadpending.py` (trial-3 two-frame ack) & `fixedbankcode.py` `profile_changed` / `grid_checker`. **See §4.1 for remaining CP null-pointer safety guard in `grid_checker`.** |
| **#13** / **#60** / **#66** (closed) | High-refresh EVF horizontal jitter line / 4K60 line tearing on custom looks | Upstream addressed via `uploadpending.py` (restoring native repeat gate + hardware ack). Needs physical 4K60 verification on fixed-bank builds. |
| **#81** (open) | After 3.11 flash & battery pull, USB look/sound write fails at `usbapi.py:69 previous=self._collect(old)` | `usb_command.c` had an unclamped `RLIMIT_NOFILE` close loop, and `usbapi.py:_collect()` crashed in `json.loads()` on empty/non-JSON output without reading `stderr` or reporting exit `code` (e.g. `-19` or `exit=127`). Fixed clamp + diagnostics while strictly preserving `/tmp/jiritsu/a7c2.api.*` on failure. |
| **#64** (open) | Camera stuck in USB service PID `054C:0336`, cannot return to MSC `0E8A` even after 12 min battery pull | Unresolved camera-side persistent USB state; desktop side already hardened against unsafe driver/exit assumptions. |
| **#63** (open) | Custom electronic shutter sound falls back to stock sound faster than 1/8s | Shutter-speed-dependent CP sound variant routing (`candidate.py` / `targeted_sound.py`); not yet fixed for electronic fast-shutter path. |
| **#80** (open, 6c) | macOS 3.10/3.11 packaged `.app` missing `inputs.npz`, `context.npz`, `cube-dcp-base.dcp`; monochrome LUTs fail `_tone()` monotonicity in `dcpexport.py` | **Part 1 fixed (Pass 3)**: `dcpexport._tone()` now falls back to gentle monotone corner rounding when raw natural cubic splines ring on crushed-black/clipped-highlight/monochrome LUTs (verified offline with `numpy`/`scipy`). **Part 2 pending CI asset provisioning**: those 3 binary assets are not checked into Git; macOS workflow needs them provided like Windows before packaging. |
| **#83** (open) | macOS install wizard scrolls to blank area after adding 4th custom look | **Fixed (Pass 3)** in `window.py`, `lookeditor.py`, `installguide.py`: added `QLayout.SetMinimumSize` on `looks`, `custom_box`, and `LookEditor`, and invalidated/updated `StepStack`, `InstallGuide`, and scroll `pageBody` geometry on `InstallGuide.refresh()` (needs PySide6/macOS UI smoke verification). |
| **#38** / **#41** (closed) | 5s+ boot after battery removal | Expected Sony behavior: battery pull forces cold OS load instead of WBI resume. |

---

## 3. What Has Been Fixed & Verified (This Pass)

### 3.1 Resident Camera Daemon Shutdown/Freeze Hardening (`src/camera_api/wifi_ssh.c`, `src/desktopapp/sshboot.py`)
`wifi-ssh` is the **only resident daemon** started from `/sbin/init2` on the camera AP.
- **Fixed infinite `waitpid(*child, NULL, 0)` hang in `stop_service()`**: If Dropbear or an SSH child (note: `a7c2-api` explicitly ignores `SIGTERM` during `protect_transaction()`!) delayed or ignored `SIGTERM` during camera power-off / WBI suspend / Wi-Fi drop, `wifi-ssh` could hang indefinitely. Replaced with bounded `WNOHANG` polling (~1.5s) → `kill(-pid, SIGKILL)` escalation → bounded reap (~0.5s).
- **Eliminated async-signal `close(network_fd)` race & `SIGTERM`-before-`recv` TOCTOU hang**: Replaced signal-handler `close()` with a non-blocking `O_CLOEXEC` self-pipe + `poll()` (infinite timeout → still **zero polling, zero wake timers, zero idle CPU ticks**).
- **Added `SIGCHLD` immediate reaping + `SIGHUP` handling + `SIGPIPE` ignore**: Prevents zombie accumulation and orphan Dropbear processes.
- **Handled `recv() == 0` EOF and `fork() < 0`**: Prevents 100% CPU busy-spin on netlink EOF and prevents poisoned `active` IP state on transient fork error.
- **Fixed `boot.sh` `ETXTBSY` on Wi-Fi reconnect (`src/desktopapp/sshboot.py`)**: Unlinks `$session/dropbear`, `$session/dropbear.pid`, and `$session/authorized_keys` before copying so a still-running SSH child cannot cause `cp` to fail under `set -eu`.
- **Tests**: `dev/desktop/test_wifi_ssh.py` (5/5 passed with `cc -std=c11 -Wall -Wextra -Werror`).

### 3.2 On-Camera API, Mount Safety, Memory & Gamma Integrity (`src/camera_api/`, `src/looks/looktool/`, `src/desktopapp/`)
- **`command.c` mount-RO safety**: Calls `fixed_close()` **before** `restore_mounts()` in `cleanup:` so `/cp/cpapp-b.bin` has no open descriptor when remounting `/cp` read-only (prevents `EBUSY` leaving `/cp` RW across battery pull).
- **`command.c` `space_for()` divide-by-zero & overflow guard**: Falls back from `f_frsize == 0` to `f_bsize` (rejecting 0) and uses 64-bit block calculation.
- **`look_undo.h` & `look_icons.h` memory/bounds hygiene**: Made `undo_close()` and `icons_close()` idempotent (no `close(-1)`, no dangling pointers), tracked `undo_created` explicitly instead of checking a closed `undo_fd`, and checked `I_MAX_APPEND`/`I_MAX_FILE` *including* alignment padding before writing into `v->after`.
- **Full 14-curve Gamma validation (`photoformat.py`, `fixedbank.py`, `full_look.h`, `fixed_look.h`)**: Every slot's 14 Gamma curves (2 domains × 7 columns) are validated for axis coverage through 65535, 18-bit range, monotonicity, positive endpoint, and `0x220` endpoint metadata on both desktop firmware build and on-camera API write.
- **`usb_command.c` & `usbapi.py` (Issue #81)**: Clamped `RLIMIT_NOFILE` close loop at `65536` (prevents hanging the detached monitor child if `nofile` is huge/`RLIM_INFINITY`); guarded `cl(fd)` when `fd < 0`; improved `usbapi._collect()` error reporting with exit status and `stderr` while strictly preserving `/tmp/jiritsu/a7c2.api.*` on failure.
- **Tests (Pass 1)**: `dev/desktop/test_wifi_ssh.py` (5/5 passed with `cc -std=c11 -Wall -Wextra -Werror`), `dev/desktop/test_camera_api_stability.py` (11/11), `dev/desktop/test_native_gamma.py` (5/5), `dev/desktop/test_native_icon_resources.py` (2/2).

### 3.3 Pass 2 Deep Hardening — AArch64 Native Workers, Atomic Audio, API Guards & Sound Interop
- **Linux AArch64 `O_DIRECTORY`/`O_NOFOLLOW` open-flag fixes (`src/looks/native/names.c`, `src/vertical/native/portrait_frames.c`)**:
  - On Linux AArch64, `O_DIRECTORY=0x4000`, `O_NOFOLLOW=0x8000`, `O_DIRECT=0x10000`, `O_LARGEFILE=0x20000` (different from x86_64!).
  - `names.c:sync_dir()` was opening `/usr/share/app` with `0x10000` (`O_DIRECT` instead of `O_DIRECTORY`), and regular file opens in `names.c` and `portrait_frames.c` passed `0x20000`/`0x200c1`/`0x20002` (`O_LARGEFILE` instead of `O_NOFOLLOW`). Switched to explicit AArch64 flags `0x8c000` (`O_CLOEXEC|O_NOFOLLOW|O_DIRECTORY`), `0x88000` (`O_CLOEXEC|O_NOFOLLOW`), `0x880c1`, and `0x88002` (matching `resource_files.c` and `sound_files.c`).
  - Also hardened `names.c:mount_state()` with an `EINTR`/short-read loop and added regular-file / `st.size` / `a->size+12` bounds checks in `names.c:recreate_original()`.
- **Unpopulated inventory check & premature `/usr` RW remount fix (`src/looks/native/resource_files.c`)**:
  - When `req.mode != 0`, `out.files[]` and `out.stages[]` are not populated (zero-initialized), while `current()` populates local `struct Info value`. Modes 1 and 4 checked `!out.files[req.index].status` / `!out.stages[req.index].status` instead of `!value.status`, causing `unlinkat` to fail with `-ENOENT` when a target/stage was already absent. Fixed to check `!value.status`, reject non-deletable indices (`!deletable[req.index]`) *before* `remount(0)`, and skip `/usr` RW remount entirely when mode 1/4 already matches absent inventory.
- **Bounded `scratch` readback & `EINTR` retry (`src/shutter_sound/native/sound_files.c`)**:
  - Guarded `check()` (`read`, syscall 63) and added `read_scratch_at()` (`pread`, syscall 67) for `old_csv()`, `check_temporary()`, and `replace_atomic()` to check `size <= sizeof(scratch)` (`-75`), retry `-4` (`EINTR`), handle short reads, and check `close_file(&fd)` before `rename()`.
- **Atomic audio readback order & `a7c2-api` transaction guards (`src/camera_api/look_undo.h`, `command.c`, `look_readback.h`, `wifi_ssh.c`)**:
  - `look_undo.h:undo_replace_file()` now verifies byte-for-byte readback of the staged temporary file **before** calling `rename(temporary, p)` and `undo_sync_audio()` (tracking `renamed` so corrupt bytes can never replace `custom.txt` / `custom-shutter*.bin`).
  - `command.c`: added explicit `ptr == 65535 || base + ptr*4 + 4 > s.st_size` bounds check in `name_file()` (returning `name-layout`); checked `sizeof(csv) - at < 10` before writing `"/* END */\n"` in `publish_audio_config()`; added `/usr` preflight space/inode check for `sound both reset`; cleared `undo_rolled_back = 0` when `restore_mounts()` fails in `cleanup:` so the API never falsely reports `"rollback_complete":true` while holding the lock and leaving a partition RW.
  - `look_readback.h:rb_undo()` raised its diagnostic size limit from `200000` to `524288` to cover fixed-bank + icon/name undo journals budgeted by `command.c`.
  - `wifi_ssh.c`: drains queued netlink messages in a bounded non-blocking loop (`k < 64`) on socket activity to prevent `ENOBUFS` overflow and redundant `getifaddrs()` bursts during Wi-Fi link transitions.
- **Custom sound reset CSV interoperability (`src/shutter_sound/targeted_sound.py`, `src/desktopapp/sshupdates.py`)**:
  - `a7c2-api sound both reset` writes `encode({})` to `custom.txt`, which `targeted_sound.decode()` previously rejected with `Unrecognized custom sound configuration`. Updated `decode()`, `install_connected()`, and `sshupdates.compile_sound()` to accept exact `encode({})` (still rejecting garbage/trailing bytes and missing configs).
- **Tests (Pass 2)**: `dev/desktop/test_camera_api_stability.py` expanded to **18/18 passed** (including executing compiled `look_undo.h`, `look_readback.h`, both `API_FIXED_BANK=1` and `API_FIXED_BANK=0` builds of `command.c`, and cross-compiling all **10 freestanding AArch64 worker configs** via `clang --target=aarch64-none-elf -ffreestanding -Wall -Wextra -Werror`). Full runnable offline suite: **125 passed, 0 new failures**.

### 3.4 Pass 3 Deep Hardening — Firmware Image Parsers/Writers, Cross-Namespace USB Safety, Launcher/Trust Workers & UX/DCP Fixes
- **Firmware image reader & writer safety (`ext2.py`, `fat.py`, `squashfs.py`, `imageedit.py`, `firmwarespace.py`, `updaterimage.py`)**:
  - `src/desktopapp/vendor/fwtool/archive/ext2.py`: Skips unused/deleted directory entries (`entry.inode == 0`, produced by `debugfs rm` on the first entry of a directory block — previously indexed `inodeTables[-1]`!), rejects corrupt `entry.size` (`0`, misaligned, or exceeding directory size), validates superblock/inode/block-pointer bounds, detects directory cycles, and raises on truncated block reads.
  - `src/desktopapp/vendor/fwtool/archive/fat.py`: Recognizes the full FAT12/FAT16 EOC range (`>= 0xff8` / `>= 0xfff8`, not just `0xfff`/`0xffff`), rejects bad clusters (`0xff7`/`0xfff7`), detects cyclic cluster/directory chains, bounds `fatSize % 3 != 0` reads and full-cluster directories without trailing NUL, and validates BPB fields.
  - `src/desktopapp/vendor/fwtool/archive/squashfs.py` & `src/desktopapp/updaterimage.py`: Reject zero-length/truncated SquashFS metadata blocks (preventing infinite loops), verify fragment slice lengths, detect directory cycles, and bound FAT12 geometry/table indexing in `checksum_sectors()`.
  - `src/desktopapp/imageedit.py:fat_cp()`: Resolves and validates the **entire** FAT12 cluster chain (bounds, cycles, bad cluster `0xff7`, total length) **before writing a single byte**, leaving the image 100% untouched on error.
  - `src/desktopapp/firmwarespace.py:inspect()`: Guards ext2 `shift <= 16`/`blocks > 0` and FAT12 BPB divisors/sector counts/table lengths against corrupt images.
- **Cross-namespace `/tmp/jiritsu/` safety (`src/looks/looktool/devicesession.py`, `src/desktopapp/usbapi.py`)**:
  - `devicesession.clear_stale_probe()` now treats `a7c2.api.*` files as active foreign worker state so a probe file beside an unresolved USB API session is never cleared.
  - `usbapi.Connection.execute_api()` checks all non-API project temporary namespaces (`TEMP_NAMES`, `checkpointjob.TEMPS`, preview/shutter temps) before collecting or staging a new `libJit.so` invocation, refusing to proceed if another worker left unresolved state.
- **Freestanding AArch64 worker hardening (`dev/ssh/temporary.c`, `src/camera_api/trust_partition.c`)**:
  - `dev/ssh/temporary.c`: Moves `pipes[1]` out of FDs `0..2` via `fcntl(F_DUPFD_CLOEXEC=1030, 3)` before stdio redirection, guards `dup3` against `oldfd == newfd` and checks errors, retries `EINTR` on `ppoll`, `read`, and `wait4` (preventing zombies inside `/usr/bin/app`), and checks `closefd()` errors on file/marker writes.
  - `src/camera_api/trust_partition.c`: Retries `-4` (`EINTR`) up to 3 times while reading `/proc/self/mountinfo` in `unmounted()`.
- **Upstream Issues #80 (tone curve) & #83 (install-wizard scroll)**:
  - `src/looks/looktool/dcpexport.py`: `_tone()` keeps existing unsmoothed knot trials first, then falls back to gentle monotone corner smoothing (matching `DcpLook`'s exact natural cubic spline tolerance and float32 roundtrip checks) so high-contrast/crushed-black/monochrome `.cube` LUTs convert cleanly instead of failing with spline overshoot.
  - `src/desktopapp/window.py`, `lookeditor.py`, `installguide.py`: Added `QLayout.SetMinimumSize` on `looks`, `custom_box`, and `LookEditor`, and invalidated/updated `StepStack`, `InstallGuide`, and scroll `pageBody` geometry in `InstallGuide.refresh()` so adding 4–6 custom looks updates the scroll region properly on macOS/Windows without breaking short-step height (`< 350px`).
- **Tests (Pass 3)**: `dev/desktop/test_camera_api_stability.py` expanded to **29/29 passed** (including all **12 freestanding AArch64 worker configs** via `clang --target=aarch64-none-elf -ffreestanding -Werror` plus `ext2`/`fat`/`squashfs`/`fat_cp`/`firmwarespace`/`usbapi`/`dcpexport` tests), and `src/looks/tests/test_stale_probe.py` expanded to cover `a7c2.api.*`.

### 3.5 Pass 4 Deep Hardening — On-Camera Durability, Signal/FD Hygiene, Daemon Fallback & SSH/API Resilience
- **On-camera `a7c2-api` durability, signal & descriptor hygiene (`src/camera_api/command.c`, `look_undo.h`, `look_icons.h`, `fixed_look.h`)**:
  - `command.c:protect_transaction()` now ignores `SIGINT` in addition to `SIGHUP`/`SIGTERM`/`SIGPIPE` so an interactive Ctrl-C/SSH break cannot terminate an in-flight `/cp` or `/usr` write mid-transaction.
  - `command.c:boot_id()` rejects empty, short (`< 8`), or whitespace-containing `/proc/sys/kernel/random/boot_id` reads before writing `/setting/a7c2-api.task`.
  - `command.c:save_state()` opens `.task.new` with `O_WRONLY|O_CREAT|O_TRUNC|O_NOFOLLOW|O_CLOEXEC`, unlinks `.task.new` on write/rename failure, and calls `sync_setting_dir()` unconditionally (not just under `API_FIXED_BANK`).
  - `look_undo.h:undo_begin()` sets `FD_CLOEXEC` and calls `sync_setting_dir()` after `fsync(undo_fd)` so the undo journal entry is crash-durable before any camera file changes; `undo_record()` uses `F_DUPFD_CLOEXEC`; `undo_replace_file()` closes & checks `close(fd)` *before* `rename()` and preserves per-stage error codes; `undo_abort()` retries `ftruncate()` on `EINTR`.
  - Checked `close(fd)` return values on all writing paths (`name_file`, `install_look`, `sound_shutdown_fix`, `sound_switch`, `install_audio`, `reset_audio`, `fixed_install`, `fixed_publish`, `icons_publish`) and added `O_NOFOLLOW|O_CLOEXEC` uniformly; deferred pre-write lock release (`pre_write`) into `cleanup:` so the lock is never released if `restore_mounts()` fails to return `/setting` read-only.
- **Resident daemon & USB adaptor (`src/camera_api/wifi_ssh.c`, `usb_command.c`)**:
  - `wifi_ssh.c`: `wifi_address()` guards `!a->ifa_name` and skips `IFF_LOOPBACK`; opens lock atomically with `O_NOFOLLOW|O_CLOEXEC`; `stop_service()` falls back from process-group `-pid` to direct `pid` on `ESRCH` / `SIGKILL` escalation; main loop clears `child` on `ECHILD`.
  - `usb_command.c`: opens `a7c2.api.{stdin,stdout,stderr,result}` with AArch64 `O_NOFOLLOW` (`0x8000`), fsyncs & checks `close()` on `a7c2.api.stdin` before fork, and uses an explicit 32-bit `int wstatus` for `wait4`.
- **Client resilience (`src/desktopapp/cameraoperations.py`, `sshupdates.py`, `paths.py`)**:
  - `cameraoperations.py`: Multi-slot look batches where slot 1 commits (`pending_reload`) and a later slot rolls back now record `phase='NEEDS_REVIEW'` + `partial_commits=N` instead of misleadingly recording `ROLLED_BACK`.
  - `sshupdates.py`: `_password_command()` drains Paramiko `stdout`/`stderr` concurrently with chunked stdin writes and a 120s wall-clock deadline (eliminating stdout/stderr channel deadlocks); `execute_api()` rejects exit codes outside `(0, 1)`; `apply()` best-effort remounts any RW-remounted partitions back to RO in reverse order on error (preserving lock & `NEEDS_REVIEW`, never replaying).
  - `paths.py:write_json()`: Unlinks the temporary `.new` file if JSON serialization, `fsync`, or `replace` fails.
- **Tests (Pass 4)**: `dev/desktop/test_camera_api_stability.py` expanded to **33/33 passed**, `dev/desktop/test_wifi_ssh.py` expanded to **6/6 passed** (including detached-session `setsid()` kill fallback), and full offline regression suite **150 passed, 0 failed**.

### 3.6 Pass 5 Deep Hardening — Audio Codec, macOS Icons & Auth Race, Backup/Recovery ZIPs, FDAT/FilePart & Storage Cleanup
- **Shutter audio conversion & codec bounds (`src/shutter_sound/media.py`, `src/shutter_sound/native_codec.py`)**:
  - `media.py`: Aligned `_encode_selected()` capacity limit to `MAX_NATIVE_BYTES = 51136` (matching `targeted_sound.py`, `cameraoperations.py`, and `command.c`'s 64-byte mechanical closing silence reserve); fixed ultra-short clip edge fade to `(len(samples) - 1) // 2` so 2-sample clips are not silenced to zero; capped `adjust_volume()` gain to `[-30.0, +60.0]` dB with finiteness checks to prevent `OverflowError`.
  - `native_codec.py`: Validated `source_rate > 0` before `resample_poly` and guarded against empty/zero-peak resampled output (clean `ValueError` instead of `ZeroDivisionError`).
- **Menu icon font fallback & corrupt-font safety (`src/looks/looktool/iconfile.py`)**:
  - Added macOS Latin/CJK (`Helvetica.ttc`, `Hiragino Sans GB.ttc`, `STHeiti Medium.ttc`, `PingFang.ttc`, `Songti.ttc`) and Linux CJK (`NotoSansCJK-Regular.ttc`) fallback fonts after `Arial Narrow.ttf` — fixes live macOS failure on Chinese icon labels (`'胶片'`) and prevents `from_text('ST')` crashes if `Arial Narrow.ttf` is missing. Wrapped `ImageFont.truetype()` in `try/except OSError` and guarded empty glyph bboxes/masks.
- **macOS Terminal authorization race & `lstat` ownership (`src/desktopapp/platforms/macos_authorization.py`)**:
  - `wait_for_worker()`: Tolerates transient `(OSError, json.JSONDecodeError)` reads and performs an immediate `_read_status()` re-read when `not alive(pid)` or `exit_file.exists()`, eliminating a race where a worker finishing cleanly right between status read and `alive(pid)` check caused `execute()` to overwrite `SUCCEEDED` with a false `MacWorkerEnded` failure.
  - `return_ownership()`: Switched to `os.lstat()` + `stat.S_ISLNK()` with `FileNotFoundError` handling to eliminate symlink-following TOCTOU and vanished-temp-file crashes.
- **Voice backup, recovery discovery & ZIP decompression bounds (`src/desktopapp/screenreader.py`, `backup.py`, `recovery.py`)**:
  - `screenreader.from_backup()` & `recovery.describe()`: Bounded `manifest.json` reads, rejected duplicate ZIP member names, and tracked actual decompressed bytes while streaming voice entries (rejecting spoofed ZIP headers exceeding or falling short of `entry.file_size`).
  - `backup.voice_archive()`: Rejects pre-existing destinations cleanly and unlinks unique `.pending.zip` temps on any exception so failed backups never leave orphans that block retries.
  - `recovery.discover()`: Tolerates a corrupt/unreadable `recovery-index.private.json` with a warning instead of aborting checkpoint discovery across `roots`.
- **Firmware FDAT/FilePart bounds, lock/store cleanup & imagebank validation (`src/desktopapp/vendor/fwtool/sony/fdat.py`, `io/__init__.py`, `src/looks/looktool/devicelock.py`, `backupstore.py`, `src/vertical/verticaltool/imagebank.py`)**:
  - `fdat.py`: Enforced `len(data) == self._decryptBlockSize` before `decryptBlock()` and `size <= self._encryptBlockSize` in `unpackBlock()`; checked `AesCbcCrypter.decrypt()` minimum/block-aligned stream size before seeking (raising `BlockCryptException` cleanly instead of negative-seek or AES `ValueError` bypassing `decryptFdat()`).
  - `fwtool/io/__init__.py` (`FilePart`): Rejected negative `offset`/`size` (except `-1`), clamped `offset > file_end` to `size = 0`, and guarded `read()` when `remaining <= 0` so corrupt headers cannot trigger Python's negative-count read-to-EOF behavior.
  - `devicelock.py`: Wrapped `DeviceLock.__exit__()` unlock in `try/finally` so `self.stream.close()` always runs.
  - `backupstore.py`: Unlinked temporary `.new` files on error in both `write_json()` and `Store._put()`.
  - `imagebank.py`: Added full bounds validation in `inspect()` (raising `ValueError` instead of raw `struct.error`), guarded empty `records` in `add()`, and validated window lengths and bounds in `apply()`.
- **Tests (Pass 5)**: `dev/desktop/test_camera_api_stability.py` expanded to **39/39 passed**, `dev/desktop/test_macadmin.py` **23/23 passed**, `dev/desktop/test_wifi_ssh.py` **6/6 passed**, and full offline regression suite **160 passed, 0 failed**.

### 3.7 Pass 6 Deep Hardening — `BODYDATA.DAT` Modification Pipeline, Ext2/FAT/SquashFS Integrity & Daemon/API Isolation
- **Ext2 image editing & readback integrity (`dev/firmware/edit_ext2.py`, `src/desktopapp/imageedit.py`)**:
  - `edit_ext2.py`: Catches silent exit-0 `debugfs` stderr errors (ignoring only the version banner), handles Windows `cd` failures cleanly using `PurePosixPath`, sets explicit `0755`/`0:0` on newly created directories (`/lib/a7c2-tools`, `/lib/a7c2-tools/ssh`, `/share/avsystemsound`), and verifies post-edit `stat` kind/size/mode/uid/gid for every created directory and modified/added file.
  - `imageedit.py`: Records original `(mode, uid, gid)` before editing ext2 images and verifies exact preserved/requested permissions, ownership, and created directories during independent `ext2.readExt2` readback; bounds `total_sectors * sector <= image_size` in `fat_cp()`.
- **`BODYDATA.DAT` composition, signing & recovery (`src/desktopapp/firmwarelocal.py`, `firmwaresign.py`, `firmwarefactory.py`, `firmwarespace.py`, `dev/firmware/build.py`)**:
  - `firmwarelocal.py`: Extracts horizontal icon banks (`image_0{0,1,2}_32_IPSX.uxc`) whenever `features['custom_looks']` is enabled (fixing missing horizontal icon baselines on 6-neutral-slot custom-look builds); validates required official files upfront; bounds & re-parses BK4 checksums in `patch_defaults()`; computes streamed equal-length sizes in `rewrite_sum()`; validates exact FDAT prefix/firmware EOF bounds, `fsync`s `candidate.FDAT.UNSIGNED.bin`, and reads back unchanged FDAT header + embedded updater filesystem bytes against the decoded official source.
  - `firmwaresign.py`: Calls `dat.readDat()` upfront to reject corrupt `DATV`/`PROV`/`UDID` before encrypting, verifies streamed encrypted byte count matches `encrypted_size` and `plaintext_size`, and `fsync`s the signed output.
  - `firmwarefactory.py`: `fsync`s output, validates `fdat.readFdat()`, and verifies offset-0 byte equality against the official 2.01 FDAT.
  - `firmwarespace.py`: Rejects ext2 superblocks with `reserved > blocks`, `free_blocks > blocks`, or `free_inodes > inodes`.
  - `dev/firmware/build.py`: Updated stale `--update-version` default from `'3.01'` to `desktopapp.VERSION` (`'3.11'`).
- **On-camera transaction/daemon isolation & boot scripts (`src/camera_api/command.c`, `look_undo.h`, `look_readback.h`, `wifi_ssh.c`, `trust_partition.c`, `src/desktopapp/sshboot.py`, `startup.py`)**:
  - `command.c:protect_transaction()` calls `(void)setpgid(0, 0)` so a Wi-Fi disconnect causing `wifi-ssh` to `kill(-dropbear_pid, SIGKILL)` can **never** kill an active `/cp` or `/usr` write transaction mid-commit; removed premature `rmdir(p)` before `restore_mounts()`; added `O_NOFOLLOW|O_CLOEXEC` uniformly across `command.c`, `look_undo.h`, and `look_readback.h`; guarded `name_file()` 64-bit index arithmetic; deduplicated duplicated FDs per file in `look_undo.h:undo_record()` (cutting peak open FDs during a 68-file+4-icon update from 153 to ≤73).
  - `wifi_ssh.c:stop_service()` (and `main()` exit) cleans up `/tmp_wbshd/a7c2-ssh-boot/*` and removes the session dir so stopping Wi-Fi doesn't leak Dropbear + keys in `/tmp_wbshd` RAM tmpfs.
  - `sshboot.py`: Unlinks stale `$session/hostkey` and `$session/password.hash` before copying and applies `chmod 600 "$session/authorized_keys"`.
  - `startup.py`: Redirects stdin from `</dev/null` for `/log/a7c2-start.sh`.
  - `trust_partition.c`: Uses Linux AArch64 `O_CLOEXEC` (`0x80000`) on `TRUST_DEVICE`/`mountinfo` and `O_NOFOLLOW|O_CLOEXEC` (`0x88241`) on `TRUST_CHUNK`/`TRUST_RESULT`.
- **Updater partition (`/dev/nflasha1`) & non-`assert` safety (`dev/firmware/embed_updater.py`, `src/desktopapp/updaterimage.py`, `dev/firmware/trust_image.py`, `src/looks/looktool/photofull.py`)**:
  - Hardened FAT12 bounds, `0xff7` bad-cluster checks, directory/regular-file attribute checks, `0x00` end-of-dir sentinel handling, EOC termination checks, and SquashFS `fragment_map` bounds/cycle checks; replaced `assert` safety invariants with explicit `ValueError` so `python -O` cannot strip them.
- **Resolved pre-existing test drift (`dev/desktop/test_firmware_boot.py`, `dev/desktop/test_ssh_updates.py`)**: Updated stale assertions to match current `startup.patch_log_hook` composition and `VERSION = '3.11'`.
- **Tests (Pass 6)**: `py_compile` passed across all modified Python files; combined offline regression suite (31 test files including host-compiled C harnesses with `-std=c11 -Wall -Wextra -Werror` and all 12 freestanding AArch64 worker builds via `clang --target=aarch64-none-elf -ffreestanding -Werror`) passed **281 passed, 4 skipped, 0 failed**.

### 3.8 Pass 7 Deep Hardening — Dense Edit Gamma Endpoints, FL23 Gamma Sync, Cross-Namespace Isolation, Checkpoints & `fwtool` Infinite-Loop Fixes
- **Dense Edit Gamma zero-endpoint black-preview/JPEG guard (`src/camera_api/full_look.h`, `src/looks/looktool/editrecipe.py`, `photobasis.py`)**:
  - `editrecipe.parameters()` and `full_look.h` (`full_edit_valid()` + `full_curve()`) now reject all-zero dense Edit Gamma curves (`gamma_7806_y[-1] == 0`), closing a gap where `endpoint = max(native_top, 0)` stayed positive while all 128 curve ordinates became `0`. Replaced `assert` invariants in `editrecipe.py` and `photobasis.py` with explicit `ValueError`.
- **On-camera `a7c2-api` bounds & `/setting` space budget (`src/camera_api/command.c`, `fixed_look.h`, `look_icons.h`)**:
  - Added `F_CAPACITY + 8192` to `journal_bytes` when `API_FULL_NATIVE && !API_FIXED_BANK` so `/setting` preflight accounts for full-native ~94 KiB undo journals; added `S_ISREG` checks in `name_file()`/`check_file()`, `slot` upper-bound check in `fixed_prepare()`, and `slot` 1..6 guard in `i_one()`.
- **FL23 Gamma table sync & runtime USB/core resilience (`src/camera_runtime/compat.py`, `core.py`, `transport.py`)**:
  - `compat.plan()` now refreshes `photofull` and `fixedbank` Gamma tables alongside `photoio` so FL23 updates never desync native Gamma rows on full-native or fixed-bank CP images.
  - `core.backup_records()` skips `b'BK4\0'` at offset `< 12` (fixing negative slice wrap); `core.save_json()` unlinks `.tmp` on failure.
  - `transport.py` disposes the temporary `0x0e8a` USB handle returned on retry and tracks exact `len(first_payload)` in `SonySenserDevice._exchange()`.
- **Cross-namespace `/tmp/jiritsu/` protection & atomic checkpoints (`src/looks/looktool/requestcleanup.py`, `src/shutter_sound/replacement.py`, `src/looks/looktool/checkpoint.py`, `resources.py`)**:
  - Excluded `a7c2.trust.*` from auto-deletion and made both `requestcleanup.supersede_temporary()` and `replacement.prepare_current()` refuse to run when unresolved `a7c2.api.*` or `a7c2.trust.*` files exist; `replacement.prepare_current()` also checks `/etc/ld.so.preload`.
  - `checkpoint.py` rejects duplicate ZIP entries, cleans up `.new` on failed `write()`, and uses atomic verified `fsync` temp copy in `copy()`. `resources.before_custom()` guards empty native tables and out-of-range extents.
- **Offline packaging cleanup, API/helper checks & `fwtool` parser bounds (`firmwarearchive.py`, `firmwarewbi.py`, `cameraapi.py`, `iconprotocol.py`, `official.py`, `macos_media.py`, `fwtool/sony/{wbi.py,dat.py}`, `fwtool/archive/{cramfs.py,lzpt.py}`)**:
  - `firmwarearchive.replace_members()` and `firmwarewbi.invalidate_packaged_wbi()` unlink newly created outputs if write/readback fails; `cameraapi.call()` validates JSON object on fallback `execute()`; `iconprotocol.pack()` rejects empty downscaled masks upfront; `official.py` guards `current.json` path traversal and verifies extracted byte counts; `macos_media.py` resolves paths and enforces a 30s `diskutil` timeout; `wbi.py` fixes 100% CPU infinite loops on `sectorSize == 0` or EOF; `dat.py` guards 32-bit chunk sizes; `cramfs.py` and `lzpt.py` add truncation/bounds/cycle/zero-progress guards.
- **Tests (Pass 7)**: `py_compile` passed across all modified Python files; combined 35-file offline regression suite (including host-compiled C harnesses with `-std=c11 -Wall -Wextra -Werror` and all 12 freestanding AArch64 worker builds via `clang --target=aarch64-none-elf -ffreestanding -Werror`) passed **357 passed, 2 skipped, 0 failed**.

### 3.9 Pass 8 Deep Hardening — Cross-Audit Against `chocotan/a7c2-qemu` Hardware/Boot Model & Anti-Freeze Isolation
Cross-audited `a7c2-tools` against `chocotan/a7c2-qemu`'s documented A7C II hardware, CP/AP boot, MMU, WDT, BK4, DMM, APO1, and `/sbin/init2` runtime model:
- **AP Resident Daemon Isolation & `WBSHD` Tmpfs Protection (`src/camera_api/wifi_ssh.c`)**:
  - Added `detach_daemon()` called on startup of `main()` (`setsid()`, `chdir("/")`, closing inherited FDs `3..min(RLIMIT_NOFILE, 1024)`) so `wifi-ssh` launched by `/sbin/init2` cannot inherit init descriptors, lock mountpoints, or share `/sbin/init2`'s session.
  - Added `reap_child(pid_t *child)` helper that immediately calls `cleanup_session_dir()` when Dropbear/`boot.sh` exits unexpectedly (protecting `/tmp_wbshd` tmpfs RAM shared with Sony's `WBSHD=/tmp_wbshd/shared.XXXXXX` loader, while intentionally keeping `active` unchanged to avoid a restart fork-bomb).
- **USB API Detached Monitor Signal & VFAT Durability (`src/camera_api/usb_command.c`)**:
  - Added `set_signal()` (`rt_sigaction` syscall 134, `sigsetsize=8`) inside the detached `monitor` to explicitly reset `SIGCHLD` (`17`) to `SIG_DFL` and ignore `SIGPIPE` (`13`). Fixes a latent lockup/false-failure mode where inheriting `SIGCHLD=SIG_IGN` or `SA_NOCLDWAIT` from Sony's multi-threaded `appFw.so`/`im.elf` caused `wait4(api)` to fail with `-ECHILD` (`-10`) even after `a7c2-api` succeeded!
  - Restores `SIGHUP`/`SIGINT`/`SIGPIPE`/`SIGTERM` to `SIG_DFL` in the `api` child before `execve`; `fsync`s `a7c2.api.stdout` and `a7c2.api.stderr` on VFAT `/tmp/jiritsu` (`/dev/nflasha6`) via `sync_file()` before publishing `a7c2.api.result`; updates temp file flags to AArch64 `0x88241` (`O_CLOEXEC|O_NOFOLLOW|O_WRONLY|O_CREAT|O_TRUNC`).
- **On-Camera API Mount & Config Hardening (`src/camera_api/command.c`)**:
  - Added `sync_dir_path()` called inside `restore_mounts()` to `fsync` remounted mountpoints (plus `/usr/share/app` for `/usr`) before `MS_REMOUNT|MS_RDONLY`.
  - Hardened `boot_id()`, `read_state()`, and `audio_config()` to open with `O_RDONLY|O_NOFOLLOW|O_CLOEXEC` + `fdopen`, verify `S_ISREG` and bounded sizes (`<= 256` bytes for `.task`, `<= 16384` bytes for `custom.txt`), and reject truncated/overlong (`> 511` byte) lines in `custom.txt` instead of splitting mid-line.
  - Silenced `-Wunused-parameter` in `install_look()` across all feature-flag builds so `command.c` compiles cleanly under `-Wall -Wextra -Werror`.
- **Freestanding AArch64 Workers & Compiler ABI (`look_bindings.c`, `sound_probe.c`, `buffer_probe.c`, `resource_files.c`, `sound_files.c`, `names.c`, `portrait_frames.c`, `dev/ssh/temporary.c`, `nativebuild.py`)**:
  - Added `EINTR` (`-4`) + short-read loops to `/proc/self/mem` `pread` helpers (critical when injected into signal-active multi-threaded `appFw.so`), added `O_CLOEXEC` (`0x80000`) / `O_NOFOLLOW` (`0x88241`/`0x880c1`/`0x181002`) across `/proc/self/mem`, `/dev/mem`, and result/lease files, and replaced `dev/ssh/temporary.c`'s unconditional 65536-FD close loop with `getrlimit(RLIMIT_NOFILE)` clamped to `65536`.
  - Added `-mno-outline-atomics` to `src/looks/looktool/nativebuild.py:compile_worker()` matching `a7c2-qemu`'s Sony glibc 2.25 / freestanding AArch64 ABI guidance.
- **Boot Hook, SSH Client & Non-`assert` Invariants (`startup.py`, `sshupdates.py`, `fixedlayout.py`, `fixedlookscode.py`, `r5fit/gamma_admissibility.py`)**:
  - `startup.LOG_HOOK` now checks `[ -r /log/a7c2-start.sh ]` *before* `[ "$(cat /proc/udm/upm_bootmode 2>/dev/null)" = NORM ]` so normal boots without `/log/a7c2-start.sh` perform zero extra subshell forks and zero procfs reads before launching `/usr/bin/bootin.elf &`.
  - `sshupdates.py`: `_password_command()` fails fast on premature `channel.closed` during stdin send or exit-status wait instead of hanging up to 120s; `verify_reload()` and `sound_baseline()` clean up temporary staging dirs on any `BaseException` (with unique staging dir in `sound_baseline()`).
  - Replaced remaining non-test, non-vendor runtime `assert` statements in `src/` (`fixedlayout.py`, `fixedlookscode.py`, `r5fit/gamma_admissibility.py`) with explicit `ValueError`.
- **Tests (Pass 8)**: `py_compile` passed; all **17 freestanding AArch64 worker configs** compiled cleanly with `clang --target=aarch64-none-elf -ffreestanding -fno-builtin -mno-outline-atomics -Wall -Wextra -Werror`; `dev/desktop/test_wifi_ssh.py` + `dev/desktop/test_camera_api_stability.py` **56 passed, 0 failed**; 47-file offline regression suite **394 passed, 19 skipped, 0 failed** (core 35 files: 327 passed, 1 skipped; 12 additional offline files: 67 passed, 18 skipped).

### 3.10 Pass 9 Deep Hardening — Cross-Audit Against `ArcaneLantern/a7cii-open-gate-test`, `YuuLuo/a7c2-service-preload`, `ma1co/Sony-PMCA-RE` & `ma1co/fwtool.py`
Cross-audited `a7c2-tools` against community A7C II USB/service/open-gate tooling and upstream vendored libraries:
- **USB Senser Framing, Handle Lifecycle & Service Switch Fixes (`src/fl23/transport.py`, `src/camera_runtime/transport.py`, `src/fl23/usbdev.py`, `src/looks/looktool/usbservice.py`)**:
  - `fl23/transport.py`: Replaced raw `pmca.usb.sony.SonySenserDevice` (which `a7cii-open-gate-test/ct1_common.py:475` documented drops 512 bytes after every `0x8000` chunk on Windows `libusb-win32` transfers > 1 MiB) with the length-delimited `SonySenserDevice`, added short-write checks in `Bounded.write()`, increased `service_timeout` from 25s to 120s (matching A7C II USB prompt timing), guarded `auth.stop()` on failed auth, and changed `call()` to catch `BaseException`.
  - `camera_runtime/transport.py`: Bounded `_read_nonempty()` to 16 consecutive empty USB reads (preventing 100% CPU stall spin), rejected oversized initial payloads (`done > dataLen`), wrapped `_sequence` to 16 bits, and disposed all enumerated libusb handles in `get_device()` error paths and `_sony_pids()` (eliminating up to 240 leaked handles during 120s re-enumeration waits).
  - `fl23/usbdev.py`: Removed erroneous `auth.stop()` in `request_service_mode()`'s `finally:` block right after `0x0e8a` authentication (which sent the Stop packet while the camera was switching to `0x0336`), extended wait to 60s, and disposed multi-device handles in `find()`.
  - `looks/looktool/usbservice.py`: Added macOS `claim_camera_interface` calls for `0x0e8a`/`0x0336`, aligned wait budget to `SERVICE_WAIT` (120s), and tolerated transient `LIBUSB_ERROR_NO_DEVICE` (`-4`) during re-enumeration.
- **Host Driver, PnP, ExifTool, RSA Key & Transaction Durability (`usb_drivers.py`, `windows_pnp.py`, `exiftool.py`, `identity.py`, `trustinstall.py`, `usbrecovery.py`, `usbsettings.py`, `jobs.py`, `actions/sound_state.py`, `fl23/{core,backup}.py`, `devicejob.py`)**:
  - `usb_drivers.py`: Replaced timeout-less `urlretrieve` + non-atomic `write_bytes` in `installer()` with `urlopen(..., timeout=30)` + verified `fsync` temp staging + atomic `os.replace` + cleanup on error; added unique suffix to elevated job directories.
  - `windows_pnp.py`: Guarded NULL/INVALID handle and clamped `SetupDiGetDeviceRegistryPropertyW` byte length to even `min(size, len(raw)) & ~1` with `errors='replace'`.
  - `exiftool.py`: Rejected Windows backslash traversal, drive-letter prefixes, and ZIP symlinks in `relative_name()`/`unpack()`.
  - `identity.py`: Atomic `fsync` write with POSIX `0o600` mode for `firmware.private.pem` and cleanup on error.
  - `trustinstall.py`: Made `durable()` atomic (`temp` + `fsync` + `os.replace`, preserving non-overwrite semantics) and verified `len(expected) == PARTITION_BYTES` in `verify()`.
  - `usbrecovery.py` & `usbsettings.py`: Saved/restored `transport.SERVICE_ATTEMPTS` in `finally:`.
  - `jobs.py`: Atomic `export_support()` temp archive with cleanup on error, `OSError`-tolerant `setupapi.dev.log` read, and per-file isolation in `transaction_summaries()`.
  - `actions/sound_state.py`: Added `1 <= kind <= len(entries)` bounds guard.
  - `fl23/core.py`, `fl23/backup.py`, `devicejob.py`: Synced `BK4\0` offset `< 12` guard and `.tmp`/`.new` cleanup, added atomic backup writes, and guarded truncated CP units in `Backup.verify()`.
- **Remaining `fwtool` Archive/Decompressor Hardening (`lz77/__init__.py`, `archive/{axfs,cpio,tar}.py`, `mbr/__init__.py`)**:
  - `lz77`: Fixed EOF `TypeError`, `bd > len(out)` silent corruption / `ZeroDivisionError`, truncated `0x0f`/`0xf0` streams, and O(N²) `bytes` concatenation (`bytearray`).
  - `axfs`: Fixed EOF infinite loop in filename read, checked `header is not None`, validated compressed block bounds, and added directory cycle detection.
  - `cpio`, `mbr`, `tar`: Validated headers, lengths, EOF extents, and closed `TarFile` via context manager.
- **Tests (Pass 9)**: `py_compile` passed across all 22 modified Python files; full 50-file offline regression suite (including host-compiled C harnesses with `-Werror`, all 17 freestanding AArch64 worker builds with `-mno-outline-atomics -Werror`, and new Pass 9 Senser/handle/driver/ExifTool/identity/support-export/`fwtool` tests) passed **418 passed, 19 skipped, 0 failed**.

### 3.11 Pass 10 Deep Hardening — Real-2.01 AP/CP Disassembly & Dual-CPU Unicorn Verification
Using lightweight Python research packages (`capstone`, `unicorn`, `pycryptodomex` installed in an out-of-repo scratch venv — zero QEMU download, zero Sony files committed), audited every CP/AP hook directly against the user's local read-only official Sony ILCE-7CM2 2.01 `appFw.so` and `cpapp-b.bin` and fixed three proven stability/recovery bugs:
- **Custom mechanical shutter sound DMM zero-address & refcount-imbalance fix (`src/shutter_sound/targeted_sound.py`, `src/desktopapp/cameraapi.py`, `src/camera_api/command.c`, `dev/shutter_sound/verify_file_loader.py`)**:
  - Real-2.01 disassembly + dual-CPU Unicorn emulation (real AArch64 `appFw.so` wired via IPC to real Thumb-2 `cpapp-b.bin` DMM handlers `0xC1AF9A`/`0xC1B292`/`0xC1B236`) proved that Sony's `0x34d3628` (`dmm_alloc_share`, IPC `op 0x21`, `option=0` at `0x3552c44`) only bumps `slot+8` (`share_count`) and hits `0xC1AFFA: cbz r1, #0xC1B022`, **skipping `0xC1EA52` (`get_address`)** and returning **`cp_addr = 0x0, size = 0x0`** with imbalanced `open_count` (`share_count=8, open_count=1`) for all 7 shared mechanical rows (`1, 19..24`).
  - Added 36-byte `SHARE_OPEN_HELPER` at `0x2759b78..0x2759b9c` (right after `SLICE_HELPER` inside the retired unreachable `MISSING` fatal block): calls `0x34d3628` (`dmm_alloc_share`), restores `(x0, x1, x30)` & pops frame, returns immediately if `[x1, #0x18] != 0`, and otherwise tail-calls `0x34d35a8` (`dmm_open`, IPC `op 0x24`), populating valid `cp_addr`/`size` and balancing `open_count`.
  - Updated `SHARE_AFTER` (v3 at `0x275a2b0`, keeping Chunk 1 bytes `0..63` 100% identical to `SHARE_V2` for atomic v2→v3 upgrade safety), ordered `SHARE_OPEN_HELPER` ahead of `SHARE_HELPER` and `SHARE_ALLOC_CALL`, and added `previous2` to `struct sound_ap_edit` in `cameraapi.py` and `command.c` so stock, v1 (`SHARE_PREVIOUS`), and v2 (`SHARE_V2`) cameras upgrade cleanly to v3 and restore byte-identically to stock.
  - Dual-CPU Unicorn proof on real 2.01 `appFw.so` + `cpapp-b.bin` verified all 8 mechanical descriptors receive `handle=0x8400, cp_addr=0x1e000000, size=0x80000, status=0` (`share_count=8, open_count=8, state=2`), and 8× `0x34d36e8` shutdown teardown returns `[0]*8` and cleanly frees the segment (`share_count=0, open_count=0, state=0, freed_segs=1`).
- **Power-loss-safe AP+CP hook disarm ordering (`src/shutter_sound/boot_sound.py`, `src/looks/looktool/direct.py`)**:
  - Updated `boot_sound.restore_priority()` to 3-tier priority: `BOOT` (rank 0) → `SHARE_ALLOC_CALL` & `SLICE_CALL` (rank 1, range-overlap checks) → remaining windows (rank 2).
  - Added `direct.restore_priority()` for `factory_reset`, `sound_restore`, `sound_reset`, `preview_native`, and `preview_legacy`, delegating `appFw.so` to `boot_sound.restore_priority()` and disarming CP `uploadpending` call/branch hooks (`0x13550c`, `0x13554c`, `0x682ac8`) at rank 1 before restoring lower-offset helpers (`0x1354bc`, `0x324d3a`, `0x324e62`) at rank 2.
- **Complete metadata-only `factory-layout-2.01.json` & builder (`dev/desktop/build_factory_reference.py`, `src/looks/assets/factory-layout-2.01.json`)**:
  - Fixed `build_factory_reference.py` to collect `targeted_sound.windows()` (instead of `boot_sound.windows()`), include `photofull.PREFIX_FILE..PREFIX_END` (`0xa000..0x20000`) and `photofull.template()['hooks']`, and support `--preserve-existing` so historical legacy-fixture spans are retained without `--legacy-fixtures`.
  - Regenerated metadata-only `src/looks/assets/factory-layout-2.01.json` (`appFw.so`: 27→57 regions, `cpapp-b.bin`: 49→51 regions; zero `zlib_base64`/Sony bytes; `uploadgate.OFFSET` preserved as exact 4-byte region; 100% superset of previous regions), restoring `targeted_sound`, `boot_sound`, `candidate.VARIANT_WINDOW`, `voicelock`, `portraitlayout`, `portraitgauge`, `whitebalance`, `uploadpending`, and `photofull` byte-identically to real 2.01 stock.
- **Tests (Pass 10)**: Dual-CPU real-2.01 Unicorn proof (`0x34d3628`+`0x34d35a8`+`8x 0x34d36e8`) passed; real-2.01 `verify_file_loader` (boot modes 0..3), `verify_beeplist` (`electronic`/`mechanical`/`both`), real-2.01 `cameraapi.configuration()` + `command.c` `-Wall -Wextra -Werror` compile, and real-2.01 end-to-end factory-reset byte-exactness check all passed; 24-file offline + Unicorn pytest regression suite (with `A7C2_SOUND_ORIGINAL_AP` set to real 2.01 `appFw.so`, including host-executed `command.c` stock/v1/v2→v3 transactions and all 17 freestanding AArch64 worker builds) passed **287 passed, 26 skipped, 0 failed**.

---

## 4. High-Priority Next Steps for the Next AI / Maintainer

> **Toolchain checked on 2026-12-03**. Separate temporary Python environments supported native Zig 0.13.0 cross-compilation and the x86_64 Unicorn and Keystone wheels through Rosetta. Recreate them with the pinned project dependencies if the temporary folders expire. Full system QEMU and Linux network namespace tests still need a Linux host.

### 4.1 CP & AP Firmware Assembly Audit Results (Resolved Against Real 2.01 `appFw.so` + `cpapp-b.bin` in Pass 10)
All six CP/AP audit targets raised from `chocotan/a7c2-qemu` were resolved directly against real 2.01 disassembly & dual-CPU Unicorn emulation:
1. **Hardware architecture (confirmed)**: CP is 4-core Cortex-A53 running AArch32 (`aarch64=off`); EL3 loader hands off to `0x108000` with MMU off.
2. **`fixedregion.py` (`0x1083A0 → 0x108974`) CP boot cache coherency — PROVEN SAFE**:
   - Disassembly of real 2.01 `0x108000..0x108768` proves MMU and caches are OFF when `0x1083A0` copies `A7_FIXED`, and Core 0 then executes `0x108728 → 0x108070`, which runs full `DCISW` (`0x1081dc`) + `ICIALLU`/`BPIALL` (`0x1081c4`) + `TLBIALL`/`TLBIALLIS` (`0x1082e0`) + `DSB`/`ISB` + SMP (`ACTLR |= 4`) BEFORE enabling MMU (`0x10834c`) and caches (`0x1081a8`) or waking secondary cores (`SEV`). No missing cache maintenance exists on cold boot. *(WBI warm-resume path still needs full QEMU/physical check.)*
3. **`A7_FIXED` (`0x02700000–0x02B00000`) vs `SOLID_HEAP` — PROVEN DISJOINT**:
   - Real 19-entry CP region table at `0x00EB7D90` proves `SOLID` spans `0x00128000..0x02B00000` (`A7_FIXED` sits at the top `0x02700000..0x02B00000`), while `SOLID_HEAP` lives at **`0x03600000..0x03700000`** (backed by `RAM`, completely disjoint).
4. **`fixedbankcode.py` (`grid_checker`, `profile_changed`, `wrapper`) — PROVEN MATCHING SONY INVARIANTS**:
   - `matrix` (`0x751092`), `primary_chroma` (`0x7512E4`), and `secondary_chroma` (`0x75163C`) are all proven `void` functions; `primary_tramp`/`secondary_tramp` match Sony's exact prologues (`push {r4..r7,lr}; add r7, sp, #12`) byte-for-byte.
   - `grid_checker` (`[r8, #12]` when `fp <= 2`): Sony's own adjacent instructions at `0x23D556` and `0x23D582` unconditionally dereference `[r8, #0xc]` whenever `fp <= 2`.
   - `profile_changed` (`0x23FFD4`, `ldr r0, [fp]`): Sony's own function entry at `0x23F5FA..0x23F5FC` (`mov fp, r0; ldr.w r0, [fp]`) unconditionally dereferences `[fp]` on entry and never mutates `fp`.
5. **`uploadpending.py` Trial 3 (`0x42CE92` at `0x78AAC8`) — PROVEN LOCK/FRAME-SAFE**:
   - Real 2.01 disassembly proves `0x607264`/`0x6073C4` is SOLID RTOS CPU spinlock + IRQ disable (`cpsid i`/`cpsie i` + `dsb sy` + `sev` + dispatch unlock). `0x42CE92` is O(1) (2-frame loop), non-blocking, stack offsets `[sp, #0x24]` (saved LR = `0x42CE09`) and `[sp, #0x14]` (saved `r4` = ack bitmask) match `0x78AA20`'s exact frame, and every exit path unconditionally calls `blx #0x6073C4`. *(4-core concurrent burst/4K60 stress still requires full QEMU/physical check.)*
6. **AP Sound / DMM / APO1 Shutdown Contract (`targeted_sound.py:SHARE_AFTER` & `boot_sound.py:SHUTDOWN`) — BUG FOUND & FIXED IN PASS 10**:
   - Real 2.01 CP `0xC1B236` (`op 0x23, option=2`, unlike `a7c2-qemu`'s simplified mock) calls `0xC1EB4C` (`open_count--`) and `0xC1EBD6` (`share_count--`, freeing segments when `share_count == 1`), whereas `0x34d3628` (`dmm_alloc_share`, `op 0x21 option=0`) returned `cp_addr=0, size=0` and skipped `open_count++`. Fixed in `targeted_sound.py` v3 via `SHARE_OPEN_HELPER` (`0x2759b78`) calling `0x34d3628` then `0x34d35a8` (`dmm_open`); dual-CPU Unicorn on real 2.01 proved balanced `8 → 0` teardown. *(Physical cold-boot & speaker playback acceptance remains pending.)*

### 4.2 Prebuilt-Binary & Toolchain-Dependent Fixes (Require `zig` + `unicorn` + Linux/WSL)
1. **Portrait alias worker flag fix completed on 2026-12-03.** `src/vertical/native/aliases.c`, both shipped aliases binaries and their AArch64 tests were updated together. Physical enable, recovery, and read-only remount acceptance remain pending.
2. **Installer mount reader completed on 2026-12-03.** `src/fl23/native/installer.c` and both shipped `installer.so` copies were fixed and validated together. See the verification entry above and `dev/desktop/test_installer_mounts.py`. Physical remount acceptance remains pending.
3. **WBI reader completed on 2026-12-03.** `src/fl23/native/wbi.c` and both shipped `wbi.so` copies were updated. `dev/desktop/test_wbi_worker.py` covers `/dev/kmsg` overruns and interruptions, sysfs short reads, missing evidence and the original write order. The companion repo's WBI parser tests pass 19 cases on macOS with a canonical temporary path. Its open-descriptor case needs Linux `/proc/self/fd`.
4. Run `dev/ssh/test_wifi_events_linux.py` under `unshare --net` with AArch64 `wifi-ssh` + real Dropbear to verify:
   - zero idle CPU ticks with the new `poll()` + self-pipe loop, `detach_daemon()`, `reap_child()`, and bounded netlink drain,
   - rapid Wi-Fi IP toggles without `ETXTBSY` or `/tmp_wbshd` tmpfs leaks,
   - `SIGTERM` teardown while an SSH child ignores `SIGTERM`.
5. Run `dev/ssh/test_camera_command_linux.py`, `dev/ssh/test_resource_transport_linux.py`, `dev/desktop/test_resource_files_native.py`, `dev/desktop/test_names_native.py`, `dev/desktop/test_names_forward_native.py`, `dev/desktop/test_names_purge_native.py`, `dev/shutter_sound/tests/test_overwrite_native.py`, and `dev/vertical/test_portrait_native.py` with `zig` + `unicorn` + `qemu-aarch64`.
6. Build a signed test firmware (`firmwarelocal.build` with official 2.01 `BODYDATA.DAT` — note: keep `BODYDATA.DAT` outside git!) and run `dev/firmware/verify_native.py --body-loader` plus full CP+AP boot/WBI/APO1 testing in `chocotan/a7c2-qemu`.

### 4.3 Secondary Upstream Issues Worth Tracking Separately
- **#80 (macOS packaging part)**: Provision `r5fit/data/inputs.npz`, `r5fit/data/context.npz`, and `src/looks/assets/cube-dcp-base.dcp` in macOS CI / build machine (not checked into Git) + add a CI parity check against Windows (`dcpexport._tone()` monochrome/high-contrast fallback is already fixed in Pass 3).
- **#63**: Investigate fast-shutter (< 1/8s) electronic shutter sound fallback in CP sound routing.
- **#83 (UI smoke confirmation)**: Verify the Pass 3 `SetMinimumSize` + scroll `pageBody` geometry refresh fix in a live PySide6 / macOS run (`dev/desktop/install_guide_smoke.py` + adding 4–6 custom looks).

---

## 5. How to Run Offline Tests Locally

Install the repository's test dependencies in a host virtual environment. Keep
the root pytest fixture enabled so these tests reject physical USB enumeration.
Run `src/fl23/tests` and the desktop tests that use real firmware fixtures in
separate pytest processes. They import different modules named `transport` and
`core`.

```sh
cd a7c2-tools
PYTHONPATH=src:src/looks:src/looks/tests:src/shutter_sound:src/vertical:dev/desktop \
  python -m pytest \
  dev/desktop/test_camera_api_stability.py \
  dev/desktop/test_wifi_ssh.py \
  dev/desktop/test_native_gamma.py \
  dev/desktop/test_native_icon_resources.py \
  dev/desktop/test_firmware_archive.py \
  dev/desktop/test_recovery.py \
  dev/desktop/test_camera_command.py \
  dev/desktop/test_log_startup.py \
  dev/firmware/test_embed_updater.py \
  src/looks/tests/test_photobasis.py \
  src/looks/tests/test_photoformat.py \
  src/looks/tests/test_six.py -v
```

On 2026-12-03 the host regression run reported 189 passed and 2 skipped for
unavailable optional reference fixtures. A separate Unicorn run reported 75
passed for preview switching, Gamma fallback, fixed-bank migration and sound.
The outer DAT reader accepted the local official 2.01 container and all 57 AP
and 51 CP recovery-region digests matched the local stock programs. These checks
used host code, emulated instructions and local files. The full-system and
physical checks in §4.2 remain pending.

In a full dev environment (with `desktop-requirements.txt`, `keystone-engine`, `unicorn`, `capstone`, `pycryptodomex`, `pyusb`, `PySide6`):

```sh
pytest -q
```

---

## 6. Hard Safety & Privacy Rules (From `AGENTS.md`)

- **Never** commit `BODYDATA.DAT`, firmware dumps, body backups, calibration data, private keys, or private logs to Git.
- **Never** replay a camera write whose outcome is unknown; stop and preserve evidence.
- **Never** claim physical camera stability from offline/emulation/C-harness tests alone. Physical cold-boot, standby/wake, EVF/LCD, photo/video, and playback acceptance must be recorded separately.
- Keep `docs/en/` and `docs/zh-CN/` (`development.md` & `changelog.md`) in sync.
