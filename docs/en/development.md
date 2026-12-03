# Development guide

## Preserving earlier tasks after rollback (2026-12-03)

An on-camera look write can follow a pending update during the same boot. If byte rollback succeeds, the API restores the earlier `pending_reload` record and returns the current write failure with its rollback result. Sound writes still require a new boot when an earlier update is pending. The desktop retains an unresolved local write record and records the camera's shared task status as an observation. A status check on that workspace leaves the write pending review and sends only a read-only request.

## Camera API process isolation (2026-12-03)

The camera API starts a write transaction only in a process group of its own. It accepts an existing group led by the command, including a command started as a session leader. If `setpgid` fails and the command is still in the caller's group, the API returns `transaction-process-group` before taking the resource lock, opening an undo journal, or changing mounts. Host fault injection covers look and sound writes, and the sound-enabled 2.01 build cross-compiles for Linux AArch64.

## Portrait frame write preflight (2026-12-03)

`portrait_frames.c` records the device, inode and size of each resource during preflight. After reopening the files for writing, it checks those values and revalidates every edited window and appended tail before the first write or truncate. If the mapping check refuses the operation before a writable remount is attempted, the worker only reads the mount state. A failed writable remount or readback still triggers read-only recovery. These paths are covered by AArch64 emulation.

## Portrait alias worker recovery (2026-12-03)

Both workers open original banks with AArch64 `O_NOFOLLOW | O_CLOEXEC` and their directory with `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`. A directory close error after sync reaches the existing failure and rollback path. The recovery worker rejects creation before requesting a writable mount. The two binaries were rebuilt with Zig 0.13.0 and exercised in AArch64 emulation. [Linux AArch64 file flags](https://github.com/torvalds/linux/blob/master/arch/arm64/include/uapi/asm/fcntl.h)

## WBI readback after kernel-log interruptions (2026-12-03)

The WBI worker reads complete sysfs values within their fixed buffers. Its nonblocking kernel-log scan continues after `EINTR` or `EPIPE` within the existing 32-read limit and stops on the fresh drop record. The original write order, sysfs readback checks and report layout still apply. Zig 0.13.0 rebuilt both bundled AArch64 workers, and Unicorn tests exercise the shipped binary and its report. [Linux kernel log ABI](https://www.kernel.org/doc/Documentation/ABI/testing/dev-kmsg)

## Installer mount verification (2026-12-03)

The FL23 installer reads `/proc/mounts` to EOF within its 8 KiB buffer, with up to three retries on interrupted reads. It checks for exactly one complete `/usr` row with the expected mode. The source manifest builds with Zig 0.13.0 using `looktool.nativebuild.compile_worker` with `installer.c` and `patch_manifest.h`. Both packaged copies use the resulting ELF and its SHA-256. AArch64 emulation verifies the bundled ELF's preflight report in normal, split, duplicate and incomplete cases.

## Wi-Fi SSH listener shutdown (2026-12-03)

Use `waitid(WNOWAIT)` to observe listener exit while its PID is still reserved, signal its remaining process group, then reap the listener and remove the session directory. An active camera write can continue in its own process group. Shutdown keeps the existing time limits and retains the listener record if they expire before it can be reaped.

The QEMU project's host-side shutdown tests help check how owners acknowledge and finish teardown. The firmware change itself is covered by host process-group tests and an AArch64 cross-build. Full system and physical Wi-Fi shutdown remain pending. [QEMU shutdown tests](https://github.com/chocotan/a7c2-qemu/tree/b3ad9f3/runtime/analysis)

## Optional boot hook isolation (2026-12-03)

Both generated startup variants launch Sony's `bootin.elf` before dispatching the optional `/log/a7c2-start.sh`. An existing readable regular file is dispatched in a background shell that checks for normal boot and uses its own standard streams. Scripts that depend on later initialization can wait there without blocking `init2`. Hook output goes to `/dev/null`. A shell fixture reproduces the former boot wait, and the local stock 2.01 rootfs supplies the original script for syntax validation.

## On-camera daemon, API and fixed-bank stability hardening (2026-12-01 – 2026-12-02)

Real-2.01 AP/CP disassembly and dual-CPU Unicorn emulation (Pass 10, using a local read-only 2.01 reference never committed to Git) resolved the remaining CP/AP audit questions and fixed three concrete firmware stability bugs: (1) in `src/shutter_sound/targeted_sound.py`, `SHARE_AFTER` v2 previously tail-called only `0x34d3628` (`dmm_alloc_share`, IPC `op 0x21 option=0`), which bumps CP `share_count` but skips `0xC1EA52` (`get_address`) and returns `cp_addr = 0x0, size = 0x0` with imbalanced `open_count` (`share_count=8, open_count=1`) for all 7 shared mechanical descriptors; v3 adds 36-byte `SHARE_OPEN_HELPER` at `0x2759b78` (right after `SLICE_HELPER` inside the retired `MISSING` fatal block) to call `0x34d3628`, short-circuit on non-zero `[resp+0x18]`, and tail-call `0x34d35a8` (`dmm_open`, IPC `op 0x24`), keeping Chunk 1 (`0x275a2b0..+64`) identical to v2 and supporting stock/v1/v2 → v3 upgrades across `targeted_sound.py`, `cameraapi.py`, and `command.c` (`previous2`); dual-CPU Unicorn emulation against real 2.01 `appFw.so` + `cpapp-b.bin` DMM handlers verified valid `cp_addr`/`size` on all 8 mechanical descriptors and clean 8× `0x34d36e8` shutdown teardown (`share_count=0, open_count=0, state=0, freed_segs=1`). (2) `boot_sound.restore_priority()` and `direct.restore_priority()` now enforce power-loss-safe disarm ordering during `factory_reset`, `sound_restore`, `sound_reset`, `preview_native`, and `preview_legacy`, disarming `BOOT` (rank 0), then `SHARE_ALLOC_CALL`, `SLICE_CALL`, and CP `uploadpending` call/branch hooks `0x13550c`/`0x13554c`/`0x682ac8` (rank 1) before overwriting any lower-offset helper bytes (rank 2). (3) `dev/desktop/build_factory_reference.py` (using `targeted_sound.windows()`, `photofull.PREFIX_FILE..PREFIX_END`, and `--preserve-existing`) regenerated metadata-only `src/looks/assets/factory-layout-2.01.json` (zero Sony bytes) so one-click `factory_reset` restores every owned AP/CP region (`targeted_sound`, `boot_sound`, `candidate.VARIANT_WINDOW`, `voicelock`, `portraitlayout`, `portraitgauge`, `whitebalance`, `uploadpending`, and `photofull` prefix). Direct disassembly of real 2.01 `cpapp-b.bin` also verified that `SOLID_HEAP` (`0x03600000..0x03700000`) is disjoint from `A7_FIXED` (`0x02700000..0x02B00000`), CP `0x1083A0` runs with MMU off before `0x108070` performs full `DCISW`/`ICIALLU`/`TLBIALLIS` + `ACTLR.SMP`, and `fixedbankcode.py`/`uploadpending.py` match Sony's own register/stack/lock invariants (detailed in `HANDOFF.md`). Offline Unicorn and C-harness checks do not constitute physical camera acceptance.

Cross-auditing against `ArcaneLantern/a7cii-open-gate-test`, `YuuLuo/a7c2-service-preload`, `ma1co/Sony-PMCA-RE`, and `ma1co/fwtool.py` (Pass 9) hardened USB Senser framing, device handle lifecycle, Windows/macOS host helpers, transaction durability, and remaining `fwtool` archive parsers: `fl23/transport.py` replaces raw PMCA-RE `SonySenserDevice` (which discarded 512 bytes after every `0x8000` chunk on Windows `libusb-win32` >1 MiB transfers) with the length-delimited reader, checks short writes, waits up to 120s for `0x0336`, guards `auth.stop()` on unauthenticated channels, and marks `healthy = False` on `BaseException`; `camera_runtime/transport.py` caps consecutive empty USB reads at 16, rejects oversized initial payloads, wraps 16-bit sequence numbers, and disposes libusb handles in `get_device()` error paths and `_sony_pids()`; `fl23/usbdev.py:request_service_mode()` no longer calls `auth.stop()` on `0x0e8a` right after switching into service mode and disposes handles on multi-device errors; `usbservice.open_service()` adds macOS interface claiming, 120s wait budget, and `-4` transient re-enumeration retry; `usb_drivers.py`, `windows_pnp.py`, `exiftool.py`, `identity.py`, `trustinstall.py`, `usbrecovery.py`, `usbsettings.py`, `jobs.py`, `actions/sound_state.py`, `fl23/{core,backup}.py`, `devicejob.py`, and `fwtool/{lz77,mbr,archive/{axfs,cpio,tar}}.py` tighten timeouts, UTF-16 decoding, archive traversal/symlink checks, `0600` private-key writes, atomic backup/support exports, global `SERVICE_ATTEMPTS` restoration, and bounds/EOF/cycle validation.

Cross-auditing against `chocotan/a7c2-qemu`'s A7C II hardware and boot model (Pass 8) added targeted anti-freeze and isolation hardening across the AP resident daemon, USB/API wrappers, freestanding AArch64 workers, and boot hook: `wifi_ssh.c` now isolates itself from `/sbin/init2` via `detach_daemon()` (`setsid()`, `chdir("/")`, closing inherited FDs `3..min(RLIMIT_NOFILE, 1024)`) and cleans up `/tmp_wbshd/a7c2-ssh-boot` inside `reap_child()` whenever Dropbear/`boot.sh` exits unexpectedly (protecting Sony's `WBSHD=/tmp_wbshd/shared.XXXXXX` tmpfs pool without triggering a fork loop); `usb_command.c` uses `rt_sigaction` (syscall 134) inside its detached monitor to reset `SIGCHLD` to `SIG_DFL` and ignore `SIGPIPE` (preventing `-ECHILD` on `wait4(api)` if `appFw.so`/`im.elf` sets `SIGCHLD=SIG_IGN`/`SA_NOCLDWAIT`), restores `SIGHUP`/`SIGINT`/`SIGPIPE`/`SIGTERM` in the `api` child before `execve`, `fsync`s `a7c2.api.stdout`/`stderr` on VFAT `/tmp/jiritsu` (`/dev/nflasha6`) before publishing `a7c2.api.result`, and opens temp files with `0x88241` (`O_CLOEXEC|O_NOFOLLOW`); `command.c` calls `sync_dir_path()` on remounted mountpoints and `/usr/share/app` before `MS_REMOUNT|MS_RDONLY`, hardens `boot_id()`, `read_state()`, and `audio_config()` with `O_NOFOLLOW|O_CLOEXEC`, `S_ISREG`/size bounds, and overlong (`>511` byte) line rejection; freestanding AArch64 workers (`look_bindings.c`, `sound_probe.c`, `buffer_probe.c`, `resource_files.c`, `sound_files.c`, `names.c`, `portrait_frames.c`, `dev/ssh/temporary.c`) add `EINTR`/short-read loops for `/proc/self/mem`, `O_CLOEXEC`/`O_NOFOLLOW` flags, and bounded `getrlimit(RLIMIT_NOFILE)` FD cleanup; `startup.LOG_HOOK` short-circuits `[ -r /log/a7c2-start.sh ]` ahead of reading `/proc/udm/upm_bootmode`; `sshupdates.py` fails fast on dropped Paramiko channels and removes temp staging dirs on error; `nativebuild.compile_worker()` adds `-mno-outline-atomics`; and remaining `src/` runtime `assert`s (`fixedlayout.py`, `fixedlookscode.py`, `r5fit/gamma_admissibility.py`) are replaced with `ValueError`. All 17 freestanding AArch64 worker configs compile cleanly with `clang --target=aarch64-none-elf -ffreestanding -fno-builtin -mno-outline-atomics -Wall -Wextra -Werror`. Hardware-level CP/AP follow-ups identified from `a7c2-qemu` (4-core Cortex-A53 AArch32 CP boot cache maintenance before `SEV`, `SOLID_HEAP` upper bound vs `A7_FIXED`, CXD90057 watchdog/Data Abort null guards, `uploadpending.py` dual-frame SMP lock, and DMM `op 0x23` APO1 shutdown behavior) are tracked in `HANDOFF.md`.

`src/camera_api/wifi_ssh.c` is the only resident process launched from `/sbin/init2`. Its teardown previously blocked in an unbounded `waitpid(*child, NULL, 0)` and closed the netlink socket inside the signal handler. It now uses a non-blocking `O_CLOEXEC` self-pipe with `poll()` (zero polling or wake timers when idle), handles `SIGTERM`/`SIGINT`/`SIGHUP`, ignores `SIGPIPE`, reaps exited children promptly on `SIGCHLD`, escalates `stop_service()` from `SIGTERM` to `SIGKILL` on the child process group with bounded timeouts, and cleans up `/tmp_wbshd/a7c2-ssh-boot` on service stop/exit so `/tmp_wbshd` tmpfs is not leaked. `sshboot.py`'s `boot.sh` unlinks stale `$session/{dropbear,hostkey,password.hash,dropbear.pid,authorized_keys}` before copying (avoiding `ETXTBSY` and stale-file errors) and enforces `chmod 600` on `authorized_keys`, while `startup.py` redirects `/log/a7c2-start.sh` stdin from `</dev/null`.

`src/camera_api/command.c` detaches from Dropbear's process group via `setpgid(0, 0)` inside `protect_transaction()` so a Wi-Fi drop cannot `SIGKILL` an active `/cp` or `/usr` write transaction, calls `fixed_close()` before `restore_mounts()` so `/cp/cpapp-b.bin` has no open descriptor during read-only remount, ignores `SIGINT` alongside `SIGHUP`/`SIGTERM`/`SIGPIPE`, rejects empty or whitespace `boot_id` values, opens `.task.new` with `O_NOFOLLOW|O_CLOEXEC` and syncs `/setting` unconditionally in both `save_state()` and `undo_begin()`, checks `close()` on all writing paths, only releases the lock after `restore_mounts()` succeeds, deduplicates duplicated undo file descriptors per file in `look_undo.h`, falls back from zero `f_frsize` to `f_bsize` with 64-bit math in `space_for()`, checks `name_file()` 64-bit/pointer bounds and `publish_audio_config()` trailer space, includes `reset_sound` in `/usr` space preflight, clears `undo_rolled_back` if `restore_mounts()` fails, and uses idempotent `undo_close()` / `icons_close()` teardown. `look_undo.h:undo_replace_file()` verifies readback and checks `close()` on the staged descriptor before `rename()`, `undo_record()` uses `F_DUPFD_CLOEXEC`, `undo_abort()` retries `ftruncate()` on `EINTR`, `look_readback.h:rb_undo()` supports undo journals up to 512 KiB with `O_NOFOLLOW|O_CLOEXEC` opens, `look_icons.h` checks append capacity including alignment padding before writing into `v->after`, and `wifi_ssh.c` drains burst netlink messages in a bounded non-blocking loop, skips loopback interfaces, opens its lock with `O_NOFOLLOW|O_CLOEXEC`, and falls back to direct PID signaling in `stop_service()`. Both `fixedbank.parse()` and `fixed_look.h` validate all 14 stored Gamma curves per slot (axis, monotonicity, 18-bit range and positive endpoint metadata). `usb_command.c` clamps `RLIMIT_NOFILE` at 65536 before closing inherited descriptors, uses AArch64 `O_NOFOLLOW` (`0x8000`) on API temp files, syncs/closes stdin before fork, and passes a 32-bit `int` to `wait4`; `usbapi.py` reports exit status and `stderr` on empty or malformed USB API output while preserving `/tmp/jiritsu/a7c2.api.*`. `cameraoperations.py` preserves `NEEDS_REVIEW` + `partial_commits` if a later slot fails after an earlier slot committed, `sshupdates.py` drains Paramiko stdout/stderr concurrently with a 120s deadline, rejects non-0/1 API exit codes, and best-effort remounts partitions read-only on `apply()` failure, and `paths.write_json()` unlinks its temporary file on error.

Offline `BODYDATA.DAT` composition, updater packaging, and image tooling were also hardened: `dev/firmware/edit_ext2.py` catches silent exit-0 `debugfs` stderr errors, handles Windows `cd` errors safely, sets `0755`/`0:0` on newly created directories, and verifies post-edit `stat` size/mode/uid/gid; `imageedit.py` verifies file/directory permissions and ownership during independent ext2 readback and bounds FAT12 `total_sectors`; `firmwarelocal.py` extracts horizontal icon banks for neutral `custom_looks` builds, validates required official files and BK4 `patch_defaults()` checksums, streams exact equal-length `.sum` sizes, validates FDAT EOF bounds, `fsync`s the candidate, and reads back the embedded updater filesystem byte-for-byte; `firmwaresign.py` validates `dat.readDat()` upfront, verifies encrypted byte count, and `fsync`s output; `firmwarefactory.py` verifies complete offset-0 equality and `readFdat()`; `firmwarearchive.py` and `firmwarewbi.py` unlink partial/unverified outputs on failure; `dev/firmware/build.py` defaults `--update-version` to `VERSION` (`3.11`); `embed_updater.py`, `updaterimage.py`, `trust_image.py`, `photofull.py`, `editrecipe.py`, and `photobasis.py` enforce FAT12/SquashFS bounds, entry-type checks, positive dense Edit Gamma endpoints (matched in `full_look.h`), and explicit `ValueError` checks instead of `assert`; `camera_runtime/{compat,core,transport}.py` refresh `photofull`/`fixedbank` Gamma tables on FL23 updates, prevent negative-slice wrap in `backup_records()`, clean up `.tmp` on `save_json()` failure, and dispose retry `0x0e8a` USB handles; `requestcleanup.py` and `shutter_sound/replacement.py` preserve foreign `a7c2.api.*` and `a7c2.trust.*` temp namespaces and guard `/etc/ld.so.preload`; `checkpoint.py` enforces duplicate-entry rejection and atomic verified copies; `official.py`, `cameraapi.py`, `iconprotocol.py`, `macos_media.py`, and `resources.py` tighten path/type/mask/timeout checks; and `fwtool` (`wbi.py`, `dat.py`, `cramfs.py`, `lzpt.py`) fixes WBI EOF/zero-sector infinite loops and bounds metadata/cycles.

Dynamically compiled AArch64 native workers were also audited and hardened: `src/looks/native/names.c` and `src/vertical/native/portrait_frames.c` now use real Linux AArch64 open flags (`0x8c000` `O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC`, `0x88000` `O_NOFOLLOW|O_CLOEXEC`, `0x880c1`, `0x88002`) instead of x86 `O_DIRECT`/`O_LARGEFILE` bitmasks, `names.c` loops `read` on `/proc/mounts` and bounds `recreate_original()`, `src/looks/native/resource_files.c` checks `!value.status` (from `current()`) and validates `deletable[req.index]` before remounting `/usr` RW, `src/shutter_sound/native/sound_files.c` bounds all `scratch` reads with `EINTR` retries and checks `close_file()` before `rename()`, `dev/ssh/temporary.c` relocates its status pipe out of stdio FDs `0..2`, checks `dup3`/`closefd` errors, and retries `EINTR` on `ppoll`/`read`/`wait4`, `src/camera_api/trust_partition.c` retries `EINTR` while reading `/proc/self/mountinfo`, and `targeted_sound.py`/`sshupdates.py` accept the empty `custom.txt` written by `a7c2-api sound both reset`.

Offline firmware image tooling, cross-namespace USB safety, DCP tone export, and install-wizard scroll layouts were hardened in parallel: `fwtool/archive/{ext2,fat,squashfs}.py`, `fwtool/sony/fdat.py`, `fwtool/io/__init__.py` (`FilePart`), `updaterimage.py`, `imageedit.fat_cp()`, `firmwarespace.inspect()`, and `imagebank.py` validate superblocks, FDAT block/trailer lengths, negative/out-of-bounds `FilePart` slices, deleted ext2 directory entries (`inode == 0`), FAT12/FAT16 EOC ranges (`>= 0xff8`/`0xfff8`), cluster/directory cycles, UXD record/edit-window bounds, and truncated reads before mutating images; `devicesession.clear_stale_probe()` and `usbapi.execute_api()` guard against colliding with each other's `/tmp/jiritsu/` namespaces; `dcpexport._tone()` adds a natural-spline-verified monotone smoothing fallback for high-contrast/monochrome LUTs; `window.py`, `lookeditor.py`, and `installguide.py` enforce `SetMinimumSize` plus scroll-body geometry invalidation when custom look rows grow; `media.py` and `native_codec.py` align native audio limits to 51136 bytes and guard edge fades, gain overflow, and zero-rate/silent resamples; `iconfile.from_text()` adds macOS/Linux CJK/Latin font fallbacks and corrupt-font/empty-bbox checks; `macos_authorization.py` re-reads atomic status immediately on worker exit and switches ownership restoration to `lstat`; `screenreader.py`, `backup.py`, `recovery.py`, `devicelock.py`, and `backupstore.py` bound ZIP decompression, tolerate a corrupt recovery index, close lock FDs reliably, and clean up failed temp archives/files. These are host-compiled C, freestanding `clang --target=aarch64-none-elf` object builds, and offline Python checks; Linux netlink namespace tests, `zig`+`unicorn` native worker runs, PySide6 UI smoke runs, and physical camera cold-boot/lockup qualification remain separate.

## A7C II Custom Look regression checks (2026-12-01)

The legacy Q10 gain of −1024 can turn a valid native Gamma curve into 129 zeros. The desktop builder and the on-camera importer reject that result before publishing the slot. The adjacent gain of −1023 remains usable when it yields a positive endpoint. This was reproduced with synthetic records. The cause of the reported black preview and the cause of a whole-body lockup have not been established. [Upstream black preview report](https://github.com/QAQLeonard/a7c2-tools/issues/32)

## Offline FDAT validation (2026-12-01)

The reader checks the firmware and declared filesystem extents against the decoded input length. Signed-container readback counts bytes as it decodes and uses that count to validate the buffered header. Section seeks stay within the selected section. Regression tests use synthetic 2.01 input for the desktop build and recovery readers.

Local reference preparation returns the directory for the selected import. Reading the shared cache root directly still selects the latest published import via `current.json`.

The desktop checks the ILCE-7CM2 2.01 identity again on the decoded reference it will actually extract. Both outer DAT readers validate the complete chunk framing and CRC, including the final four-byte DEND payload. Repeated unknown metadata chunks remain supported. TAR replacement requires contiguous storage for each selected member because sparse members can occupy fewer archive bytes than their logical size.

## 3.11 custom-look migration (2026-11-24)

Fixed-look migration restores the native Gamma record load and both native Gamma calls before replacing the retired adapter code. Both legacy native-photo and full-record sources use precomputed fixed-bank curves. Release regression covers no looks, neutral slots, defaults, legacy looks, mixed types and a single selected slot crossed with factory, electronic, mechanical and both audio selections; original Gamma instructions and native record pointers are checked. These local and packaged tests do not establish physical cold-boot acceptance.


## Mean-DE00 native-first fitting (2026-11-23)

Development source now uses one mean CIEDE2000 data objective for continuous
native fitting, native/grid integer refinement and candidate scoring. It fits
Gamma/CC1/block13 before the residual grid, then jointly refines all four.
Gamma keeps the original 128-node axis, monotonicity, integer encoding and C2
expanded-table checks; curvature can change sign. Broad color samples carry
most training mass, with smaller explicit gray/primary/chart/sector anchors.
The same weak grid-output and node-magnitude penalties enter validation choice.
RGB RMSE remains a diagnostic, not the data objective.

The six bundled defaults use the new fitter. The four Fuji looks retain their
original reference targets; Ricoh Positive/Negative use owner-supplied Cobalt
Ricoh GR v3.1 ordinary XMP with the matching C2 Modular v2.1 base. Their targets
are actual Adobe RGB16 exports at exposure 0 and amount 1. Sensor triples match
the complete frozen C2 cohort directly, without interpolation. Mean DE00 below
uses the same operator and 19,909 validation rows for old/new parameters:

| Look | Previous parameters | New parameters |
| --- | ---: | ---: |
| Fujifilm Classic Negative | 2.362 | 1.274 |
| Fujifilm Classic Chrome | 2.054 | 0.960 |
| Fujifilm Nostalgic Negative | 2.429 | 1.319 |
| Fujifilm Astia | 2.828 | 1.425 |
| Ricoh Positive Film | 5.674 | 1.022 |
| Ricoh Negative Film | 4.365 | 1.003 |

For Ricoh, the reference itself changed: old parameters are scored against the
new Cobalt target, not compared with historical scores against the old +0.7 EV
reference. The new bundled Ricoh files do not embed an unrelated old DCP or claim
native Ricoh firmware equivalence. The remaining full-library entries are outside
this six-default update. Both Ricoh grid magnitudes increase against the previous
parameters while fitting their changed targets; reduced grid use is not universal.
A7Look /2, the camera ABI and firmware generator stay
unchanged. These are chart/model results, not physical-camera color acceptance.
The Windows and Apple Silicon Mac packages include the new fitter and six defaults;
the shared cloud converter and complete cloud library are separate deployments.

## Repeatable trust installation (2026-11-23)

First Trust, the installation guide and Advanced Settings expose Restore Trust
(restore the factory public key), using the existing same-body backup flow.
Completed public-key installs may be repeated; an unknown attempted write still
stops. The updater editor accepts its own installed instruction sequence, so a
repeated install of the same key produces no changed sectors. Keep the first
same-body original backup rather than replacing its reference with the repeated
installation. Card-recovery completion explicitly directs manual 2.01 flashing
after version preparation to 2.00. These follow-up checks use saved images and
packaged UI only; they do not qualify physical flashing or a cold boot.

## macOS 3.10 packaging (2026-11-16)

The Apple Silicon app uses a three-step guide: generate firmware, install the
body public key, then write selected settings before manual card flashing. It
does not put driver installation in the guide. A separate USB connection page
retains native access and volume handling. Windows keeps its four-step guide.
Both platforms distribute the same six icon-bearing native looks; the full
41-pair cloud collection remains separate. macOS bundles native debugfs/e2fsck
and their source notice, and invokes the existing image editor inside the app's
Python runtime. End users do not need Python or Homebrew for image editing.
The existing firmware signing identity is supplied separately to native CI.
Package checks do not authorize physical camera operations or establish them.

The native source snapshot must also carry `desktop-assets/ssh/dropbear`,
`password.hash` and `dropbear-LICENSE.txt`. These are camera-side Linux inputs,
not macOS executables. Packaging stops if any is missing. A real packaged
`firmware_build` with official 2.01 input and the default SSH/look/sound/portrait
options covers this path; GUI startup and synthetic image edits alone do not.
Official input and generated firmware remain in the runner's temporary area,
outside Git, the DMG and uploaded artifacts.

The 3.10 fixed-look asset also covers the live-status translator's base-style
branch at `0x23e319c`, `0x23e31b8` and `0x23e3210`. It uses the original current
setting lookup and existing compact normal/selected slot images. The native
function's frame, visibility gates, factory table and invalid-value diagnostics
are preserved. Earlier fixed-look AP files remain recognizable for settings
operations; the next firmware build installs the status correction. Native
instruction coverage is separate from physical portrait display acceptance.

## 3.10 — Shared camera API and compact transfer (2026-11-13)

Daily look/sound writes and switches share the installed a7c2-api over USB and Wi-Fi. One info response supplies capabilities and task state for a whole look batch. Daily writes no longer require historical AP/CP copies, a host baseline or manual acknowledgement of old jobs. Android resolves known terminal states automatically; a lost reply triggers a status read, never a write replay.

The compact look transport has no CRC32/SHA-256 trailer: full color is 3387 bytes, full color with artwork 4249, and legacy color with artwork 2186. A7Look /2 files and existing internal CP records are unchanged; existing internal serialization is not a new transport digest gate. Target bounds, structure and numeric ranges remain checked, followed by direct byte readback. Sound reuses bounded undo: synced temporary audio/CSV files are renamed into place, and failure restores original bytes or original absence.

USB invokes the same static API in a temporary child, without replacing the App process or adding a resident service. Firmware generation includes the API even when SSH is unchecked, without enabling SSH. Windows remains native. Checks cover host files, AArch64 child processes and simulated connections only: no camera update, APK installation, cold-load listening or physical USB bridge acceptance. New clients need the matching camera API. Version remains 3.10 with six defaults; Sony signing and WBI rules are unchanged.

Restore planning preserves the FAT creation/write time words of the native
four-byte dat2/dat3 files. Those directory entries are located from the recorded
FAT12 root, with the recorded allocation/directory layout unchanged. Every other
out-of-plan byte still stops restoration. The preserved timestamps are copied
from the current image, so their directory sector is not rewritten. Post-reload
verification uses the same narrow rule; content changes still fail. A read-only
physical rehearsal reproduced the old false rejection; successful restore and
failure paths were exercised on captured bytes in host memory only. No actual
trust restoration or flash-write/boot acceptance is claimed. Version stays3.10;
no new validation hashes, startup hooks or in-camera UI were added.


Trust restoration still stops before any partition write when bytes outside the
recorded installation sectors differ. The failure now records the first differing
byte, affected sector counts and bounded ranges. Support export can reconstruct
this report from an older failed transaction's saved PC images; it never reconnects
to the camera or includes the partition images. After reopening the app, Export
diagnostics can select an existing request.private.json. Missing local images are
reported explicitly. This improves diagnosis; it does not resolve an unknown
partition change or bypass the restore boundary. Legacy USB factory recovery
remains disabled in favor of version preparation followed by manual card recovery.
Version stays 3.10. No new validation hashes or camera writes were added.


Fix USB custom-sound Save rejecting a card-built preinstalled loader before its first
configuration exists. Initialization requires an absent CSV, no existing owned audio files
and no loaded custom-audio references. Damaged configurations and previous audio remain
protected. Only fully completed read-only preparation failures can release their pending
binding; unknown writes are never replayed. Publication order, the unselected shutter's
audio and settings remain unchanged. This is a desktop-only fix; version stays 3.10.


Normal firmware and stock-body recovery builds publish `BODYDATA.DAT` after the existing
signature verification and complete decrypted readback succeed. Successful builds remove
unpacked images, unsigned FDAT and temporary TAR files, preserving unrelated user files.
SSH baselines, host keys and build records remain in the tool's job directory; the connection
page selects the retained baseline. Failed builds retain their evidence. An original input
named `BODYDATA.DAT` is protected from output replacement before any cleanup starts.
Version remains 3.10, with no new validation hashes or camera/SD access.


[Home](../../README.md) · [简体中文](../zh-CN/development.md)

One overview for maintainers and AI agents. Read [AGENTS.md](../../AGENTS.md) first: it holds the rules that must not be broken. This page explains how the code fits together; for details, read the code it points to.

## Current state and shared knowledge

Version stays 3.10. Windows packages only the default six rows from the `/2`
paired-profile catalog. The complete 41-pair collection stays separate for Sony
cloud distribution; do not bundle it in Windows or increment the version. Keep DCP,
ordinary A7Look, artwork companion and embedded source bytes in agreement.
The native payload format remains unchanged. `looktool/dcpexport.py` reuses the
project's camera-specific DCP authoring construction and the bundled Sony
Camera ST calibration for new CUBE companions; it does not install a camera
loader or write a device. The CLI and desktop adapter return both output paths.
Windows distributes six icon-bearing, camera-ready A7Look files once in `Profiles`.
`profilepack.install_files` omits embedded RAW references, paired DCPs and duplicate
plain/icon copies from this installer; the complete source/cloud library remains intact.
The spec and ZIP builder share that selection, and built-ins resolve the external folder.
Original calibration/profile assets
retain their attribution and remain distribution assets, not new MIT source.

The ordinary generator rebuilt the current unsigned 3.10 package. Its 84
extracted candidate files were selected by an independent Linux/App VM, where
one slot-2 API write, full CP/68-title readback, target artwork pixels, normal
OFF and restart file retention passed. The updated CP also passed native
four-core initialization checks. RAM-block export/reimport does not qualify
NAND, complete AP-CP startup or physical activation after battery removal.
No camera prompt/menu was added; the installed EXE and user VM were unchanged.

## Current decision: battery removal after file updates (2026-11-09)

The owner chose to stop immediate reload work. Look writes update persistent files
only: no running CP RAM write, current-look reapplication or title/artwork cache
refresh. Successful writes remain `pending_reload`, with `reload_required:true`,
`restart_method:"battery_removal"`, `live_reload:false` and `runtime_verified:false`.
Clients explain: wait for completed I/O and a quiet access lamp, switch OFF and
wait for the lamp to go out, disconnect USB/other power, remove the battery for
at least one minute, then reinstall it and start the camera. Confirm the color,
title and artwork on the camera. The compatible task state `active` observes a
changed boot identity only; it is not proof of loaded CP data or refreshed caches.
The test-only RAM backend was removed from product command.c; its source and
results remain research evidence. The ordinary generator uses this file-only API.
Full cold loading, old WBI recovery and physical activation remain unqualified;
this change does not alter WBI, startup or the user's VM.

The ordinary firmware generator now defaults to fixed CP storage when custom
looks are enabled, using the static baseline from before the dynamic experiment.
`fixedruntime.py` is a host packaging helper, not a camera loading service.
`fixedregion.py` uses the original initialization copy, state clearing and mapper;
it preserves SOLID and all 19 original region records, adding the `A7_FIXED`
named destination view. CP virtual ranges below exclude their end address:

| Range | Capacity | Purpose |
| --- | --- | --- |
| `0x02700000–0x02880000` | 1.5 MiB | RX code |
| `0x02880000–0x02A80000` | 2 MiB | RW/XN state |
| `0x02A80000–0x02B00000` | 512 KiB | RW/XN look data |

The look root contains only `base,size`. Six entries occupy 83,456 bytes;
an 18-entry capacity fixture occupies 233,984 bytes, without adding menu slots.
RAM reservation is distinct from persistent source capacity: the current code
source holds 89,088 bytes and the data source 252,800 bytes. CP remains
18,090,880 bytes. Large RAW/image buffers still use the original DMM.

`fixedbankcode.py` connects five Gamma-table consumers, the selector, matrix,
both chroma paths and preview checker, preserving native FL2/FL3 and the existing
two-frame EVF acknowledgment. Fixed reader code occupies 860 bytes with no look
malloc. Existing API, SSH and USB-direct planning/readback use the relocated
source while retaining other slots and AP. API/SSH keep title and four-bank
artwork transactions; USB still accepts only color-only files. API publication
uses the existing base word to guard commit ordering and retains unknown results
without replaying them.

Historical diagnostic, now withdrawn from product source: the owner previously requested one API write updating persistent files and fixed RAM without
a separate reload command or three new helper functions. The uninstalled App
notification proposal is withdrawn. `API_FIXED_DIRECT_VM` is inline in cleanup:
close writers, restore mounts, overwrite the selected RAM slot/directory/mask
and read back. It requires `CAMERA_API_TEST`; its delegated FD/QMP-resolved host
addresses target a running CP QEMU, not physical AP/CP memory. One ARM64 API
slot-2 write passed while a Cortex-A9 executed the native reader and observed
new curve words. All 4 MiB, six reader addresses, base/size and other slots were
checked; two separate host-memory error fixtures retained committed/unknown
outcomes without replay. This does not qualify automatic reapplication, App
title/artwork refresh, physical PCIe/cache behavior or old RAM/WBI recovery.
Normal builds still advertise `live_reload:false`; no App listener or startup
hook is installed. The shipping candidate remains unchanged. A changed boot ID
in the old task contract observes a restart, not CP RAM readback. There is no dynamic code platform,
generation/ready field or new verification hash. Recovery for this fixed image
uses firmware reflashing, without extending old USB regional recovery. Legacy
layout code remains compatible; the prefix descriptions below concern that
older layout.

The normal generator produced an unsigned 3.10 candidate. Three static build
combinations, actual ARM64 API file fixtures, all-slot USB planning, SSH batch
compilation and title/artwork readback passed. Previously checked identical
reader/cold-initialization bytes reuse their existing evidence without reruns.
Complete CP OS/system boot, hot resume, rendered video and long-term stability
remain unqualified. The current EXE/VM and physical cameras were not changed.
`verify_static_fixed_source.py` and `verify_static_fixed_interfaces.py` require
explicit private inputs and perform offline checks only.

Subsequent isolated VM checks passed at two distinct layers. Four QEMU Cortex-A9
CPUs execute the original CP copy, clearing and region initialization, checking
all 4 MiB, 1,024 page descriptors and six slot addresses. The original Linux VM
runs one actual slot-2 API write with full CP/68-title readback, all artwork
modification ranges and eight decoded glyphs, native ext2 read-only restoration
and normal OFF/save. The actual exported CP also passes cold initialization;
restart checks retain its source, names and artwork files. Diagnostic /cp and
/usr use ext2 on RAM block devices, with explicit export/reimport between runs.
This does not qualify NAND durability, complete AP-CP OS/init2-WBI startup,
visible menus or photo/video output. C/Python artwork encodings may differ;
compare registrations, retained payloads and decoded pixels rather than changing
artwork to force encoded-file equality. Product logic and hash gates were not
changed for this run; the test instance was saved and closed normally.

Recovery now prepares the native two-byte `dat4` version as 2.00 over USB or SSH,
then leaves the card update to the user. USB no longer rewrites AP/CP through the
old factory plan or resumes old loaded/reload records. A local recovery DAT keeps
the official 2.01 body bytes, a 3.10 header and the current tool signature.
Direct Sony-signed updates require restoring original updater trust separately;
lowering the version does not restore trust. This fix has offline transaction and
frozen-EXE routing coverage, with no camera access or complete card-recovery test.

The firmware page separates the custom-look capability from its default-six
or custom-file selection. Hidden custom drafts remain editable after switching
back, but are excluded from default-pack and disabled-look build arguments.
Its editor describes unselected slots as native ST, rather than preserving a
connected camera's current data. This is a UI change with no new hash gates.

`looktool.looklabels` and `look-labels-v1.json` define the reviewed full display
names and 41 glyph choices. Keep all entries even when glyphs repeat. The default
six use NC / CC / NN / AS / RP / RN; display titles retain the full brand/look name.
`iconfile.from_text` accepts one to four characters and fits a consistent-height
glyph into the existing 26×19 mask. Four-character F400/K400 and film-stock IDs
need no protocol, frame, slot-ID or native model change.

Asset preparation and native desktop packaging refresh known names in the six
built-ins and the paired profile catalog. Color-only files remain available for
USB direct; explicit `MenuIcons` companions contain the reviewed artwork for
native API/SSH/firmware use. Presentation-only refreshes preserve paired DCP
originals, RAW descriptors and color data. Version 3.0.5 separately refits the
native coefficients and grid through the C2 Hybrid process described below.
The 41 native-look collection and the existing accepted DCP
pairs remain separate inventories.

The desktop A7Look compiler suggests the full name and glyph for a known source,
previews editable one-to-four-character text, and offers an explicit artwork
checkbox. Its CLI accepts `--menu-icon-text F400` or `--without-menu-icon`;
known names otherwise receive their reviewed glyph. Unknown custom names remain
intact and can use explicit text. Choosing color-only output is required by the
separate USB-direct path, whose artwork support remains unavailable. The icon
editor also normalizes known legacy names when saving a new copy.


Local firmware composition now applies `fixedlooks.py` to its selected slot mask.
It reuses existing native function extents to constrain bases to ST, preserve the
eight independent adjustments and use ordinary-preset page navigation. An empty
active mask retains the capability for later imports; factory restoration removes
it. Partial generations and mismatched color/menu masks are rejected. Existing
image IDs serve all four large/compact appearance families; portable artwork
generates horizontal and portrait payloads. The recorded-photo icon translator
recognizes six slot markers while retaining every other native value and validity
gate. Markers identify slots, not immutable historical look versions. Native
instruction/resource tests cover these routes; actual photo parsing, visible
camera menus, recall and playback require physical qualification. Dynamic artwork publication now uses the negotiated native API or the SSH
batch resource publisher described below; USB direct remains unsupported.

`dev/desktop/verify_fixed_looks_native.py` and `verify_fixed_icon_routes.py` accept
an explicit original AP and report fixture boundaries. They perform no camera
access. This feature adds no RX segment, registered image ID, kernel or WBI rule.

Local firmware composition applies the reviewed R5 WBI recipe to the original
C2 image: byte 3 changes from 0x32 to 0x33 (`WBI2` to `WBI3`), with every other
byte preserved. `firmwarewbi.py` compares the full final member to that source;
`firmwarelocal.py` updates its partition CRC before signing. `firmwarearchive.py`
replaces equal-length member data while retaining all original TAR headers,
padding and trailing bytes. The unsupported blank-WBI experiment is withdrawn.
Clearing an installed WBI earlier in an
update is not a substitute for invalidating the snapshot carried by the package.
`sshboot.py` dispatches the Wi-Fi event receiver in the background after the
original `bootin.elf` launch, without waiting or automatic delayed look loading.
These are packaging/startup corrections; physical cold boot and recovery remain
unqualified, and an unchanged kernel with diagnostic VM arguments is not a full
camera boot test.

The color preparation branch reads and writes `a7c2-creative-look/2` with a
lossless `edit_native` fit, its source baseline/axis, and the existing signed7
grid. `editrecipe.py` preserves all 128 RAW Gamma ordinates, the 276-byte packed
matrix and eight CC1 fields; the unmeasured native endpoint has an explicit
policy. Its binary interchange has a bounded layout and CRC/SHA checks.
`photofull.py` implements the complete native curve/matrix/chroma records and
`writer_document`, firmware composition and the fixed SSH command accept them.
The command accepts a 3423-byte versioned packet and the legacy 1324-byte packet;
the complete C codec was byte-compared with the Python compiler on ARM64.
The entire static ARM64 command also passed file-based fixture updates and
malformed-packet rejection, with complete CP byte comparisons.
The original C2 ARM32 functions passed record/ABI comparisons, including invalid
prefix fallback. These are offline checks. Additional CP prefix data depends on
the existing whole-file preload contract; its physical load and lifetime remain
unqualified. A naive RAW ordinate delta on C2's different native curve domains
is invalid; do not clip or smooth it to claim conversion. Legacy `/1` looks
remain supported. Every supplied color LUT must use the latest fitting pipeline
before inclusion in the final library; a mixed old/new preparation package is
only a compatibility fixture, not a completed refit.

The isolated mainline qualification build combines this format with embedded
menu artwork. Its recommended abbreviations are NC / CC / NN / AS / RP / RN.
Saving or removing artwork must preserve the complete `edit_native`, RAW profile
and source fields. A separate PNG is an editing input, not a required sidecar.
The final refitted library remains a separate deliverable.

The full native guard also compares the shared activation mask and every one
of the slot's fourteen Gamma pointers with its integrity-checked prefix entry.
An interrupted prefix replacement must not activate a relocated entry through
an older pointer table. Inconsistent generations fall back to the native path.

Optional embedded menu artwork now feeds the local firmware builder through
custom `.a7look` selections. `iconfile.py` validates portable PNG masks;
`menuicons.py` replaces only the length/reference fields of existing C2 ST-slot
large/compact records and appends verified F0 payloads. Old payloads, other
records and registered IDs remain intact. Native portrait banks are generated
from the edited horizontal source, retaining their ownership footer. No Sony
frame templates are distributed. The GUI saves edited looks as new files and
keeps fitting data unchanged. The native API advertises `menu_icons_protocol: 1`.
`cameraapi.py` checks that capability before submitting an artwork-bearing look;
older commands receive no partial color update. `iconprotocol.py` wraps either
1324-byte legacy or 3423-byte full-native color data in `A7ICLOOK`, with fixed
26×19 and 22×16 masks and a SHA-256 guard (2218 or 4317 bytes total). The native
command updates CP, titles and four existing horizontal/portrait image banks in
one journaled transaction. It retains old payloads, unselected records, IDs and
the portrait ownership footer. Known failures roll back and are read back;
unknown outcomes must be recovered from the recorded result without replaying.
The SSH batch publisher also plans these four exact bank paths, verifies them
and carries them into the next baseline after reload. USB direct still rejects
artwork-bearing looks before device access. `files`, bounded `readback`, `undo`
and `result` are root-only read-only diagnostics over fixed paths, not arbitrary
file or shell access. No kernel, WBI, watchdog, update key or image registration
change is required. Visible menu/viewfinder/playback, physical camera transport
and photo/color acceptance remain separate qualification steps.

The first-trust page now routes explicit USB install, post-reboot verification
and original-trust restoration through `trustinstall.py`. The host reads this
body's 25,100,288-byte updater partition, saves two original copies and replaces
the public key plus four verification libraries inside five existing compressed
fragments. File lengths, allocation and other members stay unchanged. Required
`p1chksum` sectors are written last.
Image preparation first verifies both existing boot checksum records, including
the unchanged kernel; damaged or incomplete manifests stop before device writes.
The temporary `trust_partition.c` worker only accesses the fixed `/dev/nflasha1`, with bounded preimage comparison,
fsync and byte readback; the host verifies the entire partition afterward.
Unknown writes stop. Restoration is a separate explicit transaction over freshly
read bytes using the same body's original backup, never a replay. A finished
prior worker is accounted for before its temporary files are removed; a missing
result or pending loader requires a power cycle. No automatic startup/reboot I/O.
Native file-backed installation/restoration and interruption tests passed in
QEMU. All 39 production workers also ran against an isolated loop block device
under the original C2 kernel, with exact backup/candidate comparisons and zero
writes when that device was mounted through an alias. The exact candidate
SquashFS mounted under that kernel and its four libraries passed 24 RSA cases.
These tests use diagnostic init/register
models; full updater startup, physical first installation and SD updating remain
unqualified. A changed boot ID plus readback is not full updater acceptance.
The advanced offline source form rejects missing input before creating output.

Look/sound transport choices are now two mutually exclusive checkboxes. Frozen
Windows builds prefer a valid external `Profiles/catalog.json`, then fall back to
the packaged `desktop-assets/profile-library-v1` directory; missing folders and
failed shell opens are reported. Frozen self-tests check the resolved paired files.
The recovery page exposes the existing SSH native version-file transaction as one
prepare/apply action, with a separate reload check. It changes the expected research
header version to 2.00 only; it does not restore original updater trust, original
programs or establish acceptance of an official update. The original-body candidate
generator remains an advanced offline tool. No device write occurs on page opening.

Driver completion explicitly asks for a camera battery power cycle. Windows
two-stage preparation observes normal USB return after the service session closes;
an unconfirmed exit stops with its own error rather than suggesting another driver
installation. Read-only rescue no longer infers exit from the vendored stop method,
which suppresses USB errors. Driver removal includes inactive exact-camera OEM
packages, retaining backups and unrelated/native/shared packages. Issue #64's
persistent camera-side USB state remains unresolved; host fixtures reproduce these
software defects without reproducing that physical state or writing to a camera.

The desktop navigation is Drivers, First trust, Generate firmware, Looks,
Shutter sounds, Recovery, Connection settings. The shared look and sound editors
each select USB or SSH. SSH connection fields are separate from editing.
Sound import, example generation, preview and gain/reset run on the computer;
both transports consume the same selected conversion. Two independent checkboxes
select electronic/mechanical custom sound. SSH sound changes use the fixed
camera command; SSH look batches retain one baseline-based publication including
ST resets, then advance the baseline only after reload verification. These are
offline-tested routes, not additional physical acceptance or first-trust support.

The 2026-11-05 desktop defaults all available firmware features on and removes
manual key pickers. A paired RSA-2048 application identity is generated outside
the source tree and added only to the local application distribution. The private
key remains computer-side; firmware/trust-policy files receive public material
only. GUI builds require the original official DAT container and sign automatically.
The advanced CLI can still use explicit keys or unsigned offline output.

Cloud SSH uses application-local root password authentication (`root`, default
`A7C2Tools`, port 2222). The rebuilt Dropbear reads its password verifier from its
private session directory, retaining the camera account database. Password clients
use Paramiko, keep host identity checks, and need no user-selected SSH key files.
The Wi-Fi event lifecycle is unchanged. Public-key login remains available for
existing development sessions. `dev/ssh/password-account.patch` records the patch
against the upstream Dropbear 2025.89 source.

The advanced recovery tool generates an automatically signed original-body recovery
candidate with byte-exact original update members and a 3.02 update header; it
does not invoke the withdrawn USB recovery. This does not restore updater trust
or establish physical factory restoration. The first-trust installer above uses
the same application identity and retains the offline policy generator as an
advanced tool. Both device installation and restoration still require physical
qualification; a generated policy alone is not an installation.

The 2026-11-03 candidate adds `firmwaresign.py` and `dev/firmware/sign.py`:
owner RSA-2048/SHA-256 signing, native CXD90057 k8 encryption, outer DAT CRC,
and independent fwtool plaintext readback. Both CLI and desktop local builds
accept a paired signing key; absent keys retain the unsigned output. The
private key stays on the computer and is never added to firmware.

`dev/firmware/trust_image.py` produces a C2-specific owner-key-pin overlay.
It retains original key-file hashing and RSA verification, compares all 20
digest bytes, and replaces the system trust-digest request with the selected
owner pin. This is a changed trust policy, not factory trust enrollment or an
unconditional success patch. `embed_updater.py` embeds a repacked initrd in a
copy of the acquired C2 FAT12 image, retaining original allocation, both FATs,
directory records and partition tail. These development tools do no device I/O.
Library-level VM acceptance and a signed container do not establish complete
updater boot, first device trust installation or physical SD updating.
The owner pin accepts the selected owner key only. Returning to Sony-signed
updates also requires restoring the original updater trust; changing `dat4`
alone does not do that. Physical trust restoration remains unqualified.

A diagnostic system guest also boots the original C2 updater kernel and the
owner-policy SquashFS, then runs the 24 signature cases with the stock glibc
and libraries. The guest uses emulated register mappings, an initcall blacklist
and a diagnostic init; it does not start the full SD updater or verify hardware.

`dev/firmware/verify_native.py` is the repeatable offline decoder check. It
builds a small AArch64 diagnostic and runs the original SD BufferManager,
BaseModule/RingBuffer, `execWriteFirm`, RSA and native per-block checks against
the complete candidate. The AES slot-8 service is a declared software fixture.
Output now uses the original CommonBufferManager, BaseModule and RingBuffer;
a separate read-only consumer hashes the drained bytes. Success requires an
empty output ring, a clean consumer exit, complete plaintext
size/digest, one end flag, the expected signature/crypto stages and the 272-byte
IV/signature remainder. Progress lines or an observation timeout are not
success. `--mode tamper_cipher --expect-rejection` checks rejection before any
output. Libraries, keys, generated key-slot fixture and reports stay local.
This is an offline diagnostic, not the full SD manager, hardware capacity or
first-install qualification. Linux requires the AArch64 GCC toolchain, Clang
and qemu-aarch64; Windows invokes these through the selected WSL distribution.

`dev/firmware/verify_body_loader.py` separately exercises the original body-loader
header path, native header CRC check, RVchk4PI and phase-2 callback through a
native work ring. It uses an explicit 2.01 metadata fixture and absent marker
files, rejects mount attempts, and cancels in the callback before body execution.
Bad header CRC and a 511-byte truncated header must fail before a callback.
This is a separate header diagnostic, not a running body writer or SD manager.
It accepts `--updater-root`, `--plaintext`, `--workspace` and `--qemu` as above.
The same tool separately runs original `createBodyImage` with native work-ring
input. Only its exact temporary image/directory paths are mapped into the new
workspace. Original FileHandler writes the extracted user body image there;
size and SHA-256 must match the independently selected FDAT slice. No body
library is executed or mounted, and device writers remain outside this test.

Use `verify_native.py --body-loader` with the same arguments to connect these
stages in a single full-length decode run: the original body loader receives
the decrypted header, emits its cancellable callback, and `createBodyImage`
consumes the user filesystem from that same output ring. Its file output is
restricted to the new workspace. The tool compares both the body image and the
complete plaintext, including the header/image bytes consumed by those stages.
The callback still cancels actual body execution; metadata fixtures, blocked
mounts and the software AES service remain explicit. This is not the full SD
manager, a running body library or first device trust installation.
Native diagnostics return a nonzero exit code on downstream consumer failure,
including header, extraction and output errors. If the original loader requests
removal of a failed temporary body image, the diagnostic logs the blocked
cleanup and retains that host file as failure evidence. Such output is not a
validated firmware image. Synthetic boundary fixtures and injected host short
writes/ENOSPC exercise these error paths without changing original libraries.

```sh
python dev/firmware/verify_native.py \
  --updater-root /local/original-updater \
  --policy-library /local/owner-policy/usr/lib/libsdfileinputupdaterapi.so \
  --candidate /local/candidate.RESEARCH.DAT --public-key /local/owner.public.pem \
  --plaintext /local/candidate.FDAT.UNSIGNED.bin \
  --workspace /local/new-validation --qemu /usr/bin/qemu-aarch64
```

The 2026-11-01 local-firmware/SSH candidate is developed independently from the
earlier USB installer. Its default GUI exposes local building and SSH resource
updates; `--legacy-usb` exposes the retained workflows. `firmwarelocal.py` plans
from official default data, edits copied rootfs/usr/CP images through
`imageedit.py` and `dev/firmware/edit_ext2.py`, updates native checksums, and
repackages a plaintext FDAT with an explicit research filename. Optional owner
signing follows that stage; stock-device acceptance is not claimed.

Local builds always remove only the ten screen-reader audio `.bin` files,
retain their indexes, and disable speech/setters/menu controls before adding
resources. This is independent of AF and shutter audio. Optional portrait
display builds three independent same-ID `_23` banks from the official `_32`
banks, without changing AP layout references or native gauge code. File deletion
precedes additions in the copied `/usr` image; e2fsck and independent readback
check the result. Regional voice/portrait boolean defaults are applied explicitly.

Custom looks can use the preset pack or six neutral ST slots. The fixed cloud
command/SSH selection requires custom looks, checked in both GUI and builder.
`--custom-looks --no-default-looks` selects neutral slots; `--vertical` adds portrait
resources. Pre-capture remains unavailable: the GUI shows its unfinished state,
and `--precapture` fails before creating an output directory. It is not silently
ignored or packaged as working. The research branch is not merged here.

The composer rejects a later feature changing bytes already modified by another
feature, checks final native-photo loaded extents, then generates the command's
layout checks from those final bytes. This is edited-byte conflict detection,
not a complete proof of memory ownership or physical boot. Independent feature
combinations still require physical acceptance.

The host records ext2/FAT12 capacity in `capacity.private.json`: block geometry,
free bytes and inodes before/after editing, without changing partition sizes.
Conversion, `.a7look` parsing, portrait generation and firmware composition run
on the host. The camera command uses a 1324-byte look buffer; only custom audio
allocates up to 50 KiB, released when that invocation ends. ELF/file sizes are
not measurements of camera peak RAM or tmpfs capacity.

`sshboot.py` installs a small Wi-Fi event receiver; `actions/ssh.py` adapts the
existing temporary implementation in `dev/ssh/`. `sshupdates.py` compiles from a
local `baseline/`, pins its generated host public key and publishes exact
CP/name/audio changes through OpenSSH. The host retains preimages and a journal;
unresolved attempts stop. New-boot verification checks disk files, not CP RAM or
photo output. The `updater/dat4` version action is an explicit two-step metadata
update, not an automatic downgrade or a way around signature verification.

The receiver blocks on Linux route-netlink link/address events. It starts
Dropbear only when a Wi-Fi interface is up with an IPv4 address, binds that
address, and stops/rebinds the child on Wi-Fi loss or address changes. It does
not poll, enable Wi-Fi, schedule wake timers, or use SSH keepalives. The receiver
is a small passive process started from `init2`; the SSH listener is absent
while Wi-Fi is off. This covers Wi-Fi enabled after boot, with no manual SSH
start button. Static AArch64 size is about 35 KiB. Namespace tests use real
AArch64 Dropbear, but physical radio, standby/wake and power draw remain untested.
Local firmware with SSH now includes the invocation-only `/usr/bin/a7c2-api`
command. It has no API version field or daemon. `info` reports available slots,
sound selections/operations and native-photo support; `task` reports `idle`,
`pending_reload`, `active` or `failed` as JSON. `active` means a new boot ID was
observed after a verified file update, not physical image/audio acceptance.
One small task record lives under `/setting`; interrupted writes are reported.

`look SLOT NAME` reads exactly 1324 bytes from stdin: the 1215 signed native-grid
bytes, a native-stage present byte, then 54 little-endian int16 parameters
(3 tone, three expanded 3x3 matrices, three 8-value chroma planes). Table-only
looks send zero for the stage byte and parameters. The command updates the
selected table/native parameters and the 68 on-camera title resources while
preserving other slots. Target offsets and title IDs are built into the camera
command from that firmware's layout; clients never supply program files or
offsets. A firmware may advertise fewer slots or no native-photo support.

`sound mechanical|electronic|both on|off` needs no payload. `sound ... custom`
reads a native filter-0 clip, 64-byte aligned and at most 51136 bytes. The command
preserves the unselected sound, selects an unused audio file and publishes its
CSV reference last. Both operations read back changed bytes and report
`pending_reload`; a cold reload is required before another resource update.
Only relevant mount flags are temporarily changed and restored.

Before resource writes, the camera command checks file lengths, CP segment
mapping, relevant look/photo/AP code, all sound instruction windows and required
free blocks/inodes. It shares a directory lock with the retained desktop SSH
publisher; preimage reads are inside that lock. Native-photo header or layout
conflicts fail before audio/title/CP changes. Custom audio is not published until
its CP layout is accepted. Failed/interrupted writes remain blocked for review;
these checks do not promise atomic updates under arbitrary power loss or ENOSPC.

`cameraapi.py` creates portable look payloads and calls the same command over
SSH. `dev/ssh/camera.py` exposes info/task/look/sound to other desktop tools,
accepts `.a7look` directly, and converts common audio formats locally using the
existing sound converter. Existing GUI editors and baseline-based SSH updating
remain available. Use an existing `.a7look` file; its compact wire encoding is
created in memory, with no intermediate binary file or user conversion step:

```sh
python dev/ssh/camera.py --ip CAMERA --host-public host-public.json --workspace new-operation \
  look 3 "my look.a7look"
```

Omit `--name` to keep the file's name field, or add it to override the camera
title. Phone clients can implement the same `.a7look` unpacking and invoke
`/usr/bin/a7c2-api` over SSH; the 1324-byte layout above is an internal transport
encoding, not another look file format.

This command requires the resource hooks installed by the matching local
firmware build. Arbitrary third-party firmware without those hooks is not
automatically supported. File/SSH tests are offline; physical boot, photos,
sound, standby and first trust installation remain unverified.

AWB methodology comes from
[Hearts-Ace's R5 implementation](https://github.com/Hearts-Ace/sony-a7r5-custom-firmware/blob/47f8f022628aef8de382a613ea4d11cd51d0a965/firmware/r5/src/dependencies/colour_fields.json).
`looktool/whitebalance.py` independently adapts its 97/-1 settings to C2 2.01:
two four-byte parameter loads at file offsets `0x14f74e` and `0x14f758`; original
mode routing, companion parameters and calibration properties are retained.
The optional native-instruction test uses private official inputs through
`A7C2_FIRMWARE_ROOT`. Shared images, host private keys and built firmware are
local artifacts and must never enter source packages or diagnostic exports.

Build/development tests use `E:/CodexData` on the owner's host, with TEMP/TMP and
both Zig caches redirected there. The guest needs Unix sockets; an ext4 image
stored on E can provide these without moving test data back to C/D.

Updated 2026-10-26. Re-read this section when resuming an existing chat. Multiple checkouts and packages can carry the same app version while containing different implementations; verify the branch, HEAD, uncommitted changes and package provenance before continuing. Historical test results do not establish the current state of a camera.

| Topic | Already implemented | Acceptance boundary |
| --- | --- | --- |
| Voice-guide space | New one-click jobs require `voice_cleanup`: disable and grey out the native entries, verify the loaded guards after a cold reload, then remove ten language audio BINs. Keep the index TXT files and native AF/shutter sounds. See `desktopapp/voicespace.py`, `looktool/voicelock.py` and `looktool/resourceworker.py`. | Not removal of the entire accessibility system. `AWAITING_RELOAD` alone does not prove audio deletion; inspect the actual transaction completion fields. New combined lifecycle acceptance remains pending. |
| Voice restoration | User-provided official 2.01 firmware or a suitable same-body original source; restore and verify complete resources before removing guards. See `desktopapp/screenreader.py` and `official.py`. | No original voice/firmware bundle; space may already be used by portrait resources. Do not blindly restore or repeat cleanup. |
| Native portrait banks and separate speaker controls | Independent same-ID portrait image banks; separate mechanical/electronic speaker control. | Offline evidence exists; physical acceptance of the new combination is incomplete. |
| Boot-risk admission | Native-photo file-to-virtual mapping consistency check, alongside loaded extent/BSS checks. | Synthetic regression and normal-candidate offline validation do not establish an incident's cause or boot safety. |

Use the owner's shared workspace knowledge index when available, following `AGENTS.md`. Search existing entries before implementing a feature again. Each chat should add a separate dated task entry using that index's template after material implementation, tests, diagnosis or owner decisions; record evidence, unresolved outcomes and next steps. Re-read files before editing them, preserve concurrent updates, and explicitly supersede outdated conclusions. This local knowledge must not be bundled or published. Keep durable public decisions in this guide and the changelog. Instructions and knowledge entries do not authorize camera operations, pushes or messages to other chats.

## Scope

- Integration branch: `dev` (renamed from `develop`). Release history remains on `main`.
- Camera: Sony ILCE-7CM2, firmware 2.01 only.
- Product: the 3.0 desktop app (`desktop.py`), on Windows 10/11 x64 and macOS 14+ Apple Silicon. Windows and macOS share the GUI, planners, camera writes and recovery. Only USB drivers, privilege elevation and media handling differ per host.
- Legacy command-line tools (`FL23.cmd`, `lut.py`, `recovery.py`, `shutter.py`, `vertical.py`, `a7look_*.py`, `raw_*.py`) remain for advanced use. Their backup-based workflows are separate from the desktop's backup-free direct operations.

## Repository map

| Path | Responsibility |
| --- | --- |
| `desktop.py` | Entry point: GUI, `--worker`, `--privileged-worker` (macOS), `--raw-profile-worker` (Lightroom), `--offline-self-test` |
| `src/desktopapp/` | GUI (`window.py`, `lookeditor.py`; colors and states in `theme.py`), jobs (`jobs.py`), worker dispatch (`worker.py`), one-click coordinator (`allinone.py`), dialog texts (`reloadguide.py`, `connectionguide.py`, `lookguide.py`, `completion.py`) |
| `src/desktopapp/actions/` | `catalog.py`: which actions touch the camera or need power confirmation. `look_compiler.py` and `sound.py`: adapters for offline conversion and the sound runtime |
| `src/desktopapp/platforms/` | Host-specific code: `usb_drivers.py` (Windows WinUSB via libwdi, UAC, uninstall), `windows_pnp.py`, `macos_authorization.py` (Terminal + sudo), `macos_media.py` |
| `src/looks/looktool/` | Core engines: `direct.py` (backup-free transactions), `bundle.py` (combined plan), `requestcleanup.py`, `compilelook.py` (DCP/CUBE → `.a7look`), `rawauto.py`/`rawidentity.py` (Lightroom), plus legacy checkpoint/job modules |
| `src/camera_runtime/` | USB service session (`transport.py`), FL23 planner/assets, macOS host helpers (`macos_host.py`), shared Sony-PMCA-RE under `src/fl23/vendor` |
| `src/shutter_sound/` | Sound conversion/volume, audition, persistent install; `native/` holds the AArch64 camera workers |
| `src/vertical/` | Vertical Display workers and portrait resources (**being rewritten**) |
| `src/fl23/` | Standalone legacy FL23 installer; its `native/` workers are reused by the engines |
| `plugins/A7LookAuto.lrplugin/` | Lightroom Classic auto-profile plugin |
| `calibration/` | Legacy virtual response snapshot; the current compiler uses `looktool/r5fit/data/response.json` |
| `dev/desktop/` | Packaging (`build.py`, `desktop.spec`, `prepare_assets.py`, `prepare_presets.py`, `profilepack.py`) and the desktop test suite |
| `dev/shutter_sound/`, `dev/vertical/`, `dev/usb/` | Tests, emulators and research tools |
| `dev/release/` | Historical v2.x CLI release scripts and `check_publication.py` |
| `desktop-assets/` (ignored) | Distribution-only inputs: six default looks, paired profile library, Windows/macOS helpers |
| `build/`, `dist/` (ignored) | Caches, private evidence and build outputs |

Not every retained source file is a desktop feature. The independent CLI still uses `devicejob.py`, `devicecli.py` and the legacy FL23 modules. `fl23_color.py` rebuilds and checks donor color assets; `standalone.py` and `photobuild.build()` reproduce the bundled instruction templates for offline validation. Native worker sources have one canonical location under `src/fl23/native`. An import without a local variable use may be a public re-export (`jobs` action categories, macOS media helpers) or required path initialization (`files_worker` importing `candidate`). Check those roles before deleting it.

## How a button becomes a camera write

1. **GUI** (`window.launch`). Write actions show a power/model confirmation; the request then carries `power_confirmed=True`. The UI thread never calls camera, driver or native-worker code.
2. **Job** (`jobs.new_job`). Creates `<data root>/runs/<UTC time>-<action>-<id>/` with `request.private.json` (schema `a7c2-desktop-job/1`) and `status.private.json`.
3. **Worker** (`desktop.py --worker`). A fresh child process for every job. On macOS, camera actions first re-run the same worker as root through a per-job Terminal sudo script. The worker writes `worker.log` and sets the status to `RUNNING`, then `SUCCEEDED` with `result`, or `FAILED` with `error`, `error_type` and the full traceback.
4. **Dispatch** (`worker.run`). Routes the action to an engine (see the table below). Power confirmation is recorded by the executing backend; the desktop does not measure or print a battery percentage.
5. **GUI completion** (`window.finished`). Reads the status and `result.phase`, then shows the matching dialog: cold reload, resource reload, sound notice or completion.

`SUCCEEDED` only means the worker returned. The phase says what happens next:

| Phase | Meaning |
| --- | --- |
| `AWAITING_RELOAD` / one-click `WAIT_RELOAD` | Written and fully read back; the user must cold-reload |
| `AWAITING_RESOURCE_RELOAD` / `WAIT_RESOURCE_RELOAD` | Names written, programs not yet; cold-reload, then continue |
| `LOADED` / `COMPLETE` | Verified after a new boot (`COMPLETE` also records the owner's physical check) |
| `NEEDS_REVIEW` | Stopped. Keep the evidence; never replay an unknown write |

Data root: `%LOCALAPPDATA%\A7C2Tools` on Windows, `~/Library/Application Support/A7C2Tools` on macOS. Override it with `A7C2_DESKTOP_DATA`. GUI settings are stored in `desktop.json`.

## Action catalog

| Action | Engine | Notes |
| --- | --- | --- |
| `setup_all` | `allinone.run` | One-click install/continue; calls the other actions in-process |
| `driver_scan`, `usb_prepare`, `driver_install`, `driver_uninstall`, `mac_unmount` | `platforms.usb_drivers` | Only `054C:0E8A` and `054C:0336`; existing WinUSB/libusbK/libusb0 bindings are kept |
| `connect`, `usb_stability` | `devicesession.Camera`, `usbcheck` | Read-only |
| `direct_factory_reset` / `direct_verify` | `looktool.direct` | User-provided recovery source; one primary button starts and finishes recovery |
| `direct_fl23_enable`, `direct_fl23_disable` | `looktool.direct` | |
| `direct_looks_import` (→ `direct_resume_looks`) | `lookbatch` + `looktool.direct` (`install_all`) | `operations`: `slot`, `action=write/restore`, `path`, optional `name` |
| `vertical_enable`, `vertical_disable` | `looktool.direct` (persistent) | Being rewritten |
| `sound_on`, `sound_off` | `looktool.direct` (`sound_enable/disable`) | |
| `sound_mechanical_on`, `sound_mechanical_off` | `looktool.direct` (`sound_mechanical_enable/disable`) | Native speaker segments; preserve the electronic switch and shutter settings |
| `sound_import`, `sound_volume` | `actions.sound` → `shutter_sound.sound_cli` | Computer only, no camera access |
| `sound_audition`, `sound_install`, `sound_verify`, `sound_restore_sound` | `actions.sound` | Camera actions |
| `compile_look` | `actions.look_compiler` → `looktool.compilelook` | Offline |
| `plugin_install` | `desktopapp.plugins` | Optional Lightroom plugin; bundles ExifTool |
| `restore`, `restore_auto`, `restore_verify` | `checkpointjob.Rollback` | Optional restoration from a selected or discovered complete backup |
| `backup_current` | `desktopapp.backup` | Optional read-only current project checkpoint; voice resources can be saved in a separate ZIP |

A replacement frontend only needs `jobs.new_job(action, arguments)` plus `jobs.worker_command(...)`, and must interpret phases as above. Keep the argument names used by `Window.common()` and the catalog.

## Core flows

**Direct transaction** (`looktool/direct.py`, `DirectJob`):
1. `plan()` is pure. It turns the camera's current bytes into target bytes and wanted settings, and changes only the regions each mode declares. `bundle.plan()` stacks several modes (FL23, looks, ST resets, sound, vertical) into one plan.
2. `run_direct()` order: capture current state → plan → save `PLANNED` → native preflight → names first, then program windows → full program readback → name resources → settings → WBI → `AWAITING_RELOAD`. Every step is journaled in `direct.private.json`.
3. If the read-only remount returns EBUSY after names are written, the job stops at `AWAITING_RESOURCE_RELOAD`. Programs are written in a fresh transaction after a verified new boot.
4. `verify_direct()` re-plans from current bytes and must find nothing left to change. It then checks RAM and saved settings, requires a changed `boot_id` (proof of a cold reload), and checks that loaded program spans match the disk. Factory reset also requires `/usr` to be mounted read-only.

**One-click install** (`allinone.py`, state in `setup.private.json`):
`READY → DRIVERS → PREPARED → INSTALLING → WAIT_RELOAD → (verify) → FINALIZING → COMPLETE`, with a `WAIT_RESOURCE_RELOAD` branch.
- `FINALIZING` adopts sound, installs the plugin and RAW mapping, and checks the persisted Vertical Display.
- After a failure, a child that failed before any write gets a fresh `install-retry-*` plan. Unknown results stop with their evidence intact.

**Factory restore:** Use the version-preparation and manual card flow above. The old USB factory reset/resume and factory verification entry points are blocked before camera access; their code and diagnostic records remain historical evidence.

**Optional current backup:** the recovery page can create an existing-format `checkpoint.private.zip` containing current AP/CP programs, live/saved settings and the 68 name resources. Its provenance is `current-project-backup`: it can be selected for rollback but is excluded from automatic earliest-original discovery. The optional `voice-resources.private.zip` contains the twenty captured voice-guide files; it supplies voice data when a selected rollback needs to remove the voice disable guard. Installation does not require a backup; factory recovery requires an explicit official/original source. Official voice resources can instead be prepared locally from the user's own 2.01 update with `desktopapp.screenreader`; the application does not bundle them. Voice restoration uses 1 MiB chunks into fixed staging names, checks the complete file digest and atomically publishes each file before removing the disable guard.

**Voice space:** `voicelock.py` changes four existing instruction windows (20 bytes total): the native support leaf and three ordinary setting writers. Five native menu records also change thirteen mode flags each from 1 to 2 (130 data bytes): the original nonzero visibility check still passes, but the exactly-1 selectability check fails. The native setting and trigger are saved OFF. New one-click installs always call `voice_cleanup` before other feature writes. It first installs this disable plan and requests a cold reload; only a later request whose loaded guards match may delete the ten language audio BINs. Index files stay. `resource_files.c` admits only its compiled fixed paths and sizes/digests from the fresh inventory, remounts `/usr` read-only after each operation and publishes a restored file only after its full hash matches. Native emulation uses a synthetic filesystem and does not prove filesystem behavior under physical power loss or camera boot safety. Factory reset selects mechanical shutter, disables silent mode, restores the original sound path and requires the reload check before private sound-file cleanup and completion. AF audio settings are preserved. Original resources need not be root-owned; require a regular file with one link and the bound size/digest. Resource and staging opens use AArch64 NOFOLLOW/CLOEXEC, and directory synchronization uses AArch64 O_DIRECTORY (0x4000), never O_DIRECT (0x10000).

**USB service entry** (`camera_runtime/transport.Session`):
1. Check the normal USB product string.
2. Authenticate.
3. Wait for `0336`.
4. Authenticate again.
5. Bind the body by property `00e70003` (hex-text serial digest).

If `0336` never appears and the camera returns to `0E8A`, the session cools down for 30 s and retries, up to 3 attempts. Nothing is sent to the camera after an authentication that never reached `0336`.

Windows `usb_prepare` obtains elevation and prepares its installer before service authentication. PnP arrival can trigger setup without a usable libusb binding; driver installation gets a separate subsequent interface wait budget. Service appearance waits at most 120 seconds. The ordinary `connect` action retains the existing bindings. JSON publication retries host PermissionError only; device execution is never replayed. Unpublished host journals are included in filtered diagnostics rather than treated as proof of an unwritten operation. The four Issue #44 AP session fields are reported as telemetry only when their 4-byte shape and attributes match; expected target writes still take precedence.

**Sound** (`src/shutter_sound/`): `media.py`/`native_codec.py` convert audio on the computer. `sound_cli.py` drives the workflow for both the desktop and `shutter.py`. `candidate.py`/`boot_sound.py`/`files_worker.py` build the fixed native changes. Audition and confirmation records are optional and never gate saving.

The desktop's unified custom Save carries `sound_target=mechanical/electronic/both` to `targeted_sound.py`; independent on/off actions retain the other switch. Its sparse native reader is confined to existing reader instructions and kinds1..3. Mechanical uses kind1 plus a silent kind2 segment, while electronic uses kind3. A merged private CSV retains the other side's rows. Full loaded filenames from `sound_probe.c` protect files still in use; no inactive slot means stop and cold-reload first. Legacy migration disarms the offset-based call before publishing multi-row configuration; files and full readback precede the new call. Factory inverse digests include these windows. This implementation is an offline-tested candidate; physical sound/timing/boot acceptance remains pending.

**Native portrait candidate:** `desktopapp.vertical_native` first retires legacy portrait edits through the existing inverse and asks for a cold reload. `verticaltool.nativeportrait` then builds independent `_23` image banks at the original IDs, using current body images and the existing drawn portrait shapes; it leaves `_32` horizontal banks and AP drawing code original. `resourceworker` admits only the three fixed bank paths and checks loaded original AP windows before copying; its native worker also requires the runtime display switch OFF for mutations. `verticalpersist.Stage` recognizes complete or partial managed files for disabling/restoration. Factory recovery releases these files before restoring voice audio, so the reclaimed voice space is available again. One-click setup pauses before its program/LUT phase if legacy migration needs a cold reload. This is an offline-tested candidate; it has not been physically accepted.

**Previous fitting pipeline (2026-11-22):** `compilelook.py` evaluates DCP/CUBE targets and `compilehybrid.py` calls `looktool/r5fit`. That adapter followed the author-supplied 2026-11-22 portable source and November 18 nonlinear response: 12 starts / 2000 evaluations, 8 adaptive rounds, 3 integer sweeps, target-polish parameter 2, up to 5 target-grid rounds and 3 frozen-Gamma stacked rounds. These are formal configuration values; their effect follows the original implementation. Old deburring is disabled by default. C2 builders, source splits and Gamma admissibility projection remain. No upstream digest gate is introduced. See [LUT formats](lut-formats.md).

Operator coefficients match the supplied November 18 JSON. Latent inference, integer refinement, target-grid and principal native optimization functions were compared with the portable source. On the existing 2899-point C2 development probes, floating RGB8 train/validation/historical-test RMSE changes from 0.714/1.007/1.624 for old Hybrid to 0.551/0.593/0.623. This is not a fresh C2 calibration, independent scene test or physical camera qualification. The shared cloud converter and current Windows runtime are updated; older distribution archives have not been rebuilt.

## Build and test

Use native 64-bit Python 3.11.

```text
python -m pip install --no-build-isolation -r desktop-requirements.txt pyinstaller==6.16.0 pytest==8.3.5
python -m pytest dev/desktop dev/shutter_sound/tests dev/vertical -q
python desktop.py
```

The root `conftest.py` blocks physical USB enumeration in every test. Other suites: `python -m unittest discover -s src/looks/tests`, `src/fl23/tests`, `src/camera_runtime/tests`, `dev/usb/tests`. Private fixtures (`A7C2_RESEARCH_FIXTURES`) are optional; without them those tests skip.

**Packaging:**
1. Prepare the ignored distribution assets: `python dev/desktop/prepare_assets.py`. Use `--preset-archive <zip>` to import the six defaults and the paired library from an exported pack or a Windows build; use `--export-presets <zip>` to create such a pack.
2. Build: `python dev/desktop/build.py`.

Outputs:
- **Windows:** `dist/A7C2Tools-Windows-x64.zip`. It contains `A7C2Tools.exe`, `_internal/`, `Profiles/` (paired library), both READMEs and `LICENSE`.
- **macOS (Apple Silicon only):** `dist/A7C2Tools-macOS-arm64.dmg`. The paired library lives inside the app (`desktop-assets/profile-library-v1`).
- `profilepack.py` refuses to package unless all 11 Fujifilm and 4 Ricoh color pairs are present. Monochrome pairs are allowed only if they meet the independent error limits (MAE ≤3/255, P95 ≤12/255).

CI: `.github/workflows/desktop-preview.yml` builds on native Windows and `macos-15` runners and uploads artifacts without publishing a Release. Updating `dev/desktop/native-build-request.json` triggers an Apple Silicon build. Keystone/Unicorn build from source on ARM64 (Xcode CLT, CMake 3.31.6); Zig is 0.13.0.

Packages have no Developer ID signature. Offline tests, packaged self-tests and byte readback do not prove camera boot safety, colors or sound. Physical acceptance is recorded separately in the [changelog](changelog.md).

## Documentation policy

Keep the documentation small:

| File | Audience |
| --- | --- |
| `README.md` / `README.zh-CN.md` | Users: download, step-by-step guide, troubleshooting |
| `docs/*/lut-formats.md` | Users: supported LUT/DCP inputs |
| `docs/*/changelog.md` | Everyone: version history and test records |
| `docs/*/notices.md` | Everyone: sources and licenses |
| `docs/*/development.md` | Maintainers and AI: this page |
| `AGENTS.md` | AI: rules that must not be broken |

Every English page has a Simplified Chinese counterpart at the same path; keep them in sync. Don't add per-feature guides or research notes. Read the code, and record decisions in the changelog or commit messages instead. Historical documents remain in git history.

## Source and packaging inputs

The cloud mark and Windows ICO are tracked in `src/desktopapp/assets`; the README artwork is in `docs/assets`. Keep version 3.10. Full profile libraries stay outside Git. A 3.10 source build also needs the separately supplied C2 `src/looks/looktool/r5fit/data/context.npz`, `inputs.npz` and `src/looks/assets/cube-dcp-base.dcp` at those exact paths, plus the default-six/pair build assets. These are build inputs, not a firmware image or a hash whitelist. The v3.0.3 asset archive does not supply the new Hybrid inputs; use the matching 3.10 build assets.
