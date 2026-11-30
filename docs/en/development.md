# Development guide

## November 30 pre-capture source checkpoint

The pre-capture feature branch now includes the current native MR/controller and fixed-layout sources, AP/CP integration, menu and parameter adapters, resource ownership code, and their existing audit/build/verification tools. Required original firmware and device-specific inputs remain external; this source synchronization does not distribute a firmware image or install anything on a camera.

The physical failure is qualified at `0xB0C780: STR R0,[R5,R1]`, with `R5=0` and `DFAR=0x5A40`. Before the recorded fault context, sampling observed the shared parent become NULL while the source counters remained nonzero. A normal end also clears the parent, so the causative upstream store and its ordering against Frame construction are not established. Parent-object references and S2 references are different counters. Original M5 callback registration and reset-footprint comparisons narrow the next audit; they do not establish the physical schedule. Independent VM-only guards cover two NULL writes but are not part of this production-source patch or a camera-installable fix. Complete construction, RAW/ISP, saving and final resource return remain separate validation boundaries.

November18 OFF alignment: after the CP stop/completion and disabled snapshot, the AP control transitions to OFF, matching the original alpha1 II4173 return boundary. RAW/END lifetime evidence remains separate. One focused compiled-code sequence and one owner manual ON/OFF cycle passed on the retained AP core with an8-byte RAM update. Native CP idle/cancel/queue paths were unchanged. The manual-test RAM update is process-local; photos and full reference return remain unaccepted.


November18 unpublished pre-capture fix: native model9 permissions now include the
three controls and25 options. The switch model uses the existing boolean
provider through its ELF relative relocation addend; original inhibition
callbacks and shooting conditions stay intact. The CP lifetime ledger now uses
the existing native Frame metadata critical section0x36 instead of a try-lock
that turned normal contention into permanent fault1. Native drop/reply remain
outside that section; unrelated resource kinds skip the observer. No new
thread, state allocation or AP initialization hook was added. One original-DMM
lifecycle check passed. Targeted USB AP/CP file updates and full readback
passed; the owner confirmed normal cold boot and native-menu ON, and live
control readback confirmed ON with the binding still armed. Manual OFF return,
rolling RAW and photo acceptance are separate pending steps. No release/EXE
was replaced.

November 17: the approved pre-capture relay placement is now ordinary text
0x00C2F600..0x00C2F800, inside explicitly retired look-wrapper padding.
The existing dispatcher and forwarders are retained; all39 native branch
sites target this text island. The BOOT RWX proposal is superseded and the
build adds no BOOT permission row. One S1 ingress round trip and the other38
instruction routes passed with the BOOT page non-executable. The S1 service
boundary was an actor; other routes stop at their fixed handler entries.
These checks do not establish live RAM publication, physical boot or capture.

All four direct native kind4 RAW descriptor callers now share the reserved sensor-profile forwarder.
Only each captured software-owned Frame uses the ordinary native query; the S1
entry and other profile callers remain unchanged. This adds296 bytes of fixed
code and no state, thread or allocation. The packaged calls with Frame in R4/R10/R5 passed.
An isolated native producer now computes a nonzero RAW area from actual native
geometry and the original Liro formatter preserves that area. IPC/type-envelope
inputs remain interfaces; thumbnail, encoding, native photo writing and whole
capture completion remain unaccepted.

November 13 sensor-profile follow-up: classification alone still selected
unsupported IMX710 A001/A201 profiles through the original class-index mapping.
The resident C2 adapter now keeps prequeue classification while using the
original ordinary sensor-profile calculation for software-owned type2/marker2
Frames with a zero physical capability byte. Hardware-capable and unowned
Frames retain their original class input. One extra four-byte call and a
12-byte BOOT forwarder add160 bytes of code, no state or allocation.
The original full368-byte descriptor and24-byte cache producers run for two
native field950 values, plus the first-frame suffix; these are parameter
contracts, not pixel or boot acceptance. The first-frame seed logs native
synchronous-mode0 versus calculatedA000; retain that warning pending real
initialization. Full Liro-to-MPR RAW layout and whole two-output area sharing/
release deduplication are code checked with explicit metadata/DMM interfaces.
No original ISP, encoder or photo writer success is asserted.

The C2 pre-capture entry now extends its original classification predicate
using the Frame-owned enable snapshot, native type2 and marker2. IMX710's
original capability pair stays zero and its mode table is unchanged. The
original mode/kind checks and class store then select the existing dedicated
prequeue descriptor. Alpha1 II remains the queue/ownership/display reference;
the retired three-window JPEG adapter stays absent. The added four-byte site
branches through a register/flags-preserving resident adapter, with no new
state, allocator, thread or notification protocol.

The focused code/interface composition now executes the original C2 imager
query and Frame copy, captured-enable/header binding, SDK type production,
classification, queue selection and the same Frame's downstream return for
two cycles. Register/LR/SP/NZCV preservation and ordinary non-admission pass.
Control/mode/context and completed sensor data remain interface inputs;
complete native sensor ingress, valid full ISP/MPR payloads, original encoding,
photo writing, physical startup/video/stability remain unaccepted. No Frame
capability byte or final category is injected by the implementation or main
contract. Existing unsigned research candidates are not physical acceptance.

November 5 MR composition supersedes the older "not controller-linked" statements below only for build/link reachability. `cp_native_mr_runtime.c` and four existing MR sources are now in the real controller source list, with eight explicit MR exports and60 bytes of controller-owned state. The runtime uses C2's original frozen-job serializer/member invoke; the ready callback queues the clear, and only clear replies from a copied cache. Forced input retains its native byte value; old16-byte requests never read byte16. Parameter application preserves the native conditional activity reads and `Capturing || !Precapturing` pending reset. Enable snapshots and live first-result inputs still require qualified native producers. Offline native comparisons and existing V4/flight regressions pass. Queue OS/event/terminal transport are actors; explicit export calls and memcpy companions do not install native windows. Native request, producer, copy/clear, latch and wait-loop hooks remain incomplete; AP20-byte transmission and full pre-capture are not accepted. ABI4 and the fixed ingress capacity remain unchanged.

MR registration continuation: `pc_mr_wait_register` and its C2 activity adapter match 432 complete original935b0e cases, including synchronous callbacks and reentry before forced/age reset. No existing native completion slot is borrowed. The original donor input-producer suffixes pass 324 first-input and 18 second-input cases with the real state getter: both require the native guard and a registered MR callback. These source results do not establish complete parameter application or C2 producer/readiness binding; the controller remains unwired.

October 31 MR continuation: the original request-ID latch now matches 11664 original-instruction cases. C2's AP caller already publishes forced input, but its original 16-byte request omits it. The compiled 20-byte packet projection matches 72 original donor cases, including forced MR-off fields. Both components remain unwired; serialization, transport and CP coordination are not qualified. A diagnostic output sharing offset7EA is a different object from the actual wait input and must not be used to infer its producer. No SDK headers or symbols are available; native field provenance work continues from firmware.

October 31 MR follow-up: ported the original90a314/93a420 identifier-readiness comparison with1920 original-instruction cases, preserving the FFFF sentinel, low byte and cyclic interval semantics. The90c6ae request latch and native C2 inputs/call sites remain unwired. Neither this component nor the wait component is in the current controller source list; complete MR cancellation is unfinished.

October 30 remaining alignment: ready callbacks in the merged menu worker and legacy availability source now retain original native prohibitions before adding the controller-phase restriction. `audit_native_menu_conditions.py` binds and executes both original selectors (81 C2 and 82 A1 cases), checking the complete 15/16 reverse-dependency lists. Fourteen shared sources have identical ordered actions by value name; drive-mode differences were enum order only. C2's HDR restriction remains; the A1 barcode/prohibit-shooting models are absent from C2's named model. The nine-source ARM AP module rebuilds, and real host loading passes 48 OFF/ON original-provider combinations alongside native reception and RAW/Finished/bulk observations. No camera operation occurred.

The MR wait decision is ported in `cp_native_mr_wait.c`. 6912 cases compare the complete original A1 helper with the compiled decision and C2 native-activity adapter, preserving callback-before-clear order, the original counter deadline, 16-bit wrap and conditional getter order. 486 original construct/resume/end trajectories qualify the activity mapping for those paths. Readiness values, the two pending-byte arguments and complete native reason2 scheduling remain unbound. This component is not in the controller source list; unit equivalence does not establish MR wiring. Existing CP ABI4 is unchanged, and continuous original-pixel/file/final-reference validation remains incomplete.

October 30 MR source follow-up: `audit_native_mr_cancel.py` verifies twelve original AP constructor/run/sender prefixes, three common-field cases across both cameras and 21 donor mode/deferred branches. A true forced input produces MR status0 and forced1; local index4 is not a packet status. The donor's deferred decision tests mode1/1A independently of the forced byte. Constructor-argument triggers, the pre-capture intersection and reason2 delivery remain unqualified. Production paths are unchanged.

October 30 native end-branch source review: added `audit_native_end_preclean.py` and `audit_native_scan_request.py`. 192 cases execute both original preclean branches and real DisableBBOut byte stores; two original state-table routes establish 3049 -> 88 -> kind10. Further original slices trace `model::sequence_flicker_scan::run()` through its request/wrapper/3033 packet preparation, and CP3033 -> event20 -> command3049 selection. Twelve CP decode cases and three AP packet-prefix cases pass. Platform queries, copy, transport, admission and continuous execution remain boundaries. Kind10 has a flicker-scan source; its necessity for pre-capture is unproven. Do not classify every donor difference as a pre-capture gap or substitute an early snapshot for the post-cleanup kind read without qualification. ABI4 and production capture logic are unchanged.

October 30 alignment-scope correction: the legacy file/final-reference observer is our validation tooling, not a demonstrated alpha1 II firmware step. Its absent call sites do not prove missing native release behavior and do not require reconnecting it. Implementation changes must follow alpha1 II original, C2 original and current-patch behavior comparisons: calls, parameters, ordering, side effects and ownership. Retain C2's original queue/processing/write/release paths; do not add a new completion gate solely to satisfy an observer report.

October 30 upstream QEMU review: the public `chocotan/a7c2-qemu` main at `840bc146abf3b16019d17d735e3fda380c5f4c16` implements software CMOS/optical pixels but still reports no original-firmware JPG/MP4. `verify_qemu_upstream.py` records the checked-out revision and selected real host tests; the reproduced nonoverlapping batches pass 77 cases with one original-asset check skipped. GCC's sanitizer build raised an upstream JPEG `-Wclobbered` error; Clang14 passed the affected 22 cases without weakening strict/sanitizer flags. `audit_precapture_flow.py` inventories 19 source/build stages. Standalone symbol absence is not reachability proof; current merged AP sources also have no calls to the legacy final-reference join functions. Control F000, file Finished and final pixel return remain separate. No system-QEMU or physical pre-capture qualification follows from these host results.

October 30 menu-source audit: `audit_native_menu_cache.py` resolves C2 restriction descriptors and exclusion accessor methods from ELF relocations, then executes original writers, menu consumers and producer input slices. All 185 offline cases pass without changing unselected cache bytes. Upstream exclusion rules, container lookup, lock/notification services and donor rule equivalence remain unqualified. This audit does not change camera code or prove display corruption fixed. Keep native restrictions separate from module readiness, and name-array indexes separate from runtime menu-property IDs.

October 29 asynchronous notification wiring: MainCap start/end now run after C2's native recording transition in the original frozen-job queue/invoke path. Mode completion snapshots count-notification eligibility before cleanup and evaluates PreCap-end eligibility afterward, then rejoins the original cleanup. The candidate uses callback ABI3 and eleven existing windows (280 bytes). Native lifecycle and donor comparisons pass, including composed paired logs; first/next sequence wiring, AP admission/receiving and all physical pre-capture acceptance remain open.1007 is continuous-count metadata, never a card-write receipt.

October 29 cache/notification audit: the candidate adds the native enable-controlled cache-ID exception without changing either ID, and corrects an unrelated EndCapture debug-wait call so control enable cannot activate it. The candidate now has nine upgrade windows (242 bytes). Source comparison also found missing first/next sequence selection, a PreCap stage and separate normal/PreCap end decisions. Standalone components pass original-code comparisons but remain outside the loadable controller until auxiliary inputs, special waits and callback ownership are bound. No physical fault fix is claimed.

October 29 duration alignment supersedes the debug-source lease: normal duration and the existing native debug override now configure C2's original queue through its original asynchronous callback. F0–F3 are preserved, including on OFF and later reconfiguration. A version2 controller prefix is published only after binding succeeds. The eight-window, 188-byte candidate passes donor-policy, original fallback, busy/no-op and paired-log checks. It remains uninstalled; menu admission, end-to-end capture and physical display recovery are not yet verified.

October 29 offline native alignment: replaced the generation-based frame gate with parameter-ID and Frame-owned enable metadata, supplied both missing initialization guards, and rejoined C2's original type profile/debug tail. Native image references and the final member delegate remain authoritative. The six-window, 106-byte typed dispatch candidate passes native composition, lifecycle and two-address RX checks. It is not installed; display corruption and end-to-end pre-capture remain unresolved.

October 29 unified diagnostics: an independently allocated 32 KiB CP trace now keeps 512 immutable events and 16 Frame identities. The existing native S1 registration/reply path returns full 4 KiB batches without changing the fixed bootstrap. One AP DSO records native parameter/queue state, phase5/RAW-path callbacks, END, original Frame DropReference and resource acknowledgements alongside reused RawInfo/MPR Finished observations. AP observations persist independently when the CP sender is blocked. Targeted ARM/native-wrapper and host concurrency tests pass; the full 4 KiB native reply and CP/AP callback readiness now pass on one body in default OFF, without a sensor exposure. Trace capacity is unrelated to RAW buffer capacity. Display corruption and genuine pre-capture/save/final-reference acceptance remain unresolved.

October 29 physical comparison: the configuration lease keeps the native queue at time/100 ms, but half-press display corruption still occurs. All 60 recorded events survived; visible queue count/state remain zero. This corrects a configuration conflict, not the crash. A diagnostic candidate samples the original parameter cache and reuses phase5 descriptor callbacks to record the first two Frame identities/classifications before forwarding originals once. It changes no image references or pixels. Targeted execution tests pass; sensor capture, saved files and final references remain unverified.

[Home](../../README.md) · [简体中文](../zh-CN/development.md)

One overview for maintainers and AI agents. Read [AGENTS.md](../../AGENTS.md) first: it holds the rules that must not be broken. This page explains how the code fits together; for details, read the code it points to.

October 28 control candidate: the native frame/reference, cancellation and arbitration gateways are now composed into eight CP windows totaling 252 bytes; AP firmware and the fixed module bootstrap stay unchanged. The independent directory core (7684 bytes), controller (12652 bytes) and asynchronous native-menu companion are prepared as one default-OFF runtime load. Alpha1 II supplies only missing arbitration decisions; original C2 queues, reference notifications, processing and writing remain authoritative. The original existing-request notification bypasses table mutation/arbitration and is preserved with its fourth argument. Targeted native-instruction checks, five host-menu cases, a 2561-reply combined host job and real zero-write preflight passed. Two current-body backups and an exact inverse exist. Installation requires specific confirmation; the candidate has not been installed. First-body pre-capture, SD image contents, format-dependent buffer capacity and final pixel-reference return remain unverified. Collection reports control completion only. V5 half-press corruption remains an unresolved historical failure.

Physical correction, October 28: the independent native-controller candidate loaded successfully but its first half-press trial reproduced burst-like flicker, display corruption and a crash. It is retired and must not reload. The owner battery-restarted and reports normal viewfinder; read-only recovery finds pre-capture still ON in both saved and runtime settings. Runtime modules are absent after restart; persistent CP gateways remain installed. Cause is unresolved. Native alpha1 II/C2 decision differences are being traced through producers and consumers; offline load/ABI checks did not validate the full capture path.

Diagnostic update, October 29: optional first-event CP recording and fsynced AP flight logs cover S1 before/after native handling, capture send/receive, queue state and control completion. File status records replace extra query jobs. Host interrupted-sender and ARM native-accessor checks pass; physical short-press diagnosis is still pending. Manager initialization errors now reach the SDK receipt. A real recovery issue was fixed using the original AP switch setter: backup-service OFF alone had left the application getter ON. The capture-corruption cause remains unresolved.

October 29 diagnostic correction: the first physical short press still corrupted the display. Its file survived reboot, but pre-enable cancellation/empty-arbitration noise exhausted the CP event prefix before the critical half-press. Recording now arms only after an accepted enable, coalesces repeated states and preserves live queue samples. PCLOG002 records each diagnostic read intent and sender return; missing returns in older files do not establish a hung call. Actual incident-noise replay and interrupted-sender checks pass. These are recorder fixes; the camera-corruption cause remains unresolved.

October 29 configuration fix candidate: physical half-press telemetry shows the original C2 queue changing from time/100 ms to count/zero while capture remains enabled. Original instruction execution reproduces that overwrite: C2 reconfigures from its existing policy/limit source, whereas alpha1 II normally consumes the duration argument. The dynamic controller now leases the C2 configuration inputs in the native owner task, calls the original configure function and restores the inputs on OFF. Later original reconfiguration retains100 ms in the targeted tests. No firmware write is involved; whether this fixes the observed display corruption still requires a physical comparison.

## Scope

- Camera: Sony ILCE-7CM2, firmware 2.01 only.
- Product: the 3.0 desktop app (`desktop.py`), on Windows 10/11 x64 and macOS 14+ Apple Silicon. Windows and macOS share the GUI, planners, camera writes and recovery. Only USB drivers, privilege elevation and media handling differ per host.
- Legacy command-line tools (`FL23.cmd`, `lut.py`, `recovery.py`, `shutter.py`, `vertical.py`, `a7look_*.py`, `raw_*.py`) remain for advanced use. Their backup-based workflows are separate from the desktop's backup-free direct operations.

## Repository map

October 28 update: one resident AP manager now loads synchronous CP jobs, unloads them after return, and retains actual AP callback modules. A physical combined core/Frame batch completed with all uploaded bytes read back and the pure job unloaded; one ordinary RAW also matched its six AP area keys, output file and original Finished notification. Final CP resource identity/return is still unresolved. The next candidate observes the original phase16 CP-to-Liro notification instead of the earlier phase5 table, matches the native request/reply echo field, and reads the AP observer from memory through the shared manager result. Its targeted ARM/host checks pass; this candidate is awaiting a cold boot and physical loading. Keep original native queue/Frame/MBF processing authoritative, and retain callback code until the boot ends.

Current physical checkpoint (supersedes the older checkpoints below): the single-window CP ingress is installed; the independent 5468-byte RX core, native cross-core dispatch, two resource frees and AP report closure passed on one body, followed by owner-confirmed ordinary photo/playback. `native_passive_capture_binding.c` now separately binds the installed AP bridge and original MPR Finished slot. It forwards originals once, retains NODELETE state after detach and never sends CP capture controls. `build_native_passive_capture.py` qualifies the source call/PLT/GOT and symbol owners; `verify_passive_capture_binding.py` exercises explicit host AP/MPR fixtures. Physical attachment and one ordinary RAW identity/file/Finished match passed; original callbacks were restored. Four-byte RawInfo alignment is supported. `support/passive_receipt.py` keeps file acknowledgements distinct from CP final-reference completion.

Pre-capture is an isolated research branch under `dev/precapture/`, not a desktop feature. `native_ap_binding.c` owns retained workers and original-call observation; `native_trace.c` associates RAW keys, file receipts and CP serials, and consumes only fully acknowledged records. `native_pipeline_driver.c` publishes STARTING before enable and retains OFF/settings events in DRAINING until a qualified terminal observation. The V5 CP image is built by `build_cp_integration_candidate.py`; use its matching runtime ELF, inverse and manifest. Native boot tests must inspect privileged-write permissions for the resident publication word and mixed code/ledger pages. `native_bootstrap.c` provides temporary SDK constructors; `joint_program_worker.c` performs fixed two-program transactions without automatic inverse. `joint_deployment.py` coordinates explicit acquire/build/boot-binding/preflight/install/load/status commands; import/build never open USB. Installation requires concrete write confirmation; read-only preflight and fixture tests do not establish physical capture success. See the unreleased [changelog](changelog.md) for limits.

The V5 physical pre-capture candidate was withdrawn after a reported display fault and suspected hang during half-press. Its program changes remain installed, but the owner confirmed recovery with pre-capture OFF and ordinary photo/playback working. Retired packages must not reload. New arbitration, notification and resource-budget components currently have offline evidence only.

Future features must share a firmware entry layer and explicit module/resource contracts. Prefer AP feature DSOs for policy and diagnostics; keep CP work restricted to operations that require their native owner task. `src/camera_runtime/module_layout.py` validates declared arenas and placements without USB access or allocation: legacy arenas are locked against new modules, unlisted padding is unavailable, and new code is separate from mutable state and image buffers. This is layout governance, not an implemented CP allocator or loader. CP expansion requires an established native allocation/loading mechanism or an explicitly evaluated boot reservation, including stack/heap/page-table/DMA/cache and callback lifetimes. Do not shrink old diagnostics or consume feature-owned gaps to make another feature fit.

The separate `native/cp_heap_region` service now wraps the original CP heap with aligned, nonce-owned leases, boundary guards, query and exactly-once release. `dev/precapture/build_cp_heap_bootstrap.py` builds its fixed entry; `build_cp_heap_gateway.py` removes declared retired capture hooks and generates an exact CP-only inverse. The fixed entry is infrastructure, not a feature payload arena. `build_native_heap_client.py` builds an unloadable SDK launcher and a distinct NODELETE auxiliary with a retained descriptor; its six-operation batch leaves the second 64 KiB data lease held. Incomplete RPCs retain the caller and prevent replay. Original allocator/mapper instruction tests, writer syscall fixtures and receipt controls are offline evidence only. Current camera allocation capacity, runtime IPC, client lifetime and executable module loading remain unverified; ordinary heap data must not be executed.

One body now returned all six real CP acknowledgements: empty query, 64 KiB reserve, held query, original free, second reserve and held query. The second data lease remains owned within that CP boot; the owner then confirmed ordinary photo/playback. The separate AP close-receipt file was absent, so report-close lifecycle acceptance remains open; it does not erase the completed CP lease evidence. No executable heap loading or pre-capture acceptance follows from this result. Addresses and private boot/ownership receipts stay outside the repository.

`native/cp_heap_registry` gives each feature independent native data allocations, owner/generation tokens and reference draining. Slot storage/capacity is caller-owned, not a slice of another feature's lease. `build_cp_runtime_module.py` packages a 3152-byte ARM32 module with no implicit mutable state or dynamic relocations. The exact payload executes at two unrelated simulated RX pages after all original ELF pages are unmapped; ten registry cases use original CP malloc/free on explicit fixture RAM. Cache-range and permission-conversion audits stop before hardware cache maintenance. The native runtime map entry's calling/locking and cross-core completion contracts remain separate from this offline module proof; neither the registry nor the code payload is installed on the body.

The subsequent module-ingress candidate uploads a separate ARM core into native heap pages, checks each uploaded fragment in its reply, cleans data, changes only existing page attributes through Sony's native range API, performs native TLB/instruction-cache dispatch and checks Client domains before publishing the core. Core data remains separate. Production binding ABI and modeled four-table propagation pass; actual peer dispatch/cache coherence and new module execution are still awaiting the specific physical trial. `native_module_client.c` combines probe, upload and independent-resource lifetime checks without camera capture.

`native/cp_feature_loader` exposes ordered upload/readback, RX publication and retained feature init/dispatch through the existing fixed ingress. Each feature has independent code and data allocations; callback lifetime has no generic unload shortcut. Core RPC22 reports capacities; RPC32–36 manage features. `cp_s1_passive_feature.c` uses Sony’s original two-class registration to proxy and restore S1 handlers without editing text; it observes only. This core/feature combination remains an offline-tested package pending a new boot, distinct from the earlier physically executed core.

| Path | Responsibility |
| --- | --- |
| `desktop.py` | Entry point: GUI, `--worker`, `--privileged-worker` (macOS), `--raw-profile-worker` (Lightroom), `--offline-self-test` |
| `src/desktopapp/` | GUI (`window.py`, `lookeditor.py`; colors and states in `theme.py`), jobs (`jobs.py`), worker dispatch (`worker.py`), one-click coordinator (`allinone.py`), dialog texts (`reloadguide.py`, `connectionguide.py`, `lookguide.py`, `completion.py`) |
| `src/desktopapp/actions/` | `catalog.py`: which actions touch the camera or need power confirmation. `look_compiler.py` and `sound.py`: adapters for offline conversion and the sound runtime |
| `src/desktopapp/platforms/` | Host-specific code: `usb_drivers.py` (Windows WinUSB via libwdi, UAC, uninstall), `windows_pnp.py`, `macos_authorization.py` (Terminal + sudo), `macos_media.py`. `drivers.py`/`macadmin.py` are compatibility aliases |
| `src/looks/looktool/` | Core engines: `direct.py` (backup-free transactions), `bundle.py` (combined plan), `factoryrecover.py`, `compilelook.py` (DCP/CUBE → `.a7look`), `rawauto.py`/`rawidentity.py` (Lightroom), plus legacy checkpoint/job modules |
| `src/camera_runtime/` | USB service session (`transport.py`), FL23 planner/assets, macOS host helpers (`macos_host.py`), vendored Sony-PMCA-RE |
| `src/shutter_sound/` | Sound conversion/volume, audition, persistent install; `native/` holds the AArch64 camera workers |
| `src/vertical/` | Vertical Display workers and portrait resources (**being rewritten**) |
| `src/fl23/` | Standalone legacy FL23 installer; its `native/` workers are reused by the engines |
| `plugins/A7LookAuto.lrplugin/` | Lightroom Classic auto-profile plugin |
| `calibration/` | Virtual 2.01 response model used by the compiler |
| `dev/desktop/` | Packaging (`build.py`, `desktop.spec`, `prepare_assets.py`, `prepare_presets.py`, `profilepack.py`) and the desktop test suite |
| `dev/shutter_sound/`, `dev/vertical/`, `dev/usb/` | Tests, emulators and research tools |
| `dev/release/` | Historical v2.x CLI release scripts and `check_publication.py` |
| `desktop-assets/` (ignored) | Distribution-only inputs: six default looks, paired profile library, Windows/macOS helpers |
| `build/`, `dist/` (ignored) | Caches, private evidence and build outputs |

## How a button becomes a camera write

1. **GUI** (`window.launch`). Write actions show a power/model confirmation; the request then carries `power_confirmed=True`. The UI thread never calls camera, driver or native-worker code.
2. **Job** (`jobs.new_job`). Creates `<data root>/runs/<UTC time>-<action>-<id>/` with `request.private.json` (schema `a7c2-desktop-job/1`) and `status.private.json`.
3. **Worker** (`desktop.py --worker`). A fresh child process for every job. On macOS, camera actions first re-run the same worker as root through a per-job Terminal sudo script. The worker writes `worker.log` and sets the status to `RUNNING`, then `SUCCEEDED` with `result`, or `FAILED` with `error`, `error_type` and the full traceback.
4. **Dispatch** (`worker.run`). Routes the action to an engine (see the table below).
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
| `direct_factory_reset` (→ `direct_resume_factory` / `direct_verify`) | `looktool.direct` | Built-in factory reference; the GUI resolves pending transactions first |
| `direct_fl23_enable`, `direct_fl23_disable` | `looktool.direct` | |
| `direct_looks_import` (→ `direct_resume_looks`) | `lookbatch` + `looktool.direct` (`install_all`) | `operations`: `slot`, `action=write/restore`, `path`, optional `name` |
| `vertical_enable`, `vertical_disable` | `looktool.direct` (persistent) | Being rewritten |
| `sound_on`, `sound_off` | `looktool.direct` (`sound_enable/disable`) | |
| `sound_import`, `sound_volume` | `actions.sound` → `shutter_sound.sound_cli` | Computer only, no camera access |
| `sound_audition`, `sound_install`, `sound_verify`, `sound_restore_sound` | `actions.sound` | Camera actions |
| `compile_look` | `actions.look_compiler` → `looktool.compilelook` | Offline |
| `plugin_install` | `desktopapp.plugins` | Optional Lightroom plugin; bundles ExifTool |
| `fl23_*`, `look_*`, `restore*` | Legacy engines | Older backup-based flows, kept for history and CLI parity |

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

**Factory restore:** the built-in reference `src/looks/assets/factory-regions-2.01.json` holds generic stock bytes only for the regions this project changes. It contains no full firmware and no body data. Bytes outside those regions, and body calibration, are preserved. Interrupted restores continue from current bytes (`factoryrecover.pending`).

**USB service entry** (`camera_runtime/transport.Session`):
1. Check the normal USB product string.
2. Authenticate.
3. Wait for `0336`.
4. Authenticate again.
5. Bind the body by property `00e70003` (hex-text serial digest).

If `0336` never appears and the camera returns to `0E8A`, the session cools down for 30 s and retries, up to 3 attempts. Nothing is sent to the camera after an authentication that never reached `0336`.

**Sound** (`src/shutter_sound/`): `media.py`/`native_codec.py` convert audio on the computer. `sound_cli.py` drives the workflow for both the desktop and `shutter.py`. `candidate.py`/`boot_sound.py`/`files_worker.py` build the fixed native changes. Audition and confirmation records are optional and never gate saving.

**Look conversion:** `compilelook.py` parses DCP LookTable/tone curves, or ST/sRGB CUBEs, and fits them to the native table with `calibration/a7c2-2.01.virtual.npz`. No Lightroom is needed. See [LUT formats](lut-formats.md) for supported inputs.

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
