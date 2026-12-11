"""Regression tests for on-camera API stability, mount teardown, fixedbank curves and USB API errors."""
import os
import shutil
import struct
import subprocess

import pytest

from desktopapp import usbapi
from desktopapp.paths import ROOT
from looktool import fixedbank, photoformat
from test_photoformat import curve


def valid_fixed_image():
    rec = bytearray(fixedbank.FIXED_RECORD + 4)
    c = curve()
    for col in range(14):
        rec[912 + col * 576:912 + (col + 1) * 576] = c
    entries = [(bytes(fixedbank.GRID_BYTES), bytes(rec), 0) for _ in range(6)]
    return fixedbank.build(bytes(1400), bytes(fixedbank.BASIS_BYTES), entries, 0x3f)


def test_fixedbank_parse_accepts_valid_curves_and_rejects_corrupt_curve():
    image = valid_fixed_image()
    parsed = fixedbank.parse(image)
    assert parsed['count'] == 6

    # Zero out the endpoint of slot 2's 3rd Gamma curve -> must be rejected.
    corrupted = bytearray(image)
    at = fixedbank.SLOTS_OFFSET + 1 * fixedbank.SLOT_STRIDE + fixedbank.RECORD_OFFSET + 912 + 2 * 576
    struct.pack_into('<I', corrupted, at + 512, 0)
    struct.pack_into('<I', corrupted, at + 0x220, 0)
    with pytest.raises(ValueError, match='monotone|positive endpoint'):
        fixedbank.parse(bytes(corrupted))

    # Non-monotone curve ordinate -> must be rejected.
    non_mono = bytearray(image)
    y5, y6 = struct.unpack_from('<2I', non_mono, at + 20)
    struct.pack_into('<2I', non_mono, at + 20, y6 + 1, y5)
    with pytest.raises(ValueError, match='monotone'):
        fixedbank.parse(bytes(non_mono))


def test_validate_gamma_record_checks_endpoint_and_bounds():
    c = bytearray(curve())
    assert len(photoformat.validate_gamma_record(bytes(c))) == 129
    bad_meta = bytearray(c)
    struct.pack_into('<I', bad_meta, 0x220, 1)
    with pytest.raises(ValueError, match='endpoint metadata'):
        photoformat.validate_gamma_record(bytes(bad_meta))
    out_of_range = bytearray(c)
    struct.pack_into('<I', out_of_range, 512, 0x40000)
    struct.pack_into('<I', out_of_range, 0x220, 0x40000)
    with pytest.raises(ValueError, match='0\\.\\.0x3ffff'):
        photoformat.validate_gamma_record(bytes(out_of_range))


class _FakeLink:
    def __init__(self, files):
        self.files = dict(files)
        self.deleted = []

    def read(self, path, missing=False):
        name = path.rsplit('/', 1)[-1]
        if name in self.files:
            return self.files[name]
        if missing:
            return None
        raise FileNotFoundError(path)

    def select(self, path):
        self._selected = path

    def jiritsu(self, code, data):
        if code == 18:
            name = self._selected.rsplit('/', 1)[-1]
            self.deleted.append(name)
            self.files.pop(name, None)


def _connection(tmp_path, files):
    conn = usbapi.Connection(tmp_path)
    conn.camera = type('Camera', (), {'link': _FakeLink(files)})()
    return conn


@pytest.mark.parametrize('code,files,pattern', [
    (-19, {}, 'code=-19'),
    (256, {'a7c2.api.stdout': b'', 'a7c2.api.stderr': b'exec error'}, 'exec error'),
    (0, {'a7c2.api.stdout': b'not-json', 'a7c2.api.stderr': b'truncated'}, 'truncated'),
])
def test_usbapi_collect_reports_diagnostics_and_preserves_state_on_failure(tmp_path, code, files, pattern):
    conn = _connection(tmp_path, files)
    with pytest.raises(RuntimeError, match=pattern):
        conn._collect(struct.pack('<q', code))
    # Never delete camera state when an invocation outcome is incomplete/failed.
    assert conn.camera.link.deleted == []


def test_usbapi_collect_reports_exit_for_unstarted_api(tmp_path):
    raw = struct.pack('<q', 127 << 8)
    conn = _connection(tmp_path, {'a7c2.api.result': raw, 'a7c2.api.stdout': b''})
    with pytest.raises(usbapi.ApiNotStarted, match='exit=127'):
        conn._collect(raw)
    assert 'a7c2.api.result' in conn.camera.link.deleted


def test_usbapi_collect_cleans_up_on_valid_response(tmp_path):
    conn = _connection(tmp_path, {
        'a7c2.api.result': struct.pack('<q', 0),
        'a7c2.api.stdout': b'{"state":"idle"}',
    })
    assert conn._collect(struct.pack('<q', 0)) == {'state': 'idle'}
    assert 'a7c2.api.result' in conn.camera.link.deleted
    assert 'a7c2.api.stdout' in conn.camera.link.deleted


def test_usb_task_retains_the_recovered_reply_next_to_its_own_response(tmp_path, monkeypatch):
    import json
    from desktopapp import cameraapi

    prior=dict(state='pending_reload',undo='a7c2-api.undo.Kept01')
    current=dict(state='active',operation='look')
    raw=struct.pack('<q',0)
    conn=_connection(tmp_path,{'a7c2.api.result':raw,'a7c2.api.stdout':json.dumps(prior).encode()})
    conn.camera.read=lambda *_:None
    conn.blob=b'fixture'
    monkeypatch.setattr(usbapi,'_other_temp_names',lambda:[])

    def write(name,value):
        conn.camera.link.files[name]=value
        if name=='libJit.so':
            conn.camera.link.files.update({'a7c2.api.result':raw,'a7c2.api.stdout':json.dumps(current).encode()})

    monkeypatch.setattr(conn,'_write',write)
    assert conn.execute_api(cameraapi.COMMAND+' task')==current
    recovered,=tmp_path.glob('recovered-response-*.private.json')
    assert json.loads(recovered.read_text(encoding='utf-8'))==prior
    assert json.loads((tmp_path/'last-response.private.json').read_text(encoding='utf-8'))==current


def test_usb_keeps_camera_receipt_when_local_archive_fails(tmp_path,monkeypatch):
    raw=struct.pack('<q',0)
    conn=_connection(tmp_path,{'a7c2.api.result':raw,'a7c2.api.stdout':b'{"state":"pending_reload"}'})

    def unavailable(*_args):
        raise PermissionError('cannot retain USB receipt')

    monkeypatch.setattr(usbapi,'write_json',unavailable)
    with pytest.raises(PermissionError,match='cannot retain'):
        conn._collect(raw,recovered=True)
    assert conn.camera.link.deleted==[]


@pytest.fixture(scope='module')
def native_stability_harness(tmp_path_factory):
    cc = shutil.which('cc')
    if os.name != 'posix' or not cc:
        pytest.skip('A POSIX host C compiler is required')
    work = tmp_path_factory.mktemp('api-stability')
    source = work / 'stability.c'
    source.write_text(r'''
#define _GNU_SOURCE
#define API_FULL_NATIVE 1
#define API_FIXED_BANK 1
#define API_MENU_ICONS 2
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>

static const char *root = "", *error = "ok";
static const unsigned cp_file_size = 0x1140b80U;
static const unsigned name_count = 0;
static const char *name_files[] = {""};
#define FIXED_SOURCE 0x1103000U
#define FIXED_BYTES (0x2000U + 6U * 0x3100U)
#define FIXED_ROOT (0x01209B40U - 0x108000U)
#define FIXED_BASE 0x02A80000U
#define FIXED_CAPACITY 0x80000U
static const unsigned char fixed_native_basis[1792] = {0};

static int bad(const char *why) { error = why; return -1; }
static uint32_t get32(const unsigned char *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static int get16(const unsigned char *p) { int16_t v; memcpy(&v, p, 2); return v; }
static void put32(unsigned char *p, uint32_t v) { memcpy(p, &v, 4); }
static void path(char *out, size_t size, const char *suffix) { snprintf(out, size, "%s%s", root, suffix); }
static int fail_readback = 0;
static int transfer(int fd, void *data, size_t size, off_t at, int writing) {
    ssize_t n = writing ? pwrite(fd, data, size, at) : pread(fd, data, size, at);
    if (n != (ssize_t)size) return bad("transfer");
    if (!writing && fail_readback && size > 0) ((unsigned char *)data)[0] ^= 0xff;
    return 0;
}
static int replace_bytes(int fd, off_t at, const void *data, size_t size) {
    return transfer(fd, (void *)data, size, at, 1);
}

#ifdef __APPLE__
#define st_mtim st_mtimespec
#endif
#include "look_undo.h"
#include "full_look.h"
#include "fixed_look.h"
#include "look_icons.h"
#include "look_readback.h"

static int check_space_unit(unsigned long frsize, unsigned long bsize, unsigned long bavail, unsigned bytes, unsigned blocks) {
    uint64_t unit = frsize ? (uint64_t)frsize : (uint64_t)bsize;
    if (!unit) return bad("mount-info");
    uint64_t needed = (uint64_t)blocks + ((uint64_t)bytes + unit - 1) / unit;
    return bavail < needed ? bad("no-space") : 0;
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    if (!strcmp(argv[1], "space-zero-frsize")) {
        if (check_space_unit(0, 4096, 10, 4096, 1) != 0) return 3;
        if (check_space_unit(0, 0, 10, 4096, 1) != -1 || strcmp(error, "mount-info")) return 4;
        if (check_space_unit(4096, 4096, 1, 8192, 1) != -1 || strcmp(error, "no-space")) return 5;
        return 0;
    }
    if (!strcmp(argv[1], "idempotent-close")) {
        icon_banks[0].before = malloc(16);
        icon_banks[0].after = malloc(16);
        icons_close();
        icons_close();
        undo_rows[0] = (struct undo_row){.fd=-1, .at=-1, .before=malloc(8)};
        undo_count = 1;
        undo_close();
        undo_close();
        fixed_before = malloc(16);
        fixed_close();
        fixed_close();
        return 0;
    }
    if (!strcmp(argv[1], "fixed-validate-curve")) {
        if (argc != 3) return 2;
        int fd = open(argv[2], O_RDONLY);
        if (fd < 0) return 3;
        unsigned char *img = malloc(FIXED_BYTES);
        if (!img || fread(img, 1, FIXED_BYTES, stdin) != FIXED_BYTES) return 4;
        int r = fixed_validate(fd, img);
        free(img);
        close(fd);
        if (r) { fputs(error, stderr); return 1; }
        return 0;
    }
    if (!strcmp(argv[1], "replace-file-readback-before-rename")) {
        if (argc != 3) return 2;
        root = argv[2];
        fail_readback = 1;
        const unsigned char payload[] = "corrupt-candidate-data";
        int r = undo_replace_file(name_count + 8, payload, sizeof(payload) - 1, 0);
        if (!r || strcmp(error, "audio-readback")) return 3;
        return 0;
    }
    if (!strcmp(argv[1], "rb-undo-size")) {
        if (argc != 4) return 2;
        root = argv[2];
        int r = rb_undo(argv[3]);
        if (r) { fputs(error, stderr); return 1; }
        return 0;
    }
    return 2;
}
''', encoding='ascii')
    binary = work / 'stability'
    done = subprocess.run([cc, '-std=c11', '-Wall', '-Wextra', '-Wno-unused-function', '-Werror',
                           '-I', str(ROOT / 'src/camera_api'), str(source), '-o', str(binary)],
                          capture_output=True, text=True, timeout=30)
    assert done.returncode == 0, done.stderr
    return binary


def test_space_zero_frsize_fallback_and_idempotent_close(native_stability_harness):
    for mode in ('space-zero-frsize', 'idempotent-close'):
        done = subprocess.run([str(native_stability_harness), mode], capture_output=True, timeout=5)
        assert done.returncode == 0, done.stderr


def test_fixed_validate_rejects_corrupted_curve_in_c(native_stability_harness, tmp_path):
    cp_file = tmp_path / 'cpapp-b.bin'
    cp_file.write_bytes(bytes(0x1140b80))
    image = valid_fixed_image()
    ok = subprocess.run([str(native_stability_harness), 'fixed-validate-curve', str(cp_file)],
                        input=image, capture_output=True, timeout=5)
    assert ok.returncode == 0, ok.stderr

    corrupted = bytearray(image)
    at = fixedbank.SLOTS_OFFSET + fixedbank.RECORD_OFFSET + 912
    struct.pack_into('<I', corrupted, at + 512, 0)
    struct.pack_into('<I', corrupted, at + 0x220, 0)
    bad = subprocess.run([str(native_stability_harness), 'fixed-validate-curve', str(cp_file)],
                         input=bytes(corrupted), capture_output=True, timeout=5)
    assert bad.returncode == 1
    assert bad.stderr == b'full-native-endpoint'


def test_command_closes_fixed_source_before_remount_and_usb_clamps_nofile():
    command_src = (ROOT / 'src/camera_api/command.c').read_text(encoding='utf-8')
    cleanup = command_src[command_src.index('cleanup:'):command_src.index('answer:')]
    assert cleanup.index('fixed_close();') < cleanup.index('restore_mounts()')

    usb_src = (ROOT / 'src/camera_api/usb_command.c').read_text(encoding='utf-8')
    assert 'if(limit[0]>65536)limit[0]=65536;' in usb_src


def test_command_c_compiles_with_all_features_enabled(tmp_path):
    cc = shutil.which('cc')
    if os.name != 'posix' or not cc:
        pytest.skip('A POSIX host C compiler is required')
    cfg = tmp_path / 'test_cfg.h'
    cfg.write_text(r'''
#ifdef __APPLE__
#define st_mtim st_mtimespec
#ifndef MS_REMOUNT
#define MS_REMOUNT 32
#endif
#ifndef MS_RDONLY
#define MS_RDONLY 1
#endif
#ifndef MS_NOSUID
#define MS_NOSUID 2
#endif
#ifndef MS_NODEV
#define MS_NODEV 4
#endif
#ifndef MS_NOEXEC
#define MS_NOEXEC 8
#endif
#ifndef MS_SYNCHRONOUS
#define MS_SYNCHRONOUS 16
#endif
#ifndef MS_MANDLOCK
#define MS_MANDLOCK 64
#endif
#ifndef MS_NOATIME
#define MS_NOATIME 1024
#endif
#ifndef MS_NODIRATIME
#define MS_NODIRATIME 2048
#endif
#ifndef MS_RELATIME
#define MS_RELATIME (1UL << 21)
#endif
#ifndef ST_NODEV
#define ST_NODEV 4
#endif
#ifndef ST_NOEXEC
#define ST_NOEXEC 8
#endif
#ifndef ST_SYNCHRONOUS
#define ST_SYNCHRONOUS 16
#endif
#ifndef ST_MANDLOCK
#define ST_MANDLOCK 64
#endif
#ifndef ST_NOATIME
#define ST_NOATIME 1024
#endif
#ifndef ST_NODIRATIME
#define ST_NODIRATIME 2048
#endif
#ifndef ST_RELATIME
#define ST_RELATIME (1UL << 21)
#endif
#define mount(s, t, fs, f, d) ((void)(s), (void)(t), (void)(fs), (void)(f), (void)(d), 0)
#endif
#define API_FULL_NATIVE 1
#define API_FIXED_BANK 1
#define API_MENU_ICONS 2
static const unsigned slot_mask = 63, photo_available = 1, sound_available = 1, custom_audio_available = 1;
static const unsigned cp_file_size = 0x1140b80U, ap_file_size = 0x6000000U;
static const struct api_guard look_cp_guards[] = {{0, 1, (const unsigned char[]){0}}};
static const struct api_guard look_ap_guards[] = {{0, 1, (const unsigned char[]){0}}};
static const struct api_guard sound_cp_guards[] = {{0, 1, (const unsigned char[]){0}}};
static const struct api_guard sound_ap_guards[] = {{0, 1, (const unsigned char[]){0}}};
static const struct api_guard custom_ap_guards[] = {{0, 1, (const unsigned char[]){0}}};
struct sound_ap_edit {unsigned offset, size; const unsigned char *before, *after, *previous, *previous2;};
static const struct sound_ap_edit sound_lifecycle_edits[] = {{0, 1, (const unsigned char[]){0}, (const unsigned char[]){0}, 0, 0}};
static const unsigned sound_variant_offset = 0;
static const unsigned char sound_variant_before[] = {0,0,0,0};
static const unsigned char sound_variant_after[] = {0,0,0,0};
static const unsigned char sound_front_before[] = {0,0};
static const unsigned char sound_mechanical_before[] = {0,0};
static const unsigned table_offset = 0, table_magic = 0, table_layout = 0;
static const unsigned photo_mask_offset = 0, photo_params_offset = 0;
static const unsigned label_ids[] = {0x0200ab2d, 0x0200ab2c, 0x0200ab2e, 0x0200ab2f, 0x0200ab30, 0x0200ab31};
static const char *name_files[] = {"string_english_horizontal.uxc"};
static const unsigned name_count = 1;
#define SOUND_GATE_SIZE 20
static const unsigned sound_table_offset = 0, sound_gate_offset = 0, sound_front_offset = 0, sound_mechanical_offset = 0;
static const unsigned char sound_tables[][5] = {{0},{0},{0},{0},{0}};
static const unsigned char sound_gates[][SOUND_GATE_SIZE] = {{0},{0},{0},{0},{0}};
static const unsigned sound_flags[] = {0, 1, 2, 3, 4};
static const unsigned sound_states = 5;
static const unsigned char sound_front[] = {0,0};
static const unsigned char sound_mechanical[] = {0,0};
#define FIXED_SOURCE 0x1103000U
#define FIXED_BYTES (0x2000U + 6U * 0x3100U)
#define FIXED_ROOT (0x01209B40U - 0x108000U)
#define FIXED_BASE 0x02A80000U
#define FIXED_CAPACITY 0x80000U
static const unsigned char fixed_native_basis[1792] = {0};
''', encoding='ascii')
    binary = tmp_path / 'a7c2-api-host'
    done = subprocess.run([
        cc, '-std=c11', '-Wall', '-Wextra', '-Wno-unused-const-variable', '-Wno-unused-function',
        '-I', str(tmp_path), '-I', str(ROOT / 'src/camera_api'),
        '-DCAMERA_CONFIG="test_cfg.h"', '-DCAMERA_API_TEST=1',
        str(ROOT / 'src/camera_api/command.c'), '-o', str(binary)
    ], capture_output=True, text=True, timeout=30)
    assert done.returncode == 0, done.stderr

    # Verify compiled command.c info output and name_file sentinel rejection via A7C2_TEST_ROOT.
    cam = tmp_path / 'cam'
    (cam / 'setting').mkdir(parents=True)
    (cam / 'proc/sys/kernel/random').mkdir(parents=True)
    (cam / 'proc/sys/kernel/random/boot_id').write_text('00000000-0000-0000-0000-000000000001\n', encoding='ascii')
    (cam / 'tmp_wbshd').mkdir(parents=True)
    env = dict(os.environ, A7C2_TEST_ROOT=str(cam))
    info = subprocess.run([str(binary), 'info'], env=env, capture_output=True, text=True, timeout=5)
    assert info.returncode == 0 and '"look_storage":"cp-fixed-v1"' in info.stdout, info.stderr


def test_command_c_executes_name_layout_guard_and_mount_ro_rollback_guard(tmp_path):
    cc = shutil.which('cc')
    if os.name != 'posix' or not cc:
        pytest.skip('A POSIX host C compiler is required')
    cfg = tmp_path / 'static_cfg.h'
    cfg.write_text(r'''
#ifdef __APPLE__
#define st_mtim st_mtimespec
#ifndef MS_REMOUNT
#define MS_REMOUNT 32
#endif
#ifndef MS_RDONLY
#define MS_RDONLY 1
#endif
#ifndef MS_NOSUID
#define MS_NOSUID 2
#endif
#ifndef MS_NODEV
#define MS_NODEV 4
#endif
#ifndef MS_NOEXEC
#define MS_NOEXEC 8
#endif
#ifndef MS_SYNCHRONOUS
#define MS_SYNCHRONOUS 16
#endif
#ifndef MS_MANDLOCK
#define MS_MANDLOCK 64
#endif
#ifndef MS_NOATIME
#define MS_NOATIME 1024
#endif
#ifndef MS_NODIRATIME
#define MS_NODIRATIME 2048
#endif
#ifndef MS_RELATIME
#define MS_RELATIME (1UL << 21)
#endif
#ifndef ST_NODEV
#define ST_NODEV 4
#endif
#ifndef ST_NOEXEC
#define ST_NOEXEC 8
#endif
#ifndef ST_SYNCHRONOUS
#define ST_SYNCHRONOUS 16
#endif
#ifndef ST_MANDLOCK
#define ST_MANDLOCK 64
#endif
#ifndef ST_NOATIME
#define ST_NOATIME 1024
#endif
#ifndef ST_NODIRATIME
#define ST_NODIRATIME 2048
#endif
#ifndef ST_RELATIME
#define ST_RELATIME (1UL << 21)
#endif
#endif
#define mount(s, t, fs, f, d) ((void)(s), (void)(t), (void)(fs), (void)(d), ((f) & MS_RDONLY) && getenv("A7C2_FAIL_RO") ? (errno = EBUSY, -1) : 0)
#define API_FULL_NATIVE 0
#define API_FIXED_BANK 0
#define API_MENU_ICONS 0
static const unsigned slot_mask = 63, photo_available = 0, sound_available = 1, custom_audio_available = 1;
static const unsigned cp_file_size = 64U, ap_file_size = 64U;
static const struct api_guard look_cp_guards[] = {{0, 1, (const unsigned char[]){0}}};
static const struct api_guard look_ap_guards[] = {{0, 1, (const unsigned char[]){0}}};
static const struct api_guard sound_cp_guards[] = {{0, 1, (const unsigned char[]){0}}};
static const struct api_guard sound_ap_guards[] = {{0, 1, (const unsigned char[]){0}}};
static const struct api_guard custom_ap_guards[] = {{0, 1, (const unsigned char[]){0}}};
struct sound_ap_edit {unsigned offset, size; const unsigned char *before, *after, *previous, *previous2;};
static const struct sound_ap_edit sound_lifecycle_edits[] = {{0, 1, (const unsigned char[]){0}, (const unsigned char[]){0}, 0, 0}};
static const unsigned sound_variant_offset = 0;
static const unsigned char sound_variant_before[] = {0,0,0,0};
static const unsigned char sound_variant_after[] = {0,0,0,0};
static const unsigned char sound_front_before[] = {0,0};
static const unsigned char sound_mechanical_before[] = {0,0};
static const unsigned table_offset = 0, table_magic = 0, table_layout = 0;
static const unsigned photo_mask_offset = 0, photo_params_offset = 0;
static const unsigned label_ids[] = {0x0200ab2d, 0x0200ab2c, 0x0200ab2e, 0x0200ab2f, 0x0200ab30, 0x0200ab31};
static const char *name_files[] = {"string_english_horizontal.uxc"};
static const unsigned name_count = 1;
#define SOUND_GATE_SIZE 4
static const unsigned sound_table_offset = 0, sound_gate_offset = 0, sound_front_offset = 0, sound_mechanical_offset = 0;
static const unsigned char sound_tables[][5] = {{0},{0},{0},{0},{0}};
static const unsigned char sound_gates[][SOUND_GATE_SIZE] = {{0},{0},{0},{0},{0}};
static const unsigned sound_flags[] = {0, 1, 2, 3, 4};
static const unsigned sound_states = 5;
static const unsigned char sound_front[] = {0,0};
static const unsigned char sound_mechanical[] = {0,0};
''', encoding='ascii')
    binary = tmp_path / 'a7c2-api-static'
    done = subprocess.run([
        cc, '-std=c11', '-Wall', '-Wextra', '-Wno-unused-const-variable', '-Wno-unused-function',
        '-I', str(tmp_path), '-I', str(ROOT / 'src/camera_api'),
        '-DCAMERA_CONFIG="static_cfg.h"', '-DCAMERA_API_TEST=1',
        str(ROOT / 'src/camera_api/command.c'), '-o', str(binary)
    ], capture_output=True, text=True, timeout=30)
    assert done.returncode == 0, done.stderr

    cam = tmp_path / 'cam'
    for d in ('cp', 'usr/lib', 'usr/share/app', 'usr/share/avsystemsound', 'setting', 'tmp_wbshd', 'proc/sys/kernel/random'):
        (cam / d).mkdir(parents=True)
    (cam / 'cp/cpapp-b.bin').write_bytes(bytes(64))
    (cam / 'usr/lib/appFw.so').write_bytes(bytes(64))
    (cam / 'proc/sys/kernel/random/boot_id').write_text('00000000-0000-0000-0000-000000000001\n', encoding='ascii')
    # Build a valid 2866-entry UXC header whose slot-1 pointer is sentinel 0xffff -> must fail with name-layout.
    count = 2866
    uxc = bytearray(b'uxc\x07\0\0\0\0' + struct.pack('<HHI', 8, 5, count | (count << 12)) + b'\xff\xff' * count)
    uxc.extend(bytes((-len(uxc)) % 4))
    (cam / 'usr/share/app/string_english_horizontal.uxc').write_bytes(bytes(uxc))

    env = dict(os.environ, A7C2_TEST_ROOT=str(cam))
    res = subprocess.run([str(binary), 'look', '1', 'Test'], input=bytes(1324), env=env, capture_output=True, timeout=5)
    assert res.returncode == 1
    assert b'"error":"name-layout"' in res.stdout, res.stdout + res.stderr

    # Also test an out-of-bounds non-sentinel pointer -> must also return name-layout (not read).
    rid_index = (0x0200ab2d & 0xffffff) - 0xa000
    struct.pack_into('<H', uxc, 16 + 2 * rid_index, 50000)
    (cam / 'usr/share/app/string_english_horizontal.uxc').write_bytes(bytes(uxc))
    res2 = subprocess.run([str(binary), 'look', '1', 'Test'], input=bytes(1324), env=env, capture_output=True, timeout=5)
    assert res2.returncode == 1
    assert b'"error":"name-layout"' in res2.stdout, res2.stdout + res2.stderr


def test_undo_replace_file_preserves_target_and_removes_stage_on_readback_failure(native_stability_harness, tmp_path):
    audio_dir = tmp_path / 'usr/share/avsystemsound'
    audio_dir.mkdir(parents=True)
    target = audio_dir / 'custom.txt'
    original = b'original-good-custom-txt'
    target.write_bytes(original)
    done = subprocess.run([str(native_stability_harness), 'replace-file-readback-before-rename', str(tmp_path)],
                          capture_output=True, timeout=5)
    assert done.returncode == 0, done.stderr
    assert target.read_bytes() == original
    assert not (audio_dir / 'custom.txt.a7c2-new').exists()


def test_rb_undo_accepts_large_fixed_bank_journal_and_rejects_oversize(native_stability_harness, tmp_path):
    setting = tmp_path / 'setting'
    setting.mkdir()
    ok_name = 'a7c2-api.undo.Ab12Cd'
    (setting / ok_name).write_bytes(b'A7IUNDO1' + b'\0' * 250000)
    ok = subprocess.run([str(native_stability_harness), 'rb-undo-size', str(tmp_path), ok_name],
                        capture_output=True, timeout=5)
    assert ok.returncode == 0 and b'"bytes":250008' in ok.stdout, ok.stderr

    too_big = 'a7c2-api.undo.Zz99Yy'
    (setting / too_big).write_bytes(b'A7IUNDO1' + b'\0' * 524288)
    bad = subprocess.run([str(native_stability_harness), 'rb-undo-size', str(tmp_path), too_big],
                         capture_output=True, timeout=5)
    assert bad.returncode == 1 and bad.stderr == b'undo-size'


def test_command_c_bounds_and_rollback_mount_failure_invariants():
    src = (ROOT / 'src/camera_api/command.c').read_text(encoding='utf-8')
    assert 'if(ptr==65535||base+(off_t)ptr*4+4>s.st_size)' in src
    assert 'if(sizeof(csv)-at<10)return bad("audio-config-size");' in src
    assert '((custom||reset_sound)&&space_for(2,custom?53248:4096,2,2))' in src
    assert 'if(restore_mounts()){result=-1;release=0;undo_rolled_back=0;}' in src


def test_aarch64_native_workers_open_flags_and_bounds():
    res_src = (ROOT / 'src/looks/native/resource_files.c').read_text(encoding='utf-8')
    assert '!out.files[req.index].status' not in res_src
    assert '!out.stages[req.index].status' not in res_src
    assert 'if(!value.status)out.status=sc(35,-100,(i64)paths[req.index]' in res_src
    assert res_src.index('!deletable[req.index]') < res_src.index('remount(0)')

    names_src = (ROOT / 'src/looks/native/names.c').read_text(encoding='utf-8')
    assert '0x10000' not in names_src.split('*/', 2)[-1]
    assert '0x20000' not in names_src.split('*/', 2)[-1]
    assert '0x200c1' not in names_src
    assert 'NAMES_DIRECTORY=0x8c000' in names_src and 'NAMES_READ=0x88000' in names_src

    pf_src = (ROOT / 'src/vertical/native/portrait_frames.c').read_text(encoding='utf-8')
    assert '0x20000' not in pf_src.split('*/', 2)[-1]
    assert '0x20002' not in pf_src
    assert 'PF_READ=0x88000,PF_RDWR=0x88002' in pf_src

    sf_src = (ROOT / 'src/shutter_sound/native/sound_files.c').read_text(encoding='utf-8')
    assert 'if(size>sizeof(scratch))return -75;' in sf_src
    assert 'if(!v&&sound_sizes[index]>sizeof(scratch))v=-75;' in sf_src


def test_aarch64_native_workers_compile_cleanly_with_clang(tmp_path):
    clang = shutil.which('clang')
    if not clang:
        pytest.skip('clang is required for AArch64 cross syntax/object verification')
    probe_probe = subprocess.run([clang, '--target=aarch64-none-elf', '-ffreestanding', '-x', 'c', '-c', '-', '-o', str(tmp_path / 'p.o')],
                                 input='int f(void){return 0;}\n', capture_output=True, text=True, timeout=15)
    if probe_probe.returncode != 0:
        pytest.skip('clang lacks aarch64-none-elf target support')

    (tmp_path / 'res.h').write_text('''
#define FILE_COUNT 2
static const char resource_directory[] = "/usr/share/screenreader";
static const char *paths[] = {"/usr/share/screenreader/a.bin", "/usr/share/screenreader/a_info.txt"};
static const char *staging[] = {"/usr/share/screenreader/.a7c2-restore-a.bin.tmp", "/usr/share/screenreader/.a7c2-restore-a_info.txt.tmp"};
static const struct Info expected_files[] = {{0,0,0,{0}},{0,0,0,{0}}};
static const struct Info expected_stages[] = {{-2,0,0,{0}},{-2,0,0,{0}}};
static const u8 deletable[] = {1, 0};
static const u64 target_sizes[] = {64UL, 64UL};
static const u8 target_hashes[][32] = {{0},{0}};
struct Guard {u64 offset;u32 size;const u8 *bytes;};
static const u8 guard_0[] = {1,2,3,4};
static const struct Guard guards[] = {{0UL, 4, guard_0}};
static const u32 guard_count = 1;
''', encoding='ascii')
    (tmp_path / 'names_base.h').write_text('''
static const u32 asset_count = 1, original_uid = 0, original_gid = 0, selected_mask = 1;
static const char backup_prefix[] = "/usr/share/app/.a7c2-lut-0123456789abcdef-";
static const struct Asset assets[] = {{"string_english_horizontal.uxc", 6000, {0}, {0}}};
static const u32 after_sizes[] = {6064};
static const u32 old_counts[] = {2860};
static const u32 label_ids[6] = {0x0200ab2d,0x0200ab2c,0x0200ab2e,0x0200ab2f,0x0200ab30,0x0200ab31};
static const u32 old_pointers[][6] = {{65535,65535,65535,65535,65535,65535}};
static const char *names[6] = {"A","B","C","D","E","F"};
static const u64 ap_size = 1024;
static const u8 ap_plain_hash[32] = {0}, ap_named_hash[32] = {0};
''', encoding='ascii')
    (tmp_path / 'pf.h').write_text('''
struct PfWindow {u64 at;u32 size;const u8 *old,*value,*previous;};
struct PfFile {const char *path;u64 before_size,after_size,tail_size;const u8 *tail;u32 count,retain_tail;const struct PfWindow *windows;};
static const u8 b0[4] = {0}, b1[4] = {1};
static const struct PfWindow w0[] = {{0, 4, b0, b1, 0}};
static const struct PfFile pf_files[] = {{"/usr/share/app/image_00_32_IPSX.uxc", 16, 16, 0, 0, 1, 0, w0}};
static const u32 pf_count = 1;
''', encoding='ascii')
    (tmp_path / 'sf.h').write_text('''
static const u8 s0[64] = {0}, s1[64] = {0}, prev_csv[64] = {0};
static const u8 *sound_data[2] = {s0, s1};
static const u32 sound_sizes[2] = {64, 64};
static const u8 *previous_csv = prev_csv;
static const u32 previous_csv_size = 64;
static const i64 previous_temporary_sizes[2] = {16, -1};
static const u64 previous_temporary_hashes[2] = {0, 0};
''', encoding='ascii')
    (tmp_path / 'uc.h').write_text('/* empty */\n', encoding='ascii')
    (tmp_path / 'trust_cfg.h').write_text('''
#define TRUST_MODE 2
#define TRUST_OFFSET 0UL
#define TRUST_COUNT 512UL
static const unsigned char trust_before[512] = {0};
static const unsigned char trust_after[512] = {1};
''', encoding='ascii')
    (tmp_path / 'ssh_tmp.h').write_text('''
static const char session_name[] = "s1";
static const char session_path[] = "/tmp_wbshd/s1";
static const char script_path[] = "/tmp_wbshd/s1/start.sh";
static const char server_path[] = "/tmp_wbshd/s1/dropbear";
static const char bind_ip[] = "127.0.0.1";
static const u8 zero_hash[32] = {0};
static const struct File files[] = {{"start.sh", 16, zero_hash, 0700}};
static const u32 file_count = 1;
''', encoding='ascii')
    (tmp_path / 'lb.h').write_text('''
struct Guard { u64 offset; u32 length; const u8 *code; };
struct Target { u32 index, value; };
static const u8 lb_code[4] = {0};
static const struct Guard guards[] = {{0, 4, lb_code}};
static const u32 guard_count = 1;
static const struct Target targets[] = {{10, 0}};
static const u32 target_count = 1;
''', encoding='ascii')
    (tmp_path / 'sp.h').write_text('''
static const u8 audio_getter[20] = {0};
static const u8 table_getter[20] = {0};
''', encoding='ascii')
    (tmp_path / 'bp.h').write_text('''
#define REGISTER_WIRE_FORMAT 0
static const u8 alloc_code[4] = {0};
static const u8 release_code[4] = {0};
static const u8 transfer_code[4] = {0};
static const u8 register_code[4] = {0};
static const u8 table_code[4] = {0};
static const u8 payload[64] = {0};
static const u8 lease_token[16] = {0};
''', encoding='ascii')

    cases = [
        ('resource_voice', ROOT / 'src/looks/native/resource_files.c', ['-I', str(ROOT / 'src/fl23/native'), '-I', str(tmp_path), '-DPATCH_MANIFEST="res.h"']),
        ('resource_portrait', ROOT / 'src/looks/native/resource_files.c', ['-I', str(ROOT / 'src/fl23/native'), '-I', str(tmp_path), '-DPATCH_MANIFEST="res.h"', '-DRESOURCE_PORTRAIT']),
        ('names_legacy', ROOT / 'src/looks/native/names.c', ['-I', str(ROOT / 'src/fl23/native'), '-I', str(tmp_path), '-DPATCH_MANIFEST="names_base.h"']),
        ('names_stream_install', ROOT / 'src/looks/native/names.c', ['-I', str(ROOT / 'src/fl23/native'), '-I', str(tmp_path), '-DPATCH_MANIFEST="names_base.h"', '-DCHECKPOINT_BYTES', '-DBYTE_NAME_UPDATES', '-DCHECKPOINT_STREAM_RESTORE', '-DBYTE_NAME_STREAM_INSTALL']),
        ('names_stream_restore', ROOT / 'src/looks/native/names.c', ['-I', str(ROOT / 'src/fl23/native'), '-I', str(tmp_path), '-DPATCH_MANIFEST="names_base.h"', '-DCHECKPOINT_BYTES', '-DCHECKPOINT_STREAM_RESTORE']),
        ('names_purge', ROOT / 'src/looks/native/names.c', ['-I', str(ROOT / 'src/fl23/native'), '-I', str(tmp_path), '-DPATCH_MANIFEST="names_base.h"', '-DCHECKPOINT_BYTES', '-DNAMES_PURGE']),
        ('portrait_frames', ROOT / 'src/vertical/native/portrait_frames.c', ['-I', str(ROOT / 'src/fl23/native'), '-I', str(tmp_path), '-DPATCH_MANIFEST="pf.h"']),
        ('sound_files_base', ROOT / 'src/shutter_sound/native/sound_files.c', ['-I', str(ROOT / 'src/fl23/native'), '-I', str(tmp_path), '-DPATCH_MANIFEST="sf.h"']),
        ('sound_files_update', ROOT / 'src/shutter_sound/native/sound_files.c', ['-I', str(ROOT / 'src/fl23/native'), '-I', str(tmp_path), '-DPATCH_MANIFEST="sf.h"', '-DSOUND_UPDATE', '-DREPLACE_RECORDED_TEMPORARIES']),
        ('usb_command', ROOT / 'src/camera_api/usb_command.c', ['-I', str(tmp_path), '-DPATCH_MANIFEST="uc.h"']),
        ('trust_partition', ROOT / 'src/camera_api/trust_partition.c', ['-I', str(tmp_path), '-DPATCH_MANIFEST="trust_cfg.h"']),
        ('ssh_temporary', ROOT / 'dev/ssh/temporary.c', ['-I', str(ROOT / 'src/fl23/native'), '-I', str(tmp_path), '-DPATCH_MANIFEST="ssh_tmp.h"']),
        ('look_bindings', ROOT / 'src/looks/native/look_bindings.c', ['-I', str(ROOT / 'src/fl23/native'), '-I', str(tmp_path), '-DPATCH_MANIFEST="lb.h"']),
        ('sound_probe', ROOT / 'src/shutter_sound/native/sound_probe.c', ['-I', str(ROOT / 'src/fl23/native'), '-I', str(tmp_path), '-DPATCH_MANIFEST="sp.h"']),
        ('buffer_probe_base', ROOT / 'src/shutter_sound/native/buffer_probe.c', ['-I', str(ROOT / 'src/fl23/native'), '-I', str(tmp_path), '-DPATCH_MANIFEST="bp.h"']),
        ('buffer_probe_transfer', ROOT / 'src/shutter_sound/native/buffer_probe.c', ['-I', str(ROOT / 'src/fl23/native'), '-I', str(tmp_path), '-DPATCH_MANIFEST="bp.h"', '-DBUFFER_TRANSFER']),
        ('buffer_probe_register', ROOT / 'src/shutter_sound/native/buffer_probe.c', ['-I', str(ROOT / 'src/fl23/native'), '-I', str(tmp_path), '-DPATCH_MANIFEST="bp.h"', '-DBUFFER_TRANSFER', '-DBUFFER_REGISTER']),
    ]
    for label, src, flags in cases:
        done = subprocess.run([
            clang, '--target=aarch64-none-elf', '-ffreestanding', '-fno-builtin', '-mno-outline-atomics',
            '-Wall', '-Wextra', '-Wno-unused-function', '-Wno-unused-const-variable', '-Wno-unused-parameter', '-Werror',
            '-c', str(src), '-o', str(tmp_path / f'{label}.o'), *flags
        ], capture_output=True, text=True, timeout=30)
        assert done.returncode == 0, f'{label}: {done.stderr}'


def test_targeted_sound_accepts_api_reset_empty_csv_and_rejects_garbage():
    import targeted_sound
    empty = targeted_sound.encode({})
    assert targeted_sound.decode(empty) == {}
    audio, csv, name, rows = targeted_sound.configuration(empty, bytes(64), 'electronic', installed=True, initialize_missing=True)
    assert len(audio) == 64 and name == targeted_sound.FILES[0] and set(rows) == {3}
    assert targeted_sound.decode(csv) == rows
    with pytest.raises(ValueError):
        targeted_sound.decode(b'garbage')
    with pytest.raises(ValueError):
        targeted_sound.decode(empty + b'extra')
    with pytest.raises(ValueError):
        targeted_sound.configuration(b'', bytes(64), 'both', installed=True)


@pytest.mark.parametrize('other', [
    'a7c2.trust.staged.so', 'lut-program-staged.so',
    'checkpoint.program.request', 'shutter.custom.lease',
])
def test_usbapi_execute_api_refuses_other_worker_temp_namespaces(tmp_path, other):
    conn = _connection(tmp_path, {
        other: b'leftover',
        'a7c2.api.result': struct.pack('<q', 0),
        'a7c2.api.stdout': b'{"state":"idle"}',
    })
    conn.camera.read = lambda path, missing=False: None
    with pytest.raises(RuntimeError, match=other.replace('.', r'\.')):
        conn.execute_api('/usr/bin/a7c2-api info')
    assert conn.camera.link.deleted == []


def _make_fat12_cp(payload, fat_entries, *, root_entries=16, sectors=24, fill_root=False):
    raw = bytearray(sectors * 512)
    struct.pack_into('<H', raw, 11, 512)
    raw[13] = 1
    struct.pack_into('<H', raw, 14, 1)
    raw[16] = 1
    struct.pack_into('<H', raw, 17, root_entries)
    struct.pack_into('<H', raw, 19, sectors)
    struct.pack_into('<H', raw, 22, 1)
    raw[38] = 0x29
    raw[54:62] = b'FAT12   '
    raw[510:512] = b'\x55\xaa'
    fat = bytearray(512)
    for idx, val in fat_entries.items():
        at = idx * 3 // 2
        word = int.from_bytes(fat[at:at + 2], 'little')
        if idx & 1:
            word = (word & 0x000f) | ((val & 0xfff) << 4)
        else:
            word = (word & 0xf000) | (val & 0xfff)
        fat[at:at + 2] = word.to_bytes(2, 'little')
    raw[512:1024] = fat
    root_at = 1024
    root_bytes = ((root_entries * 32 + 511) // 512) * 512
    data_at = root_at + root_bytes
    if fill_root:
        for slot in range(root_entries):
            raw[root_at + slot * 32:root_at + slot * 32 + 11] = f'FILL{slot:04d}TXT'.encode('ascii')
            struct.pack_into('<HI', raw, root_at + slot * 32 + 26, 0, 0)
    raw[root_at:root_at + 11] = b'CPAPP-B BIN'
    raw[root_at + 11] = 0x20
    struct.pack_into('<H', raw, root_at + 26, 2)
    struct.pack_into('<I', raw, root_at + 28, len(payload))
    for i in range(0, len(payload), 512):
        cluster = 2 + i // 512
        at = data_at + (cluster - 2) * 512
        raw[at:at + min(512, len(payload) - i)] = payload[i:i + 512]
    return bytes(raw)


def _fwtool_archives():
    import sys
    vendor = str(ROOT / 'src/desktopapp/vendor')
    if vendor not in sys.path:
        sys.path.insert(0, vendor)
    from fwtool.archive import ext2, fat, squashfs
    return ext2, fat, squashfs


def test_fat_cp_validates_entire_chain_before_writing(tmp_path):
    from desktopapp import imageedit
    original = b'A' * 512 + b'B' * 512
    replacement = b'X' * 512 + b'Y' * 512
    rep_path = tmp_path / 'cpapp-b.bin'
    rep_path.write_bytes(replacement)

    # Valid FAT12 chain terminating with 0xff8 succeeds.
    good = tmp_path / 'good.img'
    good.write_bytes(_make_fat12_cp(original, {0: 0xff8, 1: 0xfff, 2: 3, 3: 0xff8}))
    imageedit.fat_cp(good, rep_path)
    _, fat, _ = _fwtool_archives()
    with good.open('rb') as stream:
        entries = {e.path: e.contents.read() for e in fat.readFat(stream)}
    assert entries['/CPAPP-B.BIN'] == replacement

    # Corrupt chains (cyclic, bad cluster 0xff7, truncated, out-of-bounds cluster) must leave image untouched.
    for label, entries_map, match in (
        ('cyclic', {0: 0xff8, 1: 0xfff, 2: 3, 3: 2}, 'Cyclic'),
        ('bad_cluster', {0: 0xff8, 1: 0xfff, 2: 0xff7}, 'Bad cluster'),
        ('truncated', {0: 0xff8, 1: 0xfff, 2: 0xff8}, 'Incomplete'),
        ('oob', {0: 0xff8, 1: 0xfff, 2: 99, 99: 0xff8}, 'exceeds image bounds'),
    ):
        img = tmp_path / f'{label}.img'
        before = _make_fat12_cp(original, entries_map)
        img.write_bytes(before)
        with pytest.raises(ValueError, match=match):
            imageedit.fat_cp(img, rep_path)
        assert img.read_bytes() == before


def test_fat_reader_accepts_ff8_eoc_full_root_and_rejects_cycles():
    import io
    _, fat, _ = _fwtool_archives()
    payload = b'Z' * 700
    full_root_img = _make_fat12_cp(payload, {0: 0xff8, 1: 0xfff, 2: 3, 3: 0xff8}, fill_root=True)
    files = {e.path: e.contents.read() for e in fat.readFat(io.BytesIO(full_root_img))}
    assert files['/CPAPP-B.BIN'] == payload

    cyclic_img = _make_fat12_cp(b'Z' * 1500, {0: 0xff8, 1: 0xfff, 2: 3, 3: 2})
    with pytest.raises(Exception, match='Cyclic'):
        for entry in fat.readFat(io.BytesIO(cyclic_img)):
            if entry.contents is not None:
                entry.contents.read()


def _make_ext2_with_deleted_first_dir_entry(dir_entries, file_data=b'hello-ext2'):
    block_size = 1024
    raw = bytearray(12 * block_size)
    # Superblock at offset 1024 (block 1)
    struct.pack_into('<I', raw, 1024 + 0, 16)    # inodesCount
    struct.pack_into('<I', raw, 1024 + 4, 12)    # blocksCount
    struct.pack_into('<I', raw, 1024 + 24, 0)    # blockSize shift -> 1024
    struct.pack_into('<I', raw, 1024 + 32, 12)   # blocksPerGroup
    struct.pack_into('<I', raw, 1024 + 40, 16)   # inodesPerGroup
    raw[1024 + 56:1024 + 58] = b'\x53\xef'       # magic
    struct.pack_into('<H', raw, 1024 + 88, 128)  # inodeSize
    # Block group descriptor at offset 2048 (block 2): inodeTableBlock = 3
    struct.pack_into('<I', raw, 2048 + 8, 3)
    # Inode 2 (root dir) at block 3 + 128 bytes -> data block 6
    ino2 = 3 * block_size + 1 * 128
    struct.pack_into('<H', raw, ino2 + 0, 0o040755)
    struct.pack_into('<I', raw, ino2 + 4, block_size)
    struct.pack_into('<I', raw, ino2 + 40, 6)
    # Inode 3 (regular file) at block 3 + 256 bytes -> data block 7
    ino3 = 3 * block_size + 2 * 128
    struct.pack_into('<H', raw, ino3 + 0, 0o100644)
    struct.pack_into('<I', raw, ino3 + 4, len(file_data))
    struct.pack_into('<I', raw, ino3 + 40, 7)
    # Directory block 6
    dir_block = bytearray(block_size)
    at = 0
    for inode_no, rec_len, name in dir_entries:
        struct.pack_into('<IHBB', dir_block, at, inode_no, rec_len, len(name), 1)
        dir_block[at + 8:at + 8 + len(name)] = name
        at += rec_len
    raw[6 * block_size:7 * block_size] = dir_block
    raw[7 * block_size:7 * block_size + len(file_data)] = file_data
    return bytes(raw)


def test_ext2_reader_skips_deleted_entries_and_rejects_corrupt_records():
    import io
    ext2, _, _ = _fwtool_archives()

    # First entry deleted (inode=0, rec_len=16), followed by active file (inode=3, rec_len=1008).
    img = _make_ext2_with_deleted_first_dir_entry([(0, 16, b'dead'), (3, 1008, b'keep.bin')], b'ok-data')
    entries = {e.path: (e.contents.read() if e.contents else None) for e in ext2.readExt2(io.BytesIO(img))}
    assert '/keep.bin' in entries and entries['/keep.bin'] == b'ok-data'
    assert '/dead' not in entries

    # Corrupt zero rec_len must raise instead of looping infinitely.
    bad_len = _make_ext2_with_deleted_first_dir_entry([(3, 0, b'x')])
    with pytest.raises(Exception, match='directory entry size'):
        list(ext2.readExt2(io.BytesIO(bad_len)))

    # Truncated data block must raise instead of returning short bytes silently.
    truncated = img[:7 * 1024 + 2]
    with pytest.raises(Exception, match='Truncated ext2'):
        for entry in ext2.readExt2(io.BytesIO(truncated)):
            if entry.contents is not None:
                entry.contents.read()


def test_squashfs_and_updaterimage_reject_zero_length_or_truncated_metadata():
    import io
    from desktopapp import updaterimage
    _, _, squashfs = _fwtool_archives()
    # Valid-looking SquashFS v4 superblock pointing inodeTableStart at zero-length metadata block.
    raw = bytearray(256)
    raw[0:4] = b'hsqs'
    struct.pack_into('<II', raw, 12, 4096, 0)     # blockSize=4096, fragmentEntryCount=0
    struct.pack_into('<HHHHHH', raw, 20, 1, 12, 0, 1, 4, 0)  # zlib, blockLog=12, idCount=1, v4.0
    struct.pack_into('<Q', raw, 32, 0)            # rootInodeRef=0
    struct.pack_into('<Q', raw, 48, 128)          # idTableStart
    struct.pack_into('<Q', raw, 64, 160)          # inodeTableStart (points to 0x0000 header)
    struct.pack_into('<Q', raw, 72, 192)          # directoryTableStart
    struct.pack_into('<Q', raw, 80, 200)          # fragmentTableStart
    struct.pack_into('<Q', raw, 128, 160)         # idTable[0] -> 160 (zero-length metadata block)
    with pytest.raises(Exception, match='Zero-length|Truncated'):
        list(squashfs.readSquashfs(io.BytesIO(bytes(raw))))
    with pytest.raises(ValueError, match='Invalid SquashFS metadata block'):
        updaterimage.fragment_map(bytes(raw), {'/etc/VerificationKey.pem'})


def test_firmwarespace_rejects_corrupt_geometry(tmp_path):
    from desktopapp import firmwarespace
    # Ext2 with absurd block shift (>16)
    bad_ext = bytearray(2048)
    struct.pack_into('<7I', bad_ext, 1024, 100, 100, 5, 30, 40, 1, 30)
    bad_ext[1080:1082] = b'\x53\xef'
    p1 = tmp_path / 'bad_ext.img'
    p1.write_bytes(bad_ext)
    with pytest.raises(ValueError, match='ext2'):
        firmwarespace.inspect(p1)

    # FAT12 with zero sector size
    bad_fat = bytearray(512)
    bad_fat[54:59] = b'FAT12'
    p2 = tmp_path / 'bad_fat.img'
    p2.write_bytes(bad_fat)
    with pytest.raises(ValueError, match='FAT12'):
        firmwarespace.inspect(p2)


def test_dcpexport_tone_handles_high_contrast_and_monochrome_curves():
    import numpy as np
    from looktool import dcpexport
    from looktool.color import srgb_encode

    cases = [
        lambda rgb: np.repeat(np.clip((srgb_encode(rgb[:, :1]) - 0.12) / 0.76, 0, 1), 3, axis=1),
        lambda rgb: np.repeat(np.clip(srgb_encode(rgb[:, :1]) * 1.35, 0, 1), 3, axis=1),
        lambda rgb: np.repeat(np.where(srgb_encode(rgb[:, :1]) < 0.2, 0.0,
                              np.where(srgb_encode(rgb[:, :1]) > 0.8, 1.0, (srgb_encode(rgb[:, :1]) - 0.2) / 0.6)), 3, axis=1),
        lambda rgb: np.repeat(np.where(srgb_encode(rgb[:, :1]) < 0.5, 0.0, 1.0), 3, axis=1),
    ]
    grid = np.linspace(0, 1, 8193)
    for ref in cases:
        curve, spline = dcpexport._tone(ref)
        assert np.all(np.diff(curve[:, 0]) > 0) and np.all(np.diff(curve[:, 1]) >= 0)
        assert np.allclose(curve[[0, -1]], [[0, 0], [1, 1]], atol=1e-6)
        dense = spline(grid)
        assert dense.min() >= -1e-7 and dense.max() <= 1 + 1e-7 and np.diff(dense).min() >= -1e-7

    with pytest.raises(ValueError, match='Nonfinite'):
        dcpexport._tone(lambda rgb: np.full_like(rgb, np.nan))


def test_ui_scroll_layout_constraints_and_syntax():
    import py_compile
    for rel in ('src/desktopapp/window.py', 'src/desktopapp/lookeditor.py', 'src/desktopapp/installguide.py'):
        py_compile.compile(str(ROOT / rel), doraise=True)
    win_src = (ROOT / 'src/desktopapp/window.py').read_text(encoding='utf-8')
    assert 'looks.setSizeConstraint(W.QLayout.SetMinimumSize)' in win_src
    assert 'custom_box.setSizeConstraint(W.QLayout.SetMinimumSize)' in win_src
    ed_src = (ROOT / 'src/desktopapp/lookeditor.py').read_text(encoding='utf-8')
    assert 'box.setSizeConstraint(W.QLayout.SetMinimumSize)' in ed_src
    guide_src = (ROOT / 'src/desktopapp/installguide.py').read_text(encoding='utf-8')
    assert 'body.layout().invalidate()' in guide_src and 'body.updateGeometry()' in guide_src


def test_command_c_boot_id_validation_and_transaction_hardening(tmp_path):
    cmd_src = (ROOT / 'src/camera_api/command.c').read_text(encoding='utf-8')
    undo_src = (ROOT / 'src/camera_api/look_undo.h').read_text(encoding='utf-8')
    usb_src = (ROOT / 'src/camera_api/usb_command.c').read_text(encoding='utf-8')
    wifi_src = (ROOT / 'src/camera_api/wifi_ssh.c').read_text(encoding='utf-8')
    assert 'sigaction(SIGINT,&action,NULL)' in cmd_src
    assert 'sync_setting_dir("task-directory","task-sync")' in cmd_src
    assert 'O_WRONLY|O_CREAT|O_TRUNC|O_NOFOLLOW|O_CLOEXEC' in cmd_src
    assert 'undo_fd' not in undo_src and 'mkstemp' not in undo_src
    assert 'fcntl(fd,F_DUPFD_CLOEXEC,0)' in undo_src
    assert 'while(tr&&errno==EINTR)' in undo_src
    assert 'int wstatus=0;' in usb_src and '0x8241' in usb_src
    assert 'IFF_LOOPBACK' in wifi_src and 'O_NOFOLLOW|O_CLOEXEC' in wifi_src

    cc = shutil.which('cc')
    if os.name != 'posix' or not cc:
        pytest.skip('A POSIX host C compiler is required')
    # Reuse a minimal compiled binary to verify empty/whitespace boot_id is rejected on `task`
    # when a task file exists (boot_id is read on non-empty task state).
    cfg = tmp_path / 'boot_cfg.h'
    cfg.write_text(r'''
#ifdef __APPLE__
#define st_mtim st_mtimespec
#ifndef MS_REMOUNT
#define MS_REMOUNT 32
#endif
#ifndef MS_RDONLY
#define MS_RDONLY 1
#endif
#ifndef MS_NOSUID
#define MS_NOSUID 2
#endif
#ifndef MS_NODEV
#define MS_NODEV 4
#endif
#ifndef MS_NOEXEC
#define MS_NOEXEC 8
#endif
#ifndef MS_SYNCHRONOUS
#define MS_SYNCHRONOUS 16
#endif
#ifndef MS_MANDLOCK
#define MS_MANDLOCK 64
#endif
#ifndef MS_NOATIME
#define MS_NOATIME 1024
#endif
#ifndef MS_NODIRATIME
#define MS_NODIRATIME 2048
#endif
#ifndef MS_RELATIME
#define MS_RELATIME (1UL << 21)
#endif
#ifndef ST_NODEV
#define ST_NODEV 4
#endif
#ifndef ST_NOEXEC
#define ST_NOEXEC 8
#endif
#ifndef ST_SYNCHRONOUS
#define ST_SYNCHRONOUS 16
#endif
#ifndef ST_MANDLOCK
#define ST_MANDLOCK 64
#endif
#ifndef ST_NOATIME
#define ST_NOATIME 1024
#endif
#ifndef ST_NODIRATIME
#define ST_NODIRATIME 2048
#endif
#ifndef ST_RELATIME
#define ST_RELATIME (1UL << 21)
#endif
#define mount(s, t, fs, f, d) ((void)(s), (void)(t), (void)(fs), (void)(f), (void)(d), 0)
#endif
#define API_FULL_NATIVE 0
#define API_FIXED_BANK 0
#define API_MENU_ICONS 0
static const unsigned slot_mask = 63, photo_available = 0, sound_available = 0, custom_audio_available = 0;
static const unsigned cp_file_size = 64U, ap_file_size = 64U;
static const struct api_guard look_cp_guards[] = {{0, 1, (const unsigned char[]){0}}};
static const struct api_guard look_ap_guards[] = {{0, 1, (const unsigned char[]){0}}};
static const struct api_guard sound_cp_guards[] = {{0, 1, (const unsigned char[]){0}}};
static const struct api_guard sound_ap_guards[] = {{0, 1, (const unsigned char[]){0}}};
static const struct api_guard custom_ap_guards[] = {{0, 1, (const unsigned char[]){0}}};
struct sound_ap_edit {unsigned offset, size; const unsigned char *before, *after, *previous, *previous2;};
static const struct sound_ap_edit sound_lifecycle_edits[] = {{0, 1, (const unsigned char[]){0}, (const unsigned char[]){0}, 0, 0}};
static const unsigned sound_variant_offset = 0;
static const unsigned char sound_variant_before[] = {0,0,0,0}, sound_variant_after[] = {0,0,0,0};
static const unsigned char sound_front_before[] = {0,0}, sound_mechanical_before[] = {0,0};
static const unsigned table_offset = 0, table_magic = 0, table_layout = 0;
static const unsigned photo_mask_offset = 0, photo_params_offset = 0;
static const unsigned label_ids[] = {0x0200ab2d,0x0200ab2c,0x0200ab2e,0x0200ab2f,0x0200ab30,0x0200ab31};
static const char *name_files[] = {"string_english_horizontal.uxc"};
static const unsigned name_count = 1;
#define SOUND_GATE_SIZE 4
static const unsigned sound_table_offset = 0, sound_gate_offset = 0, sound_front_offset = 0, sound_mechanical_offset = 0;
static const unsigned char sound_tables[][5] = {{0},{0},{0},{0},{0}};
static const unsigned char sound_gates[][SOUND_GATE_SIZE] = {{0},{0},{0},{0},{0}};
static const unsigned sound_flags[] = {0,1,2,3,4};
static const unsigned sound_states = 5;
static const unsigned char sound_front[] = {0,0}, sound_mechanical[] = {0,0};
''', encoding='ascii')
    binary = tmp_path / 'a7c2-api-boot'
    done = subprocess.run([
        cc, '-std=c11', '-Wall', '-Wextra', '-Wno-unused-const-variable', '-Wno-unused-function',
        '-I', str(tmp_path), '-I', str(ROOT / 'src/camera_api'),
        '-DCAMERA_CONFIG="boot_cfg.h"', '-DCAMERA_API_TEST=1',
        str(ROOT / 'src/camera_api/command.c'), '-o', str(binary)
    ], capture_output=True, text=True, timeout=30)
    assert done.returncode == 0, done.stderr
    cam = tmp_path / 'cam'
    (cam / 'setting').mkdir(parents=True)
    (cam / 'tmp_wbshd').mkdir(parents=True)
    (cam / 'proc/sys/kernel/random').mkdir(parents=True)
    (cam / 'setting/a7c2-api.task').write_text('pending_reload 00000000-0000-0000-0000-000000000001 look\n', encoding='ascii')
    env = dict(os.environ, A7C2_TEST_ROOT=str(cam))
    for bad_id in ('\n', 'short\n', 'bad boot id\n'):
        (cam / 'proc/sys/kernel/random/boot_id').write_text(bad_id, encoding='ascii')
        res = subprocess.run([str(binary), 'task'], env=env, capture_output=True, text=True, timeout=5)
        assert res.returncode == 1 and '"error":"boot-id"' in res.stdout, res.stdout + res.stderr


def test_cameraoperations_partial_batch_commit_never_reports_rolled_back(tmp_path):
    import base64
    import json
    from desktopapp import cameraoperations

    look_file = tmp_path / 'sample.a7look'
    look_file.write_text(json.dumps({
        'schema': 'a7c2-creative-look/1',
        'target': {'model': 'ILCE-7CM2', 'firmware': '2.01'},
        'base': 'ST',
        'name': 'Sample',
        'table_format': 'native-5x9x9-s7-planar',
        'table_base64': base64.b64encode(bytes(1215)).decode(),
    }), encoding='utf-8')

    class PartialConn:
        def __init__(self, responses):
            self.responses = list(responses)
        def execute_api(self, command, data=None):
            if command.endswith(' info'):
                return {'state': 'idle', 'api_protocol': 2, 'slots': [1, 2], 'menu_icons_protocol': 2, 'native_look_protocol': 2, 'native_photo': True}
            return self.responses.pop(0)

    # Multi-slot batch where slot 1 commits and slot 2 rolls back must record NEEDS_REVIEW + partial_commits=1.
    ws1 = tmp_path / 'ws-partial'
    conn1 = PartialConn([
        {'state': 'pending_reload'},
        {'state': 'failed', 'error': 'no-space', 'rollback_complete': True},
    ])
    with pytest.raises(RuntimeError, match='no-space'):
        cameraoperations.run('direct_looks_import', {
            'workspace': str(ws1),
            'operations': [
                {'slot': 1, 'action': 'write', 'path': str(look_file), 'name': 'One'},
                {'slot': 2, 'action': 'write', 'path': str(look_file), 'name': 'Two'},
            ],
        }, tmp_path / 'job1', connection=conn1)
    saved1 = json.loads((ws1 / 'command.private.json').read_text(encoding='utf-8'))
    assert saved1['phase'] == 'NEEDS_REVIEW' and saved1['partial_commits'] == 1

    # Single-slot rollback with zero prior commits still records ROLLED_BACK.
    ws2 = tmp_path / 'ws-single'
    conn2 = PartialConn([{'state': 'failed', 'error': 'no-space', 'rollback_complete': True}])
    with pytest.raises(RuntimeError, match='no-space'):
        cameraoperations.run('direct_looks_import', {
            'workspace': str(ws2),
            'operations': [{'slot': 1, 'action': 'write', 'path': str(look_file), 'name': 'One'}],
        }, tmp_path / 'job2', connection=conn2)
    saved2 = json.loads((ws2 / 'command.private.json').read_text(encoding='utf-8'))
    assert saved2['phase'] == 'ROLLED_BACK' and 'partial_commits' not in saved2


@pytest.mark.parametrize('task_state,task_operation', [('pending_reload', 'sound'), ('pending_reload', 'look'), ('idle', '')])
def test_cameraoperations_preserves_unresolved_write_during_status_checks(tmp_path, task_state, task_operation):
    import json
    from desktopapp import cameraoperations

    record = tmp_path / 'command.private.json'
    previous = dict(schema='a7c2-camera-api-job/1', phase='NEEDS_REVIEW',
                    pending=dict(operation='look', arguments=[1, 'Previous']))
    record.write_text(json.dumps(previous), encoding='utf-8')
    observed = dict(state=task_state, operation=task_operation)
    calls = []

    class Channel:
        def execute_api(self, command, data=None):
            calls.append(command.split()[1:])
            return dict(observed, api_protocol=2, sound_operations=['on'])

    args = dict(workspace=str(tmp_path))
    first = cameraoperations.run('sound_on', args, tmp_path, connection=Channel())
    assert first['phase'] == 'NEEDS_REVIEW' and first['write_resubmitted'] is False
    result = cameraoperations.run('api_task', args, tmp_path, connection=Channel())
    last = cameraoperations.run('sound_on', args, tmp_path, connection=Channel())
    assert last['phase'] == 'NEEDS_REVIEW' and last['write_resubmitted'] is False
    assert calls == [['task'], ['task'], ['task']]
    assert result['phase'] == 'NEEDS_REVIEW' and result['pending'] == previous['pending']
    assert result['observed_task']['state'] == task_state
    assert json.loads(record.read_text(encoding='utf-8')) == last


@pytest.mark.parametrize('phase', ['ATTEMPTED', 'REPLIED', 'NEEDS_REVIEW'])
@pytest.mark.parametrize('previous_key', ['previous_look_update', 'previous_sound_update'])
def test_unresolved_ssh_write_blocks_new_workspace_before_connect(tmp_path, monkeypatch, phase, previous_key):
    import json
    from desktopapp import cameraoperations, sshupdates

    prior = tmp_path / 'previous'
    prior.mkdir()
    record = prior / 'command.private.json'
    original = json.dumps(dict(schema='a7c2-camera-api-job/1', phase=phase))
    record.write_text(original, encoding='utf-8')

    def no_connection(*args, **kwargs):
        pytest.fail('Evidently unresolved SSH writes must stop before connection')

    monkeypatch.setattr(sshupdates, 'Connection', no_connection)
    for action in ('ssh_save_looks', 'ssh_sound_switch'):
        with pytest.raises(RuntimeError, match='上次写入结果仍待核对'):
            cameraoperations.run(action, {previous_key: str(prior), 'workspace': str(tmp_path / 'new')}, tmp_path)
    assert record.read_text(encoding='utf-8') == original
    assert not (tmp_path / 'new').exists()


@pytest.mark.parametrize('legacy_record',[False,True])
def test_ssh_busy_allows_a_new_explicit_write(tmp_path,legacy_record):
    import json
    from desktopapp import cameraoperations

    calls=[]
    responses=[{'state':'failed','error':'busy'},{'state':'pending_reload'}]

    class Channel:
        def execute_api(self,command,data=None):
            operation=command.split()[1]
            calls.append(operation)
            if operation=='info':
                return dict(state='idle',api_protocol=2,sound_operations=['on'])
            return responses.pop(0)

    args=dict(workspace=tmp_path/'previous',selection='electronic',enabled=True)
    with pytest.raises(RuntimeError,match='busy'):
        cameraoperations.run('ssh_sound_switch',args,tmp_path,connection=Channel())
    assert calls==['info','sound']
    record=args['workspace']/'command.private.json'
    saved=json.loads(record.read_text(encoding='utf-8'))
    assert saved['phase']=='NOT_STARTED'
    if legacy_record:
        saved['phase']='NEEDS_REVIEW'
        record.write_text(json.dumps(saved),encoding='utf-8')
    result=cameraoperations.run('ssh_sound_switch',
        dict(args,workspace=tmp_path/'next',previous_sound_update=args['workspace']),tmp_path,connection=Channel())
    assert result['phase']=='AWAITING_RELOAD'
    assert calls==['info','sound','info','sound']


def test_ssh_busy_does_not_release_a_partially_written_batch(tmp_path):
    import json
    from desktopapp import cameraoperations

    record=tmp_path/'command.private.json'
    record.write_text(json.dumps(dict(phase='NEEDS_REVIEW',pending=None,partial_commits=1,results=[
        dict(response=dict(state='pending_reload')),
        dict(response=dict(state='failed',error='busy')),
    ])),encoding='utf-8')
    with pytest.raises(RuntimeError,match='仍待核对'):
        cameraoperations.require_resolved_previous_ssh(dict(previous_look_update=tmp_path))


def test_sshupdates_remounts_ro_on_staging_error_and_rejects_abnormal_api_exit(tmp_path, monkeypatch):
    import json
    from desktopapp import sshupdates

    class FailStageConn:
        def __init__(self):
            self.commands = []
        def read(self, path, missing=False):
            if path == '/proc/sys/kernel/random/boot_id':
                return b'00000000-0000-0000-0000-000000000001\n'
            if path == '/proc/self/mounts':
                return b'device /cp vfat ro 0 0\n'
            return b'old CP'
        def execute(self, command, data=None):
            self.commands.append(command)
            if data is not None:
                raise RuntimeError('disk full during staging')
            return b''

    folder = tmp_path / 'pkg'
    sshupdates.save_package({'/cp/cpapp-b.bin': (b'old CP', b'new CP')}, folder, 'looks', source_baseline=tmp_path / 'base')
    conn = FailStageConn()
    with pytest.raises(RuntimeError, match='disk full'):
        sshupdates.apply(folder, conn)
    assert 'mount -o remount,rw /cp' in conn.commands
    assert 'mount -o remount,ro /cp' in conn.commands
    assert not any(c.startswith('rmdir ') for c in conn.commands)
    state = json.loads((folder / 'update.private.json').read_text(encoding='utf-8'))
    assert state['phase'] == 'NEEDS_REVIEW'
    assert any(e.get('event') == 'remounted_ro_after_error' for e in state['journal'])

    # execute_api must reject abnormal exit codes (e.g. 255 / 139) even with failed JSON payload.
    ssh_conn = sshupdates.Connection.__new__(sshupdates.Connection)
    ssh_conn.command = ['ssh', 'fixture']
    monkeypatch.setattr(subprocess, 'run', lambda *a, **k: subprocess.CompletedProcess([], 255, b'{"state":"failed"}', b'connection dropped'))
    with pytest.raises(RuntimeError, match='exit status'):
        ssh_conn.execute_api('/usr/bin/a7c2-api info')


def test_write_json_removes_temporary_file_on_serialization_failure(tmp_path):
    from desktopapp.paths import write_json
    target = tmp_path / 'state.json'
    with pytest.raises(TypeError):
        write_json(target, {'bad': object()})
    assert list(tmp_path.iterdir()) == []


def test_shutter_audio_capacity_fade_volume_and_codec_guards(tmp_path, monkeypatch):
    import math
    import sys
    shutter_dir = str(ROOT / 'src/shutter_sound')
    if shutter_dir not in sys.path:
        sys.path.insert(0, shutter_dir)
    import media
    import native_codec

    # 1. Capacity cap matches camera/command.c (51136 bytes = 51200 - 64-byte closing silence).
    assert media.MAX_NATIVE_BYTES == 51136
    tiny_wav = tmp_path / 'tiny.wav'
    native_codec.write_wav(tiny_wav, [12000, -12000], 24000)
    monkeypatch.setattr(native_codec, 'candidate', lambda *a, **k: (bytes(51200), [0], {}))
    with pytest.raises(ValueError, match='capacity'):
        media.convert(tiny_wav, tmp_path / 'out-over', peak=0.3)
    assert not (tmp_path / 'out-over').exists()
    monkeypatch.undo()

    # 2. 2-sample non-silent clip must survive edge fade without zeroing out every sample.
    conv_dir = tmp_path / 'out-tiny'
    report = media.convert(tiny_wav, conv_dir, peak=0.3)
    assert 0 < report['encoded_bytes'] <= 51136

    # 3. Huge positive dB clamps cleanly at +60 dB instead of raising OverflowError; NaN/Inf rejected.
    vol_dir = tmp_path / 'out-loud'
    loud = media.adjust_volume(conv_dir, vol_dir, decibels=10000)
    assert loud['volume_gain_db'] == 60.0 and math.isfinite(loud['requested_peak'])
    with pytest.raises(ValueError, match='finite'):
        media.adjust_volume(conv_dir, tmp_path / 'out-nan', decibels=float('nan'))

    # 4. native_codec rejects zero source_rate and zero-energy resampled output cleanly.
    monkeypatch.setattr(native_codec, 'read_wav', lambda _p: ([1000, -1000], 0))
    with pytest.raises(ValueError, match='positive rate'):
        native_codec.candidate(tiny_wav)

    import numpy as np
    import scipy.signal
    monkeypatch.setattr(native_codec, 'read_wav', lambda _p: ([1000, -1000], 24000))
    monkeypatch.setattr(scipy.signal, 'resample_poly', lambda arr, up, down: np.zeros(4, dtype=float))
    with pytest.raises(ValueError, match='empty or silent'):
        native_codec.candidate(tiny_wav)


def test_iconfile_handles_cjk_fallback_and_corrupt_fonts(tmp_path):
    from pathlib import Path
    from looktool import iconfile

    # Corrupt font passed explicitly raises ValueError cleanly (not raw OSError).
    bad_font = tmp_path / 'bad.ttf'
    bad_font.write_bytes(b'not-a-truetype-font')
    with pytest.raises(ValueError):
        iconfile.from_text('ST', font=str(bad_font))

    # On macOS (and Linux/Windows systems with CJK fallback fonts), CJK icon text renders cleanly.
    cjk_paths = [
        '/System/Library/Fonts/Hiragino Sans GB.ttc',
        '/System/Library/Fonts/STHeiti Medium.ttc',
        '/System/Library/Fonts/PingFang.ttc',
        '/System/Library/Fonts/Supplemental/Songti.ttc',
        'C:/Windows/Fonts/msyh.ttc',
        '/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc',
    ]
    if any(Path(p).is_file() for p in cjk_paths):
        icon = iconfile.from_text('胶片')
        pixels = iconfile.mask(icon)
        assert icon['label'] == '胶片' and len(pixels) == 494 and any(pixels)


def test_screenreader_backup_and_recovery_zip_bounds_and_cleanup(tmp_path, monkeypatch):
    import json
    from zipfile import ZipFile, ZIP_DEFLATED
    from desktopapp import backup, recovery, screenreader

    # 1. Oversized manifest.json in voice backup is rejected before json.loads.
    big_manifest_zip = tmp_path / 'big-manifest.zip'
    with ZipFile(big_manifest_zip, 'w', compression=ZIP_DEFLATED) as zf:
        zf.writestr('manifest.json', b' ' * 70000)
    with pytest.raises(ValueError, match='manifest'):
        screenreader.from_backup(big_manifest_zip, cache=tmp_path / 'cache1')

    # 2. Spoofed voice entry (decompressed bytes exceed or fall short of declared entry.file_size) and duplicates are rejected.
    import io
    voice_zip = tmp_path / 'spoof-voice.zip'
    files = {}
    with ZipFile(voice_zip, 'w', compression=ZIP_DEFLATED) as zf:
        for name in screenreader.NAMES:
            data = b'A' * 16
            zf.writestr(name, data)
            files[name] = {'bytes': 16, 'sha256': '0' * 64}
        zf.writestr('manifest.json', json.dumps({
            'schema': 'a7c2-voice-backup/1', 'model': 'ILCE-7CM2', 'version': '2.01',
            'identity': {'model': 'ILCE-7CM2'}, 'files': files,
        }))
    orig_open = ZipFile.open
    def over_open(self, name, *a, **k):
        if getattr(name, 'filename', name) == screenreader.NAMES[0]:
            return io.BytesIO(b'A' * 32)
        return orig_open(self, name, *a, **k)
    monkeypatch.setattr(ZipFile, 'open', over_open)
    with pytest.raises(ValueError, match='exceeds its declared size'):
        screenreader.from_backup(voice_zip, cache=tmp_path / 'cache2')
    def short_open(self, name, *a, **k):
        if getattr(name, 'filename', name) == screenreader.NAMES[0]:
            return io.BytesIO(b'A' * 8)
        return orig_open(self, name, *a, **k)
    monkeypatch.setattr(ZipFile, 'open', short_open)
    with pytest.raises(ValueError, match='Incomplete voice backup entry'):
        screenreader.from_backup(voice_zip, cache=tmp_path / 'cache3')
    monkeypatch.setattr(ZipFile, 'open', orig_open)

    dup_zip = tmp_path / 'dup-voice.zip'
    with ZipFile(dup_zip, 'w', compression=ZIP_DEFLATED) as zf:
        for name in screenreader.NAMES:
            zf.writestr(name, b'A' * 16)
        zf.writestr(screenreader.NAMES[0], b'A' * 16)
        zf.writestr('manifest.json', json.dumps({
            'schema': 'a7c2-voice-backup/1', 'model': 'ILCE-7CM2', 'version': '2.01',
            'identity': {'model': 'ILCE-7CM2'}, 'files': files,
        }))
    with pytest.raises(ValueError, match='Incomplete voice-guide backup'):
        screenreader.from_backup(dup_zip, cache=tmp_path / 'cache4')

    # 3. backup.voice_archive cleans up its .pending.zip temp file on mid-way camera failure and rejects overwrite.
    class FailingCamera:
        def __init__(self):
            self.calls = 0
        def read(self, path, missing=False):
            self.calls += 1
            return b'ok' if self.calls == 1 else None
    dest = tmp_path / 'voice-resources.private.zip'
    with pytest.raises(ValueError, match='语音包备份未完成'):
        backup.voice_archive(FailingCamera(), dest, {'model': 'ILCE-7CM2'})
    assert not list(tmp_path.glob('*.pending.zip')) and not dest.exists()
    dest.write_bytes(b'existing')
    with pytest.raises(FileExistsError):
        backup.voice_archive(FailingCamera(), dest, {'model': 'ILCE-7CM2'})

    # 4. recovery.discover survives a corrupted recovery-index.private.json; describe rejects oversized manifest.
    monkeypatch.setenv('A7C2_DESKTOP_DATA', str(tmp_path / 'appdata'))
    (tmp_path / 'appdata').mkdir(parents=True)
    (tmp_path / 'appdata/recovery-index.private.json').write_text('{corrupt json', encoding='utf-8')
    assert recovery.discover([]) == []
    oversize_cp = tmp_path / 'checkpoint.private.zip'
    with ZipFile(oversize_cp, 'w', compression=ZIP_DEFLATED) as zf:
        zf.writestr('manifest.json', b' ' * (1024 * 1024 + 32))
    with pytest.raises(ValueError, match='manifest'):
        recovery.describe(oversize_cp)


def test_macos_authorization_status_race_and_lstat_ownership(tmp_path, monkeypatch):
    import json
    from pathlib import Path
    from desktopapp.platforms import macos_authorization as ma

    # 1. Worker finishes writing SUCCEEDED right between reading RUNNING and alive(pid) returning False.
    status = tmp_path / 'status.private.json'
    exit_file = tmp_path / 'authorization.exit'
    status.write_text(json.dumps({'phase': 'RUNNING', 'pid': 999999}), encoding='utf-8')
    monkeypatch.setattr(ma.time, 'sleep', lambda _s: None)
    def fake_alive(_pid):
        status.write_text(json.dumps({'phase': 'SUCCEEDED'}), encoding='utf-8')
        return False
    monkeypatch.setattr(ma, 'alive', fake_alive)
    assert ma.wait_for_worker(status, exit_file)['phase'] == 'SUCCEEDED'

    # 2. Transient corrupt/partial JSON during write recovers cleanly without crashing.
    reads = iter(['{partial', json.dumps({'phase': 'FAILED', 'error': 'x'})])
    orig_read = Path.read_text
    def flaky_read(self, *a, **k):
        if self == status:
            return next(reads)
        return orig_read(self, *a, **k)
    monkeypatch.setattr(Path, 'read_text', flaky_read)
    assert ma.wait_for_worker(status, exit_file)['phase'] == 'FAILED'
    monkeypatch.setattr(Path, 'read_text', orig_read)

    # 3. return_ownership uses lstat (never follows symlinks) and skips vanished files.
    work = tmp_path / 'work'
    work.mkdir()
    outside = tmp_path / 'outside.txt'
    outside.write_text('keep', encoding='utf-8')
    link = work / 'link.txt'
    link.symlink_to(outside)
    vanished = work / 'temp.new'
    vanished.write_text('bye', encoding='utf-8')
    chowned = []
    orig_lstat = os.lstat
    def fake_lstat(p):
        if Path(p) == vanished:
            raise FileNotFoundError(p)
        return orig_lstat(p)
    monkeypatch.setattr(os, 'lstat', fake_lstat)
    monkeypatch.setattr(os, 'chown', lambda p, u, g, **k: chowned.append(Path(p)))
    monkeypatch.setenv('A7C2_DESKTOP_DATA', str(tmp_path / 'data'))
    ma.return_ownership({'job_dir': str(tmp_path / 'job'), 'arguments': {'workspace': str(work)}}, 501, 20)
    assert outside not in chowned and link not in chowned


def test_fdat_block_and_filepart_bounds(monkeypatch):
    import io
    import sys
    import types

    vendor = str(ROOT / 'src/desktopapp/vendor')
    if vendor not in sys.path:
        sys.path.insert(0, vendor)
    from fwtool.io import FilePart

    # FilePart rejects negative offset/size and never reads past EOF when offset > file length.
    buf = io.BytesIO(b'0123456789')
    with pytest.raises(ValueError):
        FilePart(buf, -1, 4)
    with pytest.raises(ValueError):
        FilePart(buf, 0, -2)
    past = FilePart(buf, 999)
    assert past.size == 0 and past.read(5) == b'' and past.read() == b''

    # Exercise BlockCrypter and AesCbcCrypter bounds even without PyCryptodome installed.
    injected = []
    if 'Cryptodome' not in sys.modules and 'Crypto' not in sys.modules:
        try:
            import Cryptodome  # noqa: F401
        except ImportError:
            stub_root = types.ModuleType('Cryptodome')
            stub_cipher = types.ModuleType('Cryptodome.Cipher')
            stub_aes = types.ModuleType('Cryptodome.Cipher.AES')
            class _FakeAes:
                MODE_ECB = 1
                MODE_CBC = 2
                @staticmethod
                def new(*a, **k):
                    return _FakeAes()
                def decrypt(self, d):
                    return d
                def encrypt(self, d):
                    return d
            stub_cipher.AES = _FakeAes
            stub_hash = types.ModuleType('Cryptodome.Hash')
            stub_hash.SHA = object()
            stub_util = types.ModuleType('Cryptodome.Util')
            stub_strxor = types.ModuleType('Cryptodome.Util.strxor')
            stub_strxor.strxor = lambda a, b: bytes(x ^ y for x, y in zip(a, b))
            for name, mod in (
                ('Cryptodome', stub_root), ('Cryptodome.Cipher', stub_cipher),
                ('Cryptodome.Cipher.AES', stub_aes), ('Cryptodome.Hash', stub_hash),
                ('Cryptodome.Util', stub_util), ('Cryptodome.Util.strxor', stub_strxor),
            ):
                sys.modules[name] = mod
                injected.append(name)
    try:
        from fwtool.sony import fdat
        bc = fdat.BlockCrypter(1024)
        bc.isLastBlock = True
        with pytest.raises(fdat.BlockCryptException, match='block size'):
            bc.unpackBlock(b'\x00' * 100)
        # Valid checksum but payload size = 1021 > encryptBlockSize (1020) must raise BlockCryptException.
        body = struct.pack('<H', 0x8000 | 1021) + b'\x00' * 1020
        bad_size = struct.pack('<H', bc._calcSum(body)) + body
        with pytest.raises(fdat.BlockCryptException, match='payload size'):
            bc.unpackBlock(bad_size)
        # Truncated encrypted stream raises BlockCryptException before decryptBlock is called.
        stream = bc.decrypt(io.BytesIO(b'\x00' * 100))
        with pytest.raises(fdat.BlockCryptException, match='block size'):
            stream.read()
        # AesCbcCrypter rejects short (< 0x110) and non-block-aligned files with BlockCryptException.
        cbc = fdat.AesCbcCrypter(b'\x00' * 16, b'\x00' * 16)
        with pytest.raises(fdat.BlockCryptException, match='Invalid FDAT size'):
            cbc.decrypt(io.BytesIO(b'short'))
        with pytest.raises(fdat.BlockCryptException, match='Invalid FDAT size'):
            cbc.decrypt(io.BytesIO(b'\x00' * (0x110 + 512)))
    finally:
        for name in injected:
            sys.modules.pop(name, None)
        if injected:
            sys.modules.pop('fwtool.sony.fdat', None)


def test_devicelock_backupstore_and_imagebank_hardening(tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT / 'src/vertical'))
    from looktool import backupstore, devicelock
    from verticaltool import imagebank

    # 1. DeviceLock closes stream even if unlock raises OSError.
    lock_path = tmp_path / 'dev.lock'
    lock = devicelock.DeviceLock(lock_path)
    lock.__enter__()
    stream = lock.stream
    if os.name != 'nt':
        import fcntl
        orig_flock = fcntl.flock
        def fail_unlock(fd, op):
            if op == fcntl.LOCK_UN:
                raise OSError('unlock failed')
            return orig_flock(fd, op)
        monkeypatch.setattr(fcntl, 'flock', fail_unlock)
        with pytest.raises(OSError, match='unlock failed'):
            lock.__exit__(None, None, None)
        monkeypatch.setattr(fcntl, 'flock', orig_flock)
    else:
        lock.__exit__(None, None, None)
    assert stream.closed

    # 2. backupstore.write_json and Store._put clean up temporary .new files on error.
    with pytest.raises(TypeError):
        backupstore.write_json(tmp_path / 'bad.json', {'x': object()})
    assert not list(tmp_path.glob('*.new'))

    store = backupstore.Store(tmp_path / 'store', 'a' * 64)
    monkeypatch.setattr(os, 'replace', lambda a, b: (_ for _ in ()).throw(PermissionError('busy')))
    with pytest.raises(PermissionError):
        store._put(b'hello-store')
    assert not list((tmp_path / 'store').rglob('*.new'))

    # 3. imagebank.inspect raises ValueError (never struct.error) on truncated/corrupt headers & records.
    for bad in (
        b'uxd\x07',                                                        # truncated header
        struct.pack('<8sHHI', imagebank.MAGIC, 8, 0, 4 | (4 << 12)),       # truncated index table
        struct.pack('<8sHHI', imagebank.MAGIC, 8, 0, 1 | (2 << 12)) + struct.pack('<HH', 50, 0),  # OOB record
    ):
        with pytest.raises(ValueError):
            imagebank.inspect(bad, 0)

    # imagebank.apply rejects mismatched window lengths or out-of-bounds offsets.
    with pytest.raises(ValueError, match='range outside bank'):
        imagebank.apply(b'abcd', {
            'source_bytes': 4, 'target_bytes': 4, 'append_hex': '',
            'windows': [{'offset': 0, 'before_hex': '61', 'after_hex': '6162'}],
        })


def test_edit_ext2_catches_silent_debugfs_errors_and_verifies_metadata(tmp_path):
    import importlib.util
    import json
    import sys

    spec = importlib.util.spec_from_file_location('test_edit_ext2_mod', ROOT / 'dev/firmware/edit_ext2.py')
    edit_ext2 = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(edit_ext2)

    img = tmp_path / 'usr.img'
    img.write_bytes(b'stub-ext2')
    src = tmp_path / 'wifi-ssh'
    src.write_bytes(b'ELF-payload')
    plan = tmp_path / 'plan.json'
    plan.write_text(json.dumps({
        'image': str(img),
        'files': {'/lib/a7c2-tools/ssh/wifi-ssh': {'source': str(src), 'mode': 0o755}},
    }), encoding='utf-8')

    # Fake debugfs that silently returns exit code 0 while reporting an error on stderr.
    bad_debugfs = tmp_path / 'fake_debugfs_err.sh'
    bad_debugfs.write_text(
        '#!/bin/sh\n'
        'echo "debugfs 1.47.0 (5-Feb-2023)" >&2\n'
        'case "$*" in\n'
        '  *"stat "*) exit 0 ;;\n'
        '  *) echo "mkdir: No space left on device" >&2; exit 0 ;;\n'
        'esac\n',
        encoding='ascii',
    )
    bad_debugfs.chmod(0o755)
    ok_fsck = tmp_path / 'fake_e2fsck.sh'
    ok_fsck.write_text('#!/bin/sh\nexit 0\n', encoding='ascii')
    ok_fsck.chmod(0o755)

    bad_fsck = tmp_path / 'bad_e2fsck.sh'
    bad_fsck.write_text('#!/bin/sh\nexit 4\n', encoding='ascii')
    bad_fsck.chmod(0o755)
    with pytest.raises(ValueError, match='Source image failed'):
        edit_ext2.main(plan, debugfs=tmp_path / 'must-not-run', e2fsck=bad_fsck)
    assert img.read_bytes() == b'stub-ext2'

    with pytest.raises(ValueError, match='No space left'):
        edit_ext2.main(plan, debugfs=bad_debugfs, e2fsck=ok_fsck)

    # Fake debugfs that creates entries and applies set_inode_field, then verifies dir=0755/0/0 and file=0755/0/0.
    state_file = tmp_path / 'fs_state.json'
    state_file.write_text('{}', encoding='utf-8')
    good_debugfs = tmp_path / 'fake_debugfs_ok.py'
    good_debugfs.write_text(
        f'#!{sys.executable}\n'
        'import json, posixpath, sys\n'
        f'STATE = {str(state_file)!r}\n'
        'args = sys.argv[1:]\n'
        'cmds = [args[args.index("-R") + 1]] if "-R" in args else [l.strip() for l in sys.stdin.read().splitlines() if l.strip() and l.strip() != "quit"]\n'
        'sys.stderr.write("debugfs 1.47.0 (5-Feb-2023)\\n")\n'
        'db = json.loads(open(STATE).read())\n'
        'cwd = "/"\n'
        'def full(p): return p if p.startswith("/") else posixpath.normpath(posixpath.join(cwd, p))\n'
        'for cmd in cmds:\n'
        '    if cmd.startswith("cd "):\n'
        '        target = full(cmd.split(\'"\')[1])\n'
        '        if target != "/" and target not in db:\n'
        '            sys.stderr.write(f"cd: File not found by ext2_lookup {target}\\n")\n'
        '            break\n'
        '        cwd = target\n'
        '    elif cmd.startswith("stat "):\n'
        '        p = full(cmd.split(\'"\')[1])\n'
        '        if p in db:\n'
        '            e = db[p]\n'
        '            print(f"Inode: 10   Type: {e[\'kind\']}    Mode:  {e[\'mode\']:04o}   Flags: 0x0")\n'
        '            print(f"User:     {e[\'uid\']}   Group:     {e[\'gid\']}   Size: {e[\'size\']}")\n'
        '    elif cmd.startswith("mkdir "):\n'
        '        p = full(cmd.split(\'"\')[1])\n'
        '        db[p] = {"kind": "directory", "mode": 0o700, "uid": 501, "gid": 20, "size": 1024}\n'
        '    elif cmd.startswith("write "):\n'
        '        parts = cmd.split(\'"\')\n'
        '        src_path, dst_path = parts[1], full(parts[3])\n'
        '        db[dst_path] = {"kind": "regular", "mode": 0o600, "uid": 501, "gid": 20, "size": len(open(src_path, "rb").read())}\n'
        '    elif cmd.startswith("set_inode_field "):\n'
        '        p = full(cmd.split(\'"\')[1])\n'
        '        tail = cmd.split(\'"\')[2].strip().split()\n'
        '        field, val = tail[0], int(tail[1])\n'
        '        if field == "mode": db[p]["mode"] = val & 0o7777\n'
        '        elif field == "uid": db[p]["uid"] = val\n'
        '        elif field == "gid": db[p]["gid"] = val\n'
        'open(STATE, "w").write(json.dumps(db))\n',
        encoding='utf-8',
    )
    good_debugfs.chmod(0o755)

    edit_ext2.main(plan, debugfs=good_debugfs, e2fsck=ok_fsck)
    db = json.loads(state_file.read_text(encoding='utf-8'))
    assert db['/lib'] == {'kind': 'directory', 'mode': 0o755, 'uid': 0, 'gid': 0, 'size': 1024}
    assert db['/lib/a7c2-tools'] == {'kind': 'directory', 'mode': 0o755, 'uid': 0, 'gid': 0, 'size': 1024}
    assert db['/lib/a7c2-tools/ssh'] == {'kind': 'directory', 'mode': 0o755, 'uid': 0, 'gid': 0, 'size': 1024}
    assert db['/lib/a7c2-tools/ssh/wifi-ssh'] == {'kind': 'regular', 'mode': 0o755, 'uid': 0, 'gid': 0, 'size': len(b'ELF-payload')}


def _build_minimal_ext2(path, *, files_spec):
    """Build a valid minimal rev-1 1024-byte-block ext2 image with direct + single-indirect files.

    files_spec: list of dicts with keys: name, data (bytes), mode (default 0o100755),
                links (default 1), sparse_block (optional logical block index to zero-ptr).
    All files are placed under /lib/<name>.
    """
    bsize = 1024
    blocks_count = 256
    inodes_count = 64
    inode_size = 128
    img = bytearray(blocks_count * bsize)
    # Superblock at offset 1024 (block 1)
    sb = 1024
    struct.pack_into('<11I', img, sb,
        inodes_count, blocks_count, 0, 100, 32,
        1, 0, 0, 8192, 8192, inodes_count)
    struct.pack_into('<H', img, sb + 56, 0xEF53)   # s_magic
    struct.pack_into('<I', img, sb + 76, 1)        # s_rev_level = 1
    struct.pack_into('<I', img, sb + 84, 11)       # s_first_ino
    struct.pack_into('<H', img, sb + 88, inode_size)
    struct.pack_into('<3I', img, sb + 92, 0x38, 0x2, 0x3)  # compat, incompat(FILETYPE), ro_compat
    # Block group descriptor at block 2 (offset 2048): inode table at block 5 (blocks 5..12 = 8 KiB = 64*128B)
    bgd = 2048
    struct.pack_into('<3I', img, bgd, 3, 4, 5)
    inode_table_off = 5 * bsize

    def write_inode(ino, *, mode, size, links, blocks_ptrs, uid=0, gid=0, flags=0):
        off = inode_table_off + (ino - 1) * inode_size
        struct.pack_into('<HHII', img, off, mode, uid, size, 0)
        struct.pack_into('<HH', img, off + 24, gid, links)
        struct.pack_into('<I', img, off + 32, flags)
        padded = list(blocks_ptrs) + [0] * (15 - len(blocks_ptrs))
        struct.pack_into('<15I', img, off + 40, *padded[:15])

    def pack_dir(entries):
        buf = bytearray()
        for idx, (ino, ftype, name) in enumerate(entries):
            raw_name = name.encode('ascii')
            rec_len = (8 + len(raw_name) + 3) & ~3
            if idx == len(entries) - 1:
                rec_len = bsize - len(buf)
            buf += struct.pack('<IHBB', ino, rec_len, len(raw_name), ftype)
            buf += raw_name + bytes(rec_len - 8 - len(raw_name))
        assert len(buf) == bsize
        return bytes(buf)

    # Block 20: root dir ('/' -> inode 2), Block 21: '/lib' dir (inode 12)
    img[20 * bsize:21 * bsize] = pack_dir([(2, 2, '.'), (2, 2, '..'), (12, 2, 'lib')])
    write_inode(2, mode=0o040755, size=bsize, links=3, blocks_ptrs=[20])

    lib_entries = [(12, 2, '.'), (2, 2, '..')]
    next_blk = 22
    meta = {}
    for idx, spec in enumerate(files_spec):
        ino = 13 + idx
        name = spec['name']
        data = spec['data']
        mode = spec.get('mode', 0o100755)
        links = spec.get('links', 1)
        sparse_idx = spec.get('sparse_block')
        needed = (len(data) + bsize - 1) // bsize
        data_blks = []
        for logical in range(needed):
            if sparse_idx is not None and logical == sparse_idx:
                data_blks.append(0)
                continue
            blk = next_blk
            next_blk += 1
            chunk = data[logical * bsize:(logical + 1) * bsize]
            img[blk * bsize:blk * bsize + len(chunk)] = chunk
            if len(chunk) < bsize:
                # Non-zero slack sentinel past EOF to verify in-place overwrite stays strictly within size
                img[blk * bsize + len(chunk):(blk + 1) * bsize] = b'\x5a' * (bsize - len(chunk))
            data_blks.append(blk)
        ptrs = [0] * 15
        for i in range(min(12, len(data_blks))):
            ptrs[i] = data_blks[i]
        indirect_blk = None
        if len(data_blks) > 12:
            indirect_blk = next_blk
            next_blk += 1
            for j, blk in enumerate(data_blks[12:]):
                struct.pack_into('<I', img, indirect_blk * bsize + j * 4, blk)
            ptrs[12] = indirect_blk
        write_inode(ino, mode=mode, size=len(data), links=links, blocks_ptrs=ptrs)
        lib_entries.append((ino, 1, name))
        meta['/lib/' + name] = dict(ino=ino, blocks=data_blks, indirect=indirect_blk, size=len(data), mode=mode & 0o7777)

    img[21 * bsize:22 * bsize] = pack_dir(lib_entries)
    write_inode(12, mode=0o040755, size=bsize, links=2, blocks_ptrs=[21])
    path.write_bytes(img)
    return meta


def test_edit_ext2_inplace_preserves_layout_for_same_size_regular_file_and_falls_back_safely(tmp_path):
    import importlib.util
    import json
    import sys

    sys.path.insert(0, str(ROOT / 'src/desktopapp/vendor'))
    from fwtool.archive import ext2

    spec = importlib.util.spec_from_file_location('test_edit_ext2_inplace_mod', ROOT / 'dev/firmware/edit_ext2.py')
    edit_ext2 = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(edit_ext2)

    orig_app = bytes((i * 19 + 3) & 0xff for i in range(18 * 1024 + 333))  # 19 blocks (direct + single-indirect + partial tail)
    new_app = bytes((i * 41 + 9) & 0xff for i in range(len(orig_app)))
    orig_hard = b'H' * 2048
    new_hard = b'h' * 2048
    orig_sparse = b'S' * 1024 + b'\x00' * 1024 + b'T' * 500
    new_sparse = b'X' * len(orig_sparse)
    orig_resize = b'R' * 1500
    new_resize = b'Q' * 2500

    img = tmp_path / 'usr.img'
    layout = _build_minimal_ext2(img, files_spec=[
        dict(name='appFw.so', data=orig_app, mode=0o100755, links=1),
        dict(name='hardlink.bin', data=orig_hard, mode=0o100644, links=2),
        dict(name='sparse.bin', data=orig_sparse, mode=0o100644, links=1, sparse_block=1),
        dict(name='resized.bin', data=orig_resize, mode=0o100644, links=1),
    ])
    orig_img_bytes = img.read_bytes()

    src_app = tmp_path / 'appFw.so'
    src_app.write_bytes(new_app)
    src_hard = tmp_path / 'hardlink.bin'
    src_hard.write_bytes(new_hard)
    src_sparse = tmp_path / 'sparse.bin'
    src_sparse.write_bytes(new_sparse)
    src_resize = tmp_path / 'resized.bin'
    src_resize.write_bytes(new_resize)

    log_file = tmp_path / 'debugfs_calls.json'
    log_file.write_text('[]', encoding='utf-8')
    state_file = tmp_path / 'debugfs_state.json'
    state_file.write_text(json.dumps({
        p: {'kind': 'regular', 'mode': info['mode'], 'uid': 0, 'gid': 0, 'size': info['size']}
        for p, info in layout.items()
    }), encoding='utf-8')

    fake_debugfs = tmp_path / 'fake_debugfs_rec.py'
    fake_debugfs.write_text(
        f'#!{sys.executable}\n'
        'import json, posixpath, sys\n'
        f'LOG = {str(log_file)!r}\n'
        f'STATE = {str(state_file)!r}\n'
        'args = sys.argv[1:]\n'
        'cmds = [args[args.index("-R") + 1]] if "-R" in args else [l.strip() for l in sys.stdin.read().splitlines() if l.strip() and l.strip() != "quit"]\n'
        'calls = json.loads(open(LOG).read())\n'
        'db = json.loads(open(STATE).read())\n'
        'cwd = "/"\n'
        'def full(p): return p if p.startswith("/") else posixpath.normpath(posixpath.join(cwd, p))\n'
        'for cmd in cmds:\n'
        '    if cmd.startswith("cd "):\n'
        '        cwd = full(cmd.split(\'"\')[1])\n'
        '        continue\n'
        '    if cmd.startswith("stat "):\n'
        '        p = full(cmd.split(\'"\')[1])\n'
        '        calls.append(f\'stat "{p}"\')\n'
        '        if p in db:\n'
        '            e = db[p]\n'
        '            print(f"Inode: 13   Type: {e[\'kind\']}    Mode:  {e[\'mode\']:04o}   Flags: 0x0")\n'
        '            print(f"User:     {e[\'uid\']}   Group:     {e[\'gid\']}   Size: {e[\'size\']}")\n'
        '    elif cmd.startswith("rm "):\n'
        '        p = full(cmd.split(\'"\')[1])\n'
        '        calls.append(f\'rm "{p}"\')\n'
        '        db.pop(p, None)\n'
        '    elif cmd.startswith("write "):\n'
        '        parts = cmd.split(\'"\')\n'
        '        src_path, dst_path = parts[1], full(parts[3])\n'
        '        calls.append(f\'write "{src_path}" "{dst_path}"\')\n'
        '        db[dst_path] = {"kind": "regular", "mode": 0o600, "uid": 501, "gid": 20, "size": len(open(src_path, "rb").read())}\n'
        '    elif cmd.startswith("set_inode_field "):\n'
        '        p = full(cmd.split(\'"\')[1])\n'
        '        tail = cmd.split(\'"\')[2].strip().split()\n'
        '        calls.append(f\'set_inode_field "{p}" {tail[0]} {tail[1]}\')\n'
        '        field, val = tail[0], int(tail[1])\n'
        '        if field == "mode": db[p]["mode"] = val & 0o7777\n'
        '        elif field == "uid": db[p]["uid"] = val\n'
        '        elif field == "gid": db[p]["gid"] = val\n'
        'open(LOG, "w").write(json.dumps(calls))\n'
        'open(STATE, "w").write(json.dumps(db))\n',
        encoding='utf-8',
    )
    fake_debugfs.chmod(0o755)
    ok_fsck = tmp_path / 'fake_e2fsck.sh'
    ok_fsck.write_text('#!/bin/sh\nexit 0\n', encoding='ascii')
    ok_fsck.chmod(0o755)

    plan = tmp_path / 'plan_inplace.json'
    plan.write_text(json.dumps({
        'image': str(img),
        'files': {
            '/lib/appFw.so': {'source': str(src_app), 'mode': 0o755},
            '/lib/hardlink.bin': {'source': str(src_hard), 'mode': 0o644},
            '/lib/sparse.bin': {'source': str(src_sparse), 'mode': 0o644},
            '/lib/resized.bin': {'source': str(src_resize), 'mode': 0o644},
        },
    }), encoding='utf-8')

    edit_ext2.main(plan, debugfs=fake_debugfs, e2fsck=ok_fsck)

    calls = json.loads(log_file.read_text(encoding='utf-8'))
    # /lib/appFw.so must be overwritten in-place without debugfs rm/write/set_inode_field.
    assert not any(c.startswith(('rm ', 'write ', 'set_inode_field ')) and '/lib/appFw.so' in c for c in calls), calls
    # Hard-linked, sparse, and resized files MUST fall back to debugfs rm + write.
    for fallback_target in ('/lib/hardlink.bin', '/lib/sparse.bin', '/lib/resized.bin'):
        assert any(c.startswith('rm ') and fallback_target in c for c in calls), (fallback_target, calls)
        assert any(c.startswith('write ') and fallback_target in c for c in calls), (fallback_target, calls)

    # Independent ext2 readback must read exact new /lib/appFw.so bytes, and no other bytes in img changed!
    after_img_bytes = img.read_bytes()
    with img.open('rb') as stream:
        entries = {e.path: e.contents.read() for e in ext2.readExt2(stream) if e.contents is not None}
    assert entries['/lib/appFw.so'] == new_app
    # Every byte outside /lib/appFw.so's exact data ranges (including partial-block slack) must be untouched.
    app_blks = layout['/lib/appFw.so']['blocks']
    allowed_changed = set()
    rem = len(new_app)
    for blk in app_blks:
        n = min(1024, rem)
        allowed_changed.update(range(blk * 1024, blk * 1024 + n))
        rem -= n
    changed_offsets = {i for i, (a, b) in enumerate(zip(orig_img_bytes, after_img_bytes)) if a != b}
    assert changed_offsets and changed_offsets.issubset(allowed_changed)


def test_command_protect_transaction_detaches_pgrp_and_undo_deduplicates_fds(tmp_path):
    cc = shutil.which('cc')
    if os.name != 'posix' or not cc:
        pytest.skip('A POSIX host C compiler is required')
    cam = tmp_path / 'cam'
    for sub in ('setting', 'cp', 'usr/lib', 'usr/share/app', 'usr/share/avsystemsound', 'tmp_wbshd', 'proc/sys/kernel/random'):
        (cam / sub).mkdir(parents=True, exist_ok=True)
    (cam / 'cp/cpapp-b.bin').write_bytes(b'0123456789ABCDEF' * 4)

    cfg = tmp_path / 'p6.h'
    cfg.write_text(
        'static const char *name_files[] = {"a.uxc"};\n'
        'static const unsigned name_count = 1;\n',
        encoding='ascii',
    )
    harness = tmp_path / 'p6_harness.c'
    harness.write_text(
        '#define _GNU_SOURCE\n'
        '#include <errno.h>\n'
        '#include <fcntl.h>\n'
        '#include <signal.h>\n'
        '#include <stdint.h>\n'
        '#include <stdio.h>\n'
        '#include <stdlib.h>\n'
        '#include <string.h>\n'
        '#include <sys/stat.h>\n'
        '#include <sys/wait.h>\n'
        '#include <time.h>\n'
        '#include <unistd.h>\n'
        '#ifdef __APPLE__\n'
        '#include <sys/param.h>\n'
        'static ssize_t test_readlink(const char *p, char *buf, size_t sz) {\n'
        '    if (!strncmp(p, "/proc/self/fd/", 14)) {\n'
        '        int qfd = atoi(p + 14);\n'
        '        char full[MAXPATHLEN];\n'
        '        if (fcntl(qfd, F_GETPATH, full) < 0) return -1;\n'
        '        size_t len = strlen(full);\n'
        '        if (len >= sz) len = sz - 1;\n'
        '        memcpy(buf, full, len);\n'
        '        return (ssize_t)len;\n'
        '    }\n'
        '    return readlink(p, buf, sz);\n'
        '}\n'
        '#define readlink test_readlink\n'
        '#endif\n'
        '#include "p6.h"\n'
        'static const char *root = "", *error = "io";\n'
        'static int bad(const char *why) { error = why; return -1; }\n'
        'static void path(char *out, size_t size, const char *suffix) { snprintf(out, size, "%s%s", root, suffix); }\n'
        'static int transfer(int fd, void *data, size_t size, off_t at, int writing) {\n'
        '    unsigned char *p = data;\n'
        '    while (size) {\n'
        '        ssize_t n = writing ? pwrite(fd, p, size, at) : pread(fd, p, size, at);\n'
        '        if (n < 0 && errno == EINTR) continue;\n'
        '        if (n <= 0) return bad(writing ? "write" : "read");\n'
        '        p += n; size -= n; at += n;\n'
        '    }\n'
        '    return 0;\n'
        '}\n'
        '#include "look_undo.h"\n'
        'static int test_undo_dedup(const char *test_root) {\n'
        '    root = test_root;\n'
        '    undo_started = undo_active = 1;\n'
        '    char cp[640]; path(cp, sizeof cp, "/cp/cpapp-b.bin");\n'
        '    int fd = open(cp, O_RDWR | O_NOFOLLOW | O_CLOEXEC);\n'
        '    if (fd < 0) return 11;\n'
        '    for (int i = 0; i < 8; i++) {\n'
        '        if (undo_record(fd, i * 4, 4)) { close(fd); return 12; }\n'
        '        unsigned char patch[4] = {0xAA, 0xBB, 0xCC, (unsigned char)i};\n'
        '        if (write_verified((unsigned)i, fd, i * 4, patch, sizeof patch)) { close(fd); return 13; }\n'
        '    }\n'
        '    int owned = 0;\n'
        '    for (unsigned i = 0; i < undo_count; i++) if (undo_rows[i].owns_fd) owned++;\n'
        '    if (undo_count != 8 || owned != 1) { close(fd); return 14; }\n'
        '    int shared_fd = undo_rows[0].fd;\n'
        '    for (unsigned i = 1; i < undo_count; i++) if (undo_rows[i].fd != shared_fd) { close(fd); return 15; }\n'
        '    if (undo_abort()) { close(fd); return 16; }\n'
        '    undo_close();\n'
        '    unsigned char buf[32];\n'
        '    if (transfer(fd, buf, 32, 0, 0)) { close(fd); return 17; }\n'
        '    close(fd);\n'
        '    if (memcmp(buf, "0123456789ABCDEF0123456789ABCDEF", 32) != 0) return 18;\n'
        '    /* Verify shared_fd was closed cleanly by undo_close(). */\n'
        '    if (fcntl(shared_fd, F_GETFD) != -1 || errno != EBADF) return 19;\n'
        '    return 0;\n'
        '}\n'
        'int main(int argc, char **argv) {\n'
        '    if (argc < 2) return 2;\n'
        '    if (test_undo_dedup(argv[1])) return 20;\n'
        '    /* Verify setpgid(0, 0) detaches a child from a Dropbear-style process group kill. */\n'
        '    pid_t dropbear = fork();\n'
        '    if (dropbear < 0) return 21;\n'
        '    if (!dropbear) {\n'
        '        setpgid(0, 0);\n'
        '        pid_t api = fork();\n'
        '        if (api < 0) _exit(30);\n'
        '        if (!api) {\n'
        '            (void)setpgid(0, 0);\n'
        '            struct timespec ts = {0, 150000000L};\n'
        '            nanosleep(&ts, NULL);\n'
        '            char marker[640]; snprintf(marker, sizeof marker, "%s/api-survived", argv[1]);\n'
        '            int mfd = open(marker, O_WRONLY | O_CREAT | O_TRUNC, 0600);\n'
        '            if (mfd >= 0) { ssize_t w = write(mfd, "OK", 2); (void)w; close(mfd); }\n'
        '            _exit(0);\n'
        '        }\n'
        '        for (;;) pause();\n'
        '    }\n'
        '    setpgid(dropbear, dropbear);\n'
        '    struct timespec wait_detach = {0, 50000000L};\n'
        '    nanosleep(&wait_detach, NULL);\n'
        '    kill(-dropbear, SIGKILL);\n'
        '    int st = 0; waitpid(dropbear, &st, 0);\n'
        '    struct timespec wait_api = {0, 200000000L};\n'
        '    nanosleep(&wait_api, NULL);\n'
        '    char marker[640]; snprintf(marker, sizeof marker, "%s/api-survived", argv[1]);\n'
        '    return access(marker, F_OK) == 0 ? 0 : 22;\n'
        '}\n',
        encoding='ascii',
    )
    binary = tmp_path / 'p6-harness'
    done = subprocess.run(
        [cc, '-std=c11', '-Wall', '-Wextra', '-Wno-unused-function', '-Werror',
         '-I', str(tmp_path), '-I', str(ROOT / 'src/camera_api'),
         str(harness), '-o', str(binary)],
        capture_output=True, text=True, timeout=30,
    )
    assert done.returncode == 0, done.stderr
    res = subprocess.run([str(binary), str(cam.resolve())], capture_output=True, timeout=10)
    assert res.returncode == 0, f'exit={res.returncode} stderr={res.stderr.decode(errors="replace")}'


def test_firmware_updater_and_space_and_cli_hardening(tmp_path):
    from desktopapp import VERSION, firmwarespace, imageedit, startup, updaterimage

    # The optional hook runs without sharing the init console.
    assert b') </dev/null >/dev/null 2>&1 &' in startup.LOG_HOOK

    # 2. firmwarespace.inspect rejects corrupt ext2 superblocks with free_blocks > blocks or free_inodes > inodes.
    bad_ext2 = tmp_path / 'bad.img'
    raw = bytearray(4096)
    struct.pack_into('<7I', raw, 1024, 100, 100, 5, 101, 40, 1, 0)
    raw[1080:1082] = b'\x53\xef'
    bad_ext2.write_bytes(raw)
    with pytest.raises(ValueError, match='Invalid ext2'):
        firmwarespace.inspect(bad_ext2)
    struct.pack_into('<7I', raw, 1024, 100, 100, 5, 50, 101, 1, 0)
    bad_ext2.write_bytes(raw)
    with pytest.raises(ValueError, match='Invalid ext2'):
        firmwarespace.inspect(bad_ext2)

    # 3. imageedit.fat_cp rejects total_sectors exceeding image_size.
    fat_img = tmp_path / 'cp.img'
    fat = bytearray(4096)
    struct.pack_into('<H', fat, 11, 512)
    fat[13] = 1
    struct.pack_into('<H', fat, 14, 1)
    fat[16] = 1
    struct.pack_into('<H', fat, 17, 16)
    struct.pack_into('<H', fat, 19, 999)  # exceeds 8 sectors in 4096 bytes
    struct.pack_into('<H', fat, 22, 1)
    fat[54:59] = b'FAT12'
    fat_img.write_bytes(fat)
    rep = tmp_path / 'cpapp.bin'
    rep.write_bytes(b'x')
    with pytest.raises(ValueError, match='exceeds image bounds'):
        imageedit.fat_cp(fat_img, rep)

    # 4. updaterimage.checksum_sectors stops at 0x00 sentinel and rejects unterminated FAT chain.
    raw_up = bytearray(25100288)
    struct.pack_into('<H', raw_up, 11, 512)
    raw_up[13] = 32
    struct.pack_into('<H', raw_up, 14, 1)
    raw_up[16] = 2
    struct.pack_into('<H', raw_up, 17, 512)
    struct.pack_into('<H', raw_up, 19, 38864)
    struct.pack_into('<H', raw_up, 22, 32)
    root_at = 65 * 512
    # Put 0x00 sentinel at entry 0 and stale P1CHKSUM at entry 1 -> must NOT find it.
    raw_up[root_at] = 0
    raw_up[root_at + 32:root_at + 43] = b'P1CHKSUM   '
    struct.pack_into('<H', raw_up, root_at + 32 + 26, 2)
    struct.pack_into('<I', raw_up, root_at + 32 + 28, 32)
    with pytest.raises(ValueError, match='not found'):
        updaterimage.checksum_sectors(bytes(raw_up))
    # Now put active P1CHKSUM at entry 0 with non-EOC FAT cluster (cluster 2 -> 3, but size fits in 1 cluster).
    raw_up[root_at:root_at + 11] = b'P1CHKSUM   '
    struct.pack_into('<H', raw_up, root_at + 26, 2)
    struct.pack_into('<I', raw_up, root_at + 28, 32)
    raw_up[512 + 3:512 + 5] = (3).to_bytes(2, 'little')
    with pytest.raises(ValueError, match='terminate cleanly'):
        updaterimage.checksum_sectors(bytes(raw_up))

    # The firmware CLI uses the same default version as the desktop builder.
    build_src = (ROOT / 'dev/firmware/build.py').read_text(encoding='utf-8')
    assert "default='3.01'" not in build_src and 'default=VERSION' in build_src
    assert VERSION == '3.20'


def test_pass7_zero_endpoint_edit_gamma_rejected_in_python_and_c(tmp_path):
    from looktool import editrecipe, photoformat

    # 1. Python editrecipe.validate rejects all-zero dense Edit gamma curves (would yield black preview/JPEG).
    axis = [0] + [i * 32 * 512 for i in range(1, 127)] + [65535 * 32]
    zero_param = dict(matrix_780f_hex=bytes(276).hex(), cc1_direct_raw=[0] * 8, gamma_7806_y=[0] * 128)
    valid_param = dict(matrix_780f_hex=bytes(276).hex(), cc1_direct_raw=[0] * 8, gamma_7806_y=[i * 2000 for i in range(128)])
    bad_doc = dict(
        schema=editrecipe.SCHEMA,
        reference_sha256='0' * 64,
        gamma_7805_x=axis,
        baseline=valid_param,
        fitted=zero_param,
        gamma_endpoint_policy='native-point128-at-least-point127',
    )
    with pytest.raises(ValueError, match='positive'):
        editrecipe.validate(bad_doc)
    good_doc = dict(bad_doc, fitted=valid_param)
    editrecipe.validate(good_doc)

    # 2. Compiled C full_look.h rejects zero-endpoint wire packet in full_edit_valid() and full_curve().
    cc = shutil.which('cc') or shutil.which('clang') or shutil.which('gcc')
    if not cc:
        pytest.skip('No host C compiler available')
    # Build valid wire packet and a zero-endpoint fitted wire packet.
    good_wire = editrecipe.wire_pack(good_doc, validated=True)
    bad_wire = bytearray(good_wire)
    # fitted gamma starts at header(12) + ref(32) + axis(512) + base(804) + fit_matrix(276) + fit_cc1(16) = 1652
    bad_wire[1652:1652 + 512] = bytes(512)
    # Native 576-byte gamma template with valid shifts covering 0..65535 (sum of 2^shift == 128).
    tpl = bytearray(576)
    tpl[0x204:0x210] = bytes([0, 0, 1, 2, 3, 3, 3, 4, 4, 4, 4, 5])
    nodes = photoformat.gamma_coordinates(bytes(tpl))
    for i in range(129):
        struct.pack_into('<I', tpl, i * 4, i * 2000)
    struct.pack_into('<I', tpl, 0x220, 128 * 2000)
    # Align good_wire axis to template coordinates so full_curve matches exactly.
    aligned_axis = [v * 32 for v in (*nodes[:127], nodes[-1])]
    good_doc_aligned = dict(good_doc, gamma_7805_x=aligned_axis)
    good_wire_aligned = editrecipe.wire_pack(good_doc_aligned, validated=True)
    bad_wire_aligned = bytearray(good_wire_aligned)
    bad_wire_aligned[1652:1652 + 512] = bytes(512)

    harness = tmp_path / 'full_gamma_harness.c'
    harness.write_text(f"""
#define API_FULL_NATIVE 1
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <sys/types.h>
static const char *error = "none";
static unsigned cp_file_size = 0x2000000;
static int bad(const char *why) {{ error = why; return -1; }}
static uint32_t get32(const unsigned char *p) {{ return p[0]|((uint32_t)p[1]<<8)|((uint32_t)p[2]<<16)|((uint32_t)p[3]<<24); }}
static int get16(const unsigned char *p) {{ return (int16_t)(p[0]|(p[1]<<8)); }}
static void put32(unsigned char *p, uint32_t v) {{ for (int i = 0; i < 4; i++) p[i] = (unsigned char)(v >> (8 * i)); }}
static int transfer(int fd, void *d, size_t n, off_t at, int w) {{ (void)fd; (void)d; (void)n; (void)at; (void)w; return -1; }}
#include "{(ROOT / 'src/camera_api/full_look.h').as_posix()}"

static const unsigned char GOOD_WIRE[] = {{{','.join(str(b) for b in good_wire_aligned)}}};
static const unsigned char BAD_WIRE[] = {{{','.join(str(b) for b in bad_wire_aligned)}}};
static const unsigned char TPL[] = {{{','.join(str(b) for b in tpl)}}};

int main(void) {{
    if (full_edit_valid(BAD_WIRE) == 0 || strcmp(error, "full-edit-gamma") != 0) {{
        fprintf(stderr, "expected full-edit-gamma, got %s\\n", error);
        return 1;
    }}
    if (full_edit_valid(GOOD_WIRE) != 0) {{
        fprintf(stderr, "good wire failed: %s\\n", error);
        return 2;
    }}
    unsigned char rec[576];
    memcpy(rec, TPL, sizeof rec);
    if (full_curve(rec, full_decoded, NULL) != 0) {{
        fprintf(stderr, "good full_curve failed: %s\\n", error);
        return 3;
    }}
    /* Even if full_decoded were bypassed directly with all-zero fitted gamma, full_curve must reject it. */
    memset(full_decoded + 1688, 0, 512);
    memcpy(rec, TPL, sizeof rec);
    if (full_curve(rec, full_decoded, NULL) == 0 || strcmp(error, "full-native-endpoint") != 0) {{
        fprintf(stderr, "expected full-native-endpoint, got %s\\n", error);
        return 4;
    }}
    return 0;
}}
""", encoding='utf-8')
    exe = tmp_path / 'full_gamma_harness'
    res = subprocess.run([cc, '-std=c11', '-Wall', '-Wextra', '-Werror', '-Wno-unused-function',
                          str(harness), '-o', str(exe)], capture_output=True, text=True)
    assert res.returncode == 0, res.stderr
    run = subprocess.run([str(exe)], capture_output=True, text=True, timeout=5)
    assert run.returncode == 0, run.stderr


def test_pass7_cross_namespace_foreign_protection_and_preload_guard(tmp_path):
    import sys
    from unittest.mock import Mock
    shutter_dir = str(ROOT / 'src/shutter_sound')
    if shutter_dir not in sys.path:
        sys.path.insert(0, shutter_dir)
    import replacement
    from looktool import requestcleanup

    def fake_cam(files):
        cam = Mock()
        cam.read.side_effect = lambda path, missing=False: files.get(path)
        cam.temp_read.side_effect = lambda name, missing=False: files.get('/tmp/jiritsu/' + name)
        cam.temp_remove.side_effect = lambda name: files.pop('/tmp/jiritsu/' + name, None)
        return cam

    # 1. Both requestcleanup.supersede_temporary and replacement.prepare_current preserve a7c2.api.* and a7c2.trust.* untouched.
    for foreign in ('a7c2.api.request', 'a7c2.api.result', 'a7c2.trust.staged.so', 'a7c2.trust.result'):
        files = {'/tmp/jiritsu/' + foreign: b'active-foreign', '/tmp/jiritsu/lut-names-staged.so': b'old'}
        cam = fake_cam(dict(files))
        with pytest.raises(ValueError, match=foreign):
            requestcleanup.supersede_temporary(cam, tmp_path / ('rc-' + foreign), lambda *a, **k: None)
        cam.temp_remove.assert_not_called()

        cam2 = fake_cam(dict(files))
        with pytest.raises(RuntimeError, match=foreign):
            replacement.prepare_current(cam2, tmp_path / ('rp-' + foreign), 'install')
        cam2.temp_remove.assert_not_called()

    # 2. replacement.prepare_current refuses to run when /etc/ld.so.preload is present.
    cam3 = fake_cam({'/etc/ld.so.preload': b'/lib/other.so', '/tmp/jiritsu/shutter.staged.so': b'old'})
    with pytest.raises(RuntimeError, match='preload'):
        replacement.prepare_current(cam3, tmp_path / 'rp-preload', 'install')
    cam3.temp_remove.assert_not_called()


def test_pass7_checkpoint_atomic_copy_and_duplicate_zip_guard(tmp_path, monkeypatch):
    from zipfile import ZipFile, ZIP_DEFLATED
    from looktool import checkpoint

    # 1. Duplicate ZIP entry is rejected by checkpoint.read.
    dup = tmp_path / 'dup.zip'
    with ZipFile(dup, 'w', compression=ZIP_DEFLATED) as zf:
        zf.writestr('manifest.json', '{}')
        zf.writestr('manifest.json', '{}')
    with pytest.raises(ValueError, match='duplicate'):
        checkpoint.read(dup)

    oversized = tmp_path / 'oversized.zip'
    with ZipFile(oversized, 'w', compression=ZIP_DEFLATED) as zf:
        zf.writestr('manifest.json', b' ' * (checkpoint.MAX_MANIFEST_BYTES + 1))
    with pytest.raises(ValueError, match='manifest size'):
        checkpoint.read(oversized)

    # 2. checkpoint.write cleans up its .new temp file on error so retry succeeds cleanly.
    vals = {name: b'data' for name in checkpoint.inventory()}
    identity = {'model': 'ILCE-7CM2', 'serial_sha256': 'a' * 64}
    target = tmp_path / 'cp.zip'
    orig_read = checkpoint.read
    monkeypatch.setattr(checkpoint, 'read', lambda _p: ({}, {}))  # mismatch readback
    with pytest.raises(ValueError, match='readback differs'):
        checkpoint.write(target, vals, identity, provenance={'type': 'test'})
    assert not target.exists() and not target.with_name(target.name + '.new').exists()
    monkeypatch.setattr(checkpoint, 'read', orig_read)
    checkpoint.write(target, vals, identity, provenance={'type': 'test'})
    assert target.is_file()

    # 3. checkpoint.copy removes temp and leaves no corrupt destination on invalid source.
    bad_dst = tmp_path / 'bad-copy.zip'
    with pytest.raises(ValueError, match='duplicate'):
        checkpoint.copy(dup, bad_dst)
    assert not bad_dst.exists() and not bad_dst.with_name(bad_dst.name + '.new').exists()

    # The loser of an exclusive open must not remove another writer's stage.
    reserved = tmp_path / 'reserved.zip'
    stage = reserved.with_name(reserved.name + '.new')
    stage.write_bytes(b'another writer owns this stage')
    with pytest.raises(FileExistsError):
        checkpoint.write(reserved, vals, identity, provenance={'type': 'test'})
    with pytest.raises(FileExistsError):
        checkpoint.copy(target, reserved)
    assert stage.read_bytes() == b'another writer owns this stage'
    assert not reserved.exists()


def test_pass7_runtime_core_archive_wbi_cramfs_lzpt_and_helpers(tmp_path, monkeypatch):
    import io
    import json
    import sys
    import tarfile
    from desktopapp import cameraapi, firmwarearchive, firmwarewbi, iconprotocol, official
    from desktopapp.vendor.fwtool.archive import cramfs, lzpt
    from desktopapp.vendor.fwtool.sony import wbi
    from looktool import resources
    cam_runtime = str(ROOT / 'src/camera_runtime')
    if cam_runtime not in sys.path:
        sys.path.insert(0, cam_runtime)
    import core

    # 1. core.backup_records skips BK4 magic at offset < 12 instead of slicing from end of buffer.
    with pytest.raises(ValueError, match='BK4'):
        core.backup_records(b'BK4\0' + bytes(64))

    # 2. core.save_json removes .tmp on serialization error.
    bad_json = tmp_path / 'bad.json'
    with pytest.raises(TypeError):
        core.save_json(bad_json, {'x': object()})
    assert not bad_json.exists() and not bad_json.with_suffix('.json.tmp').exists()

    # 3. firmwarearchive & firmwarewbi clean up destination on write/readback failure.
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode='w') as tf:
        info = tarfile.TarInfo('a')
        info.size = 4
        tf.addfile(info, io.BytesIO(b'1234'))
    rep = tmp_path / 'rep.bin'
    rep.write_bytes(b'ABCD')
    out_tar = tmp_path / 'out.tar'
    monkeypatch.setattr(firmwarearchive.os, 'fsync', lambda _fd: (_ for _ in ()).throw(OSError('io fail')))
    with pytest.raises(OSError, match='io fail'):
        firmwarearchive.replace_members(io.BytesIO(tar_buf.getvalue()), {'a': rep}, out_tar)
    assert not out_tar.exists()

    src_wbi = tmp_path / 'src.wbi'
    src_wbi.write_bytes(b'WBI2' + bytes(508))
    out_wbi = tmp_path / 'out.wbi'
    monkeypatch.setattr(firmwarewbi.os, 'fsync', lambda _fd: (_ for _ in ()).throw(OSError('disk full')))
    with pytest.raises(OSError, match='disk full'):
        firmwarewbi.invalidate_packaged_wbi(src_wbi, out_wbi)
    assert not out_wbi.exists()
    monkeypatch.undo()

    # 4. wbi.readWbi terminates cleanly (no infinite loop) on sectorSize==0 and all-zero EOF.
    hdr_zero_sec = wbi.WbiHeader.pack(
        magic=wbi.wbiHeaderMagic, numSections=1, flag=wbi.wbiFlagCompressed,
        resumeVector=0, version=wbi.wbiHeaderVersion, sectorSize=0,
        dataSize=0, kernelStart=0, kernelSize=0, kernelChecksum=0, oDataSize=0,
    )
    with pytest.raises(ValueError, match='sector size'):
        list(wbi.readWbi(io.BytesIO(hdr_zero_sec)))
    hdr_eof = wbi.WbiHeader.pack(
        magic=wbi.wbiHeaderMagic, numSections=1, flag=wbi.wbiFlagCompressed,
        resumeVector=0, version=wbi.wbiHeaderVersion, sectorSize=512,
        dataSize=0, kernelStart=0, kernelSize=0, kernelChecksum=0, oDataSize=0,
    )
    with pytest.raises(ValueError, match='Truncated WBI'):
        list(wbi.readWbi(io.BytesIO(hdr_eof + bytes(1024))))

    # 5. cramfs & lzpt reject truncated/oversized headers cleanly.
    with pytest.raises(ValueError, match='Truncated cramfs'):
        list(cramfs.readCramfs(io.BytesIO(b'short')))
    bad_lzpt = lzpt.LzptHeader.pack(magic=lzpt.lzptHeaderMagic, blockSize=30, tocOffset=16, tocSize=8)
    with pytest.raises(ValueError, match='LZPT header bounds'):
        list(lzpt.readLzpt(io.BytesIO(bad_lzpt + bytes(16))))

    # 6. cameraapi.call rejects non-dict JSON on fallback execute().
    class ListConn:
        def execute(self, cmd, payload=None):
            return b'[1, 2, 3]'
    with pytest.raises(RuntimeError, match='JSON object'):
        cameraapi.call(ListConn(), 'info')

    # 7. official._reference_folder rejects directory traversal in current.json.
    cache_dir = tmp_path / 'cache'
    cache_dir.mkdir()
    for bad_gen in ('../escape', '/etc', '..', ''):
        (cache_dir / 'current.json').write_text(json.dumps({'generation': bad_gen}), encoding='utf-8')
        with pytest.raises(ValueError, match='cache pointer'):
            official._reference_folder(cache_dir)

    # 8. iconprotocol.pack rejects empty downscaled masks upfront.
    from looktool import iconfile
    monkeypatch.setattr(iconfile, 'mask', lambda _icon: bytes(494))
    with pytest.raises(ValueError, match='empty'):
        iconprotocol.pack(bytes(1324), {'dummy': True})
    monkeypatch.undo()

    # 9. resources.before_custom rejects UXC with zero native entries cleanly.
    empty_uxc = bytearray(b'uxc\x07\0\0\0\0' + struct.pack('<HHI', 8, 5, 2860 | (2860 << 12)) + b'\xff\xff' * 2860 + b'\0\0\0\0')
    with pytest.raises(ValueError, match='lacks native entries'):
        resources.before_custom(bytes(empty_uxc))


def test_pass8_startup_short_circuit_and_ssh_disconnect_and_api_hardening(tmp_path, monkeypatch):
    import sys
    import types
    from desktopapp import startup, sshupdates
    from looktool import fixedlayout, nativebuild

    # 1. startup.LOG_HOOK checks -r /log/a7c2-start.sh BEFORE reading /proc/udm/upm_bootmode.
    assert startup.LOG_HOOK.index(b'[ -r /log/a7c2-start.sh ]') < startup.LOG_HOOK.index(b'/proc/udm/upm_bootmode')
    shell = shutil.which('sh')
    if os.name == 'posix' and shell:
        marker = tmp_path / 'bootmode.called'
        missing = tmp_path / 'absent-start.sh'
        original = b'#!/bin/sh\n    /usr/bin/bootin.elf &\n'
        script = (
            startup.patch_log_hook(original).decode()
            .replace('/log/a7c2-start.sh', missing.as_posix())
            .replace('cat /proc/udm/upm_bootmode', f'touch {marker.as_posix()}; printf NORM')
            .replace('/usr/bin/bootin.elf &', 'echo BOOT_OK')
        )
        run = subprocess.run([shell, '-c', script], capture_output=True, text=True, timeout=10)
        assert run.returncode == 0 and 'BOOT_OK' in run.stdout
        assert not marker.exists(), 'normal boot must not fork/read upm_bootmode when start script is absent'

    # 2. sshupdates._password_command fails fast when channel closes without exit status.
    class DroppedChannel:
        eof_received = False
        def __init__(self, *, fail_during_send=False):
            self.closed = fail_during_send
            self._fail_during_send = fail_during_send
        def settimeout(self, _t): pass
        def recv_ready(self): return False
        def recv_stderr_ready(self): return False
        def recv(self, _size): pytest.fail('Disconnected channel has no output')
        recv_stderr = recv
        def exit_status_ready(self): return False
        def send_ready(self): return True
        def send(self, _chunk):
            self.closed = True
            return 0
        def shutdown_write(self):
            self.closed = True

    class FakeClient:
        def __init__(self, channel):
            self._channel = channel
        def get_host_keys(self):
            return types.SimpleNamespace(add=lambda *a, **k: None)
        def load_host_keys(self, _p): pass
        def set_missing_host_key_policy(self, _p): pass
        def connect(self, *a, **k): pass
        def exec_command(self, _cmd, timeout=120):
            return None, types.SimpleNamespace(channel=self._channel), None
        def close(self): pass

    fake_paramiko = types.SimpleNamespace(
        SSHClient=lambda: FakeClient(DroppedChannel(fail_during_send=False)),
        AutoAddPolicy=lambda: object(),
    )
    monkeypatch.setitem(sys.modules, 'paramiko', fake_paramiko)
    conn = sshupdates.Connection('10.0.0.1', None, None, tmp_path / 'ssh-ws', password='pw')
    with pytest.raises(RuntimeError, match='closed before camera command exited'):
        conn._password_command('echo hi')

    fake_paramiko_send = types.SimpleNamespace(
        SSHClient=lambda: FakeClient(DroppedChannel(fail_during_send=True)),
        AutoAddPolicy=lambda: object(),
    )
    monkeypatch.setitem(sys.modules, 'paramiko', fake_paramiko_send)
    with pytest.raises(RuntimeError, match='closed while sending command input'):
        conn._password_command('cat', data=b'payload')
    monkeypatch.undo()

    # 3. sshupdates.sound_baseline removes temporary staging directory on error.
    src_base = tmp_path / 'src-base'
    src_base.mkdir()
    (src_base / 'marker.txt').write_text('ok', encoding='ascii')
    out_base = tmp_path / 'out-base'
    out_base.mkdir()
    class FailingConn:
        def read(self, _path, missing=False):
            raise RuntimeError('link dropped')
    with pytest.raises(RuntimeError, match='link dropped'):
        sshupdates.sound_baseline(src_base, out_base, FailingConn())
    assert list(out_base.iterdir()) == []

    # 4. nativebuild.compile_worker passes -mno-outline-atomics for Sony glibc 2.25 ABI safety.
    seen_cmd = []
    def fake_run(cmd, **kwargs):
        seen_cmd.extend(cmd)
        return types.SimpleNamespace(returncode=1, stderr='stop')
    monkeypatch.setattr(nativebuild, 'zig_command', lambda explicit=None: ['zig'])
    monkeypatch.setattr(nativebuild.subprocess, 'run', fake_run)
    monkeypatch.setenv('A7C2_ZIG_CACHE', str(tmp_path / 'zig-cache'))
    hdr = tmp_path / 'm.h'; hdr.write_text('\n', encoding='ascii')
    src_c = tmp_path / 'w.c'; src_c.write_text('\n', encoding='ascii')
    with pytest.raises(ValueError, match='Native compilation failed'):
        nativebuild.compile_worker(src_c, hdr, tmp_path / 'w.so')
    assert '-mno-outline-atomics' in seen_cmd
    monkeypatch.undo()

    # 5. fixedlayout validates layout invariants without assert.
    assert fixedlayout.DATA_START + fixedlayout.DATA_BYTES == fixedlayout.REGION_END

    # 6. command.c rejects symlink task/custom.txt/boot_id and overlong custom.txt lines.
    cc = shutil.which('cc')
    if os.name == 'posix' and cc:
        cmd_dir = tmp_path / 'p8-cmd'
        cmd_dir.mkdir()
        (cmd_dir / 'p8_cfg.h').write_text(r'''
#ifdef __APPLE__
#define st_mtim st_mtimespec
#ifndef MS_REMOUNT
#define MS_REMOUNT 32
#endif
#ifndef MS_RDONLY
#define MS_RDONLY 1
#endif
#ifndef MS_NOSUID
#define MS_NOSUID 2
#endif
#ifndef MS_NODEV
#define MS_NODEV 4
#endif
#ifndef MS_NOEXEC
#define MS_NOEXEC 8
#endif
#ifndef MS_SYNCHRONOUS
#define MS_SYNCHRONOUS 16
#endif
#ifndef MS_MANDLOCK
#define MS_MANDLOCK 64
#endif
#ifndef MS_NOATIME
#define MS_NOATIME 1024
#endif
#ifndef MS_NODIRATIME
#define MS_NODIRATIME 2048
#endif
#ifndef MS_RELATIME
#define MS_RELATIME (1UL << 21)
#endif
#ifndef ST_NODEV
#define ST_NODEV 4
#endif
#ifndef ST_NOEXEC
#define ST_NOEXEC 8
#endif
#ifndef ST_SYNCHRONOUS
#define ST_SYNCHRONOUS 16
#endif
#ifndef ST_MANDLOCK
#define ST_MANDLOCK 64
#endif
#ifndef ST_NOATIME
#define ST_NOATIME 1024
#endif
#ifndef ST_NODIRATIME
#define ST_NODIRATIME 2048
#endif
#ifndef ST_RELATIME
#define ST_RELATIME (1UL << 21)
#endif
#define mount(s, t, fs, f, d) ((void)(s), (void)(t), (void)(fs), (void)(f), (void)(d), 0)
#endif
#define API_FULL_NATIVE 0
#define API_FIXED_BANK 0
#define API_MENU_ICONS 0
static const unsigned slot_mask = 63, photo_available = 0, sound_available = 1, custom_audio_available = 1;
static const unsigned cp_file_size = 1024U, ap_file_size = 1024U;
static const struct api_guard look_cp_guards[] = {{0, 1, (const unsigned char[]){0}}};
static const struct api_guard look_ap_guards[] = {{0, 1, (const unsigned char[]){0}}};
static const struct api_guard sound_cp_guards[] = {{0, 1, (const unsigned char[]){0}}};
static const struct api_guard sound_ap_guards[] = {{0, 1, (const unsigned char[]){0}}};
static const struct api_guard custom_ap_guards[] = {{0, 1, (const unsigned char[]){0}}};
struct sound_ap_edit {unsigned offset, size; const unsigned char *before, *after, *previous, *previous2;};
static const struct sound_ap_edit sound_lifecycle_edits[] = {{0, 1, (const unsigned char[]){0}, (const unsigned char[]){0}, 0, 0}};
static const unsigned sound_variant_offset = 0;
static const unsigned char sound_variant_before[] = {0,0,0,0};
static const unsigned char sound_variant_after[] = {0,0,0,0};
static const unsigned char sound_front_before[] = {0,0};
static const unsigned char sound_mechanical_before[] = {0,0};
static const unsigned table_offset = 0, table_magic = 0, table_layout = 0;
static const unsigned photo_mask_offset = 0, photo_params_offset = 0;
static const unsigned label_ids[] = {0x0200ab2d, 0x0200ab2c, 0x0200ab2e, 0x0200ab2f, 0x0200ab30, 0x0200ab31};
static const char *name_files[] = {"string_english_horizontal.uxc"};
static const unsigned name_count = 1;
#define SOUND_GATE_SIZE 20
static const unsigned sound_table_offset = 0, sound_gate_offset = 0, sound_front_offset = 0, sound_mechanical_offset = 0;
static const unsigned char sound_tables[][5] = {{0},{0},{0},{0},{0}};
static const unsigned char sound_gates[][SOUND_GATE_SIZE] = {{0},{0},{0},{0},{0}};
static const unsigned sound_flags[] = {0, 1, 2, 3, 4};
static const unsigned sound_states = 5;
static const unsigned char sound_front[] = {0,0};
static const unsigned char sound_mechanical[] = {0,0};
''', encoding='ascii')
        binary = cmd_dir / 'a7c2-api-p8'
        done = subprocess.run([
            cc, '-std=c11', '-Wall', '-Wextra', '-Wno-unused-const-variable', '-Wno-unused-function', '-Werror',
            '-I', str(cmd_dir), '-I', str(ROOT / 'src/camera_api'),
            '-DCAMERA_CONFIG="p8_cfg.h"', '-DCAMERA_API_TEST=1',
            str(ROOT / 'src/camera_api/command.c'), '-o', str(binary)
        ], capture_output=True, text=True, timeout=30)
        assert done.returncode == 0, done.stderr
        root = tmp_path / 'p8-root'
        for sub in ('proc/sys/kernel/random', 'setting', 'cp', 'usr/lib', 'usr/share/app', 'usr/share/avsystemsound', 'tmp_wbshd'):
            (root / sub).mkdir(parents=True, exist_ok=True)
        boot_id_file = root / 'proc/sys/kernel/random/boot_id'
        boot_id_file.write_text('11111111-2222-3333-4444-555555555555\n', encoding='ascii')
        (root / 'cp/cpapp-b.bin').write_bytes(bytes(1024))
        (root / 'usr/lib/appFw.so').write_bytes(bytes(1024))
        env = dict(os.environ, A7C2_TEST_ROOT=str(root))
        # Symlink task file must fail cleanly (task-read), not follow symlink.
        target = tmp_path / 'outside-task'
        target.write_text('idle 11111111-2222-3333-4444-555555555555 look\n', encoding='ascii')
        (root / 'setting/a7c2-api.task').symlink_to(target)
        res = subprocess.run([str(binary), 'task'], env=env, capture_output=True, text=True, timeout=10)
        assert res.returncode == 1 and '"task-read"' in res.stdout, (res.stdout, res.stderr)
        (root / 'setting/a7c2-api.task').unlink()
        # Overlong line in custom.txt must fail audio-config instead of splitting mid-line.
        custom_txt = root / 'usr/share/avsystemsound/custom.txt'
        custom_txt.write_text('#' + 'A' * 600 + '\n', encoding='ascii')
        res2 = subprocess.run([str(binary), 'sound', 'electronic', 'custom'], input=bytes(64), env=env, capture_output=True, timeout=10)
        assert res2.returncode == 1 and b'"audio-config"' in res2.stdout, (res2.stdout, res2.stderr)
        # Symlink custom.txt must also fail audio-config.
        custom_txt.unlink()
        custom_target = tmp_path / 'outside-custom.txt'
        custom_target.write_text('', encoding='ascii')
        custom_txt.symlink_to(custom_target)
        res3 = subprocess.run([str(binary), 'sound', 'electronic', 'custom'], input=bytes(64), env=env, capture_output=True, timeout=10)
        assert res3.returncode == 1 and b'"audio-config"' in res3.stdout, (res3.stdout, res3.stderr)
        custom_txt.unlink()
        # Symlink boot_id must fail boot-id when task state references it.
        (root / 'setting/a7c2-api.task').write_text('idle 11111111-2222-3333-4444-555555555555 look\n', encoding='ascii')
        boot_id_file.unlink()
        boot_target = tmp_path / 'outside-boot-id'
        boot_target.write_text('11111111-2222-3333-4444-555555555555\n', encoding='ascii')
        boot_id_file.symlink_to(boot_target)
        res4 = subprocess.run([str(binary), 'task'], env=env, capture_output=True, text=True, timeout=10)
        assert res4.returncode == 1 and '"boot-id"' in res4.stdout, (res4.stdout, res4.stderr)


def test_pass9_senser_framing_usb_handles_and_fl23_fixes(tmp_path, monkeypatch):
    import hashlib
    import importlib.util
    import io
    import json
    import struct
    import sys
    import types

    # 1. Stub minimal usb + libusb_package + Cryptodome.Hash.SHA256 so both transports can be tested offline.
    disposed = []
    crypto_mod = types.ModuleType('Cryptodome')
    crypto_mod.__path__ = []
    crypto_hash = types.ModuleType('Cryptodome.Hash')
    crypto_hash.__path__ = []
    crypto_sha256 = types.ModuleType('Cryptodome.Hash.SHA256')
    crypto_sha256.new = hashlib.sha256
    crypto_hash.SHA256 = crypto_sha256
    crypto_mod.Hash = crypto_hash
    usb_mod = types.ModuleType('usb')
    usb_mod.__path__ = []
    usb_core = types.ModuleType('usb.core')
    class FakeUSBError(Exception):
        def __init__(self, msg='', backend_error_code=None):
            super().__init__(msg)
            self.backend_error_code = backend_error_code
    class FakeUSBTimeoutError(FakeUSBError):
        pass
    usb_core.USBError = FakeUSBError
    usb_core.USBTimeoutError = FakeUSBTimeoutError
    usb_util = types.ModuleType('usb.util')
    usb_util.dispose_resources = lambda d: disposed.append(d)
    usb_backend = types.ModuleType('usb.backend')
    usb_backend.__path__ = []
    usb_libusb1 = types.ModuleType('usb.backend.libusb1')
    usb_libusb1.get_backend = lambda find_library=None: object()
    libusb_pkg = types.ModuleType('libusb_package')
    libusb_pkg.find_library = lambda name: name
    usb_mod.core = usb_core
    usb_mod.util = usb_util
    usb_mod.backend = usb_backend
    usb_backend.libusb1 = usb_libusb1

    for name, mod in [
        ('Cryptodome', crypto_mod), ('Cryptodome.Hash', crypto_hash), ('Cryptodome.Hash.SHA256', crypto_sha256),
        ('usb', usb_mod), ('usb.core', usb_core), ('usb.util', usb_util),
        ('usb.backend', usb_backend), ('usb.backend.libusb1', usb_libusb1),
        ('libusb_package', libusb_pkg),
    ]:
        monkeypatch.setitem(sys.modules, name, mod)
    monkeypatch.syspath_prepend(str(ROOT / 'src/fl23/vendor'))

    def load_mod(mod_name, rel_path, extra_sys_path=None):
        if extra_sys_path:
            monkeypatch.syspath_prepend(str(ROOT / extra_sys_path))
        spec = importlib.util.spec_from_file_location(mod_name, ROOT / rel_path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    # Load camera_runtime/core & transport.
    cr_core = load_mod('core', 'src/camera_runtime/core.py', 'src/camera_runtime')
    monkeypatch.setitem(sys.modules, 'core', cr_core)
    cr_transport = load_mod('cr_transport_p9', 'src/camera_runtime/transport.py')

    # Verify get_device disposes handles on len(found) != 1 and _sony_pids disposes all enumerated devices.
    d1 = types.SimpleNamespace(idProduct=0x0e8a, _ctx=object())
    d2 = types.SimpleNamespace(idProduct=0x0336, _ctx=object())
    usb_core.find = lambda **kw: iter([d1, d2])
    with pytest.raises(RuntimeError):
        cr_transport.get_device(0x0e8a)
    assert disposed == [d1, d2]
    disposed.clear()
    assert cr_transport._sony_pids() == ['0e8a', '0336']
    assert disposed == [d1, d2]
    disposed.clear()

    # Verify SonySenserDevice stops on repeated empty reads & initial payload overshoot & wraps 16-bit sequence.
    class EmptyDriver:
        def reset(self): pass
        def getId(self): return (0x054c, 0x0336)
        def write(self, data): pass
        def read(self, length, timeout=None): return b''

    dev_empty = cr_transport.SonySenserDevice(EmptyDriver())
    with pytest.raises(cr_transport.SenserProtocolError, match='empty USB reads'):
        dev_empty.sendSenserPacket(0x40, b'\x01\x02\x03\x04')

    # Load fl23/core, usbdev, backup & transport.
    fl23_core = load_mod('core', 'src/fl23/core.py', 'src/fl23')
    monkeypatch.setitem(sys.modules, 'core', fl23_core)
    fl23_layout = load_mod('layout', 'src/fl23/layout.py')
    monkeypatch.setitem(sys.modules, 'layout', fl23_layout)
    fl23_usbdev = load_mod('usbdev', 'src/fl23/usbdev.py')
    monkeypatch.setitem(sys.modules, 'usbdev', fl23_usbdev)
    fl23_transport = load_mod('fl23_transport_p9', 'src/fl23/transport.py')
    monkeypatch.setitem(sys.modules, 'transport', fl23_transport)
    fl23_backup = load_mod('fl23_backup_p9', 'src/fl23/backup.py')

    # Verify fl23 SonySenserDevice reads > 0x8000 without dropping 512 bytes (regression vs raw PMCA-RE).
    payload = bytes((i * 17) & 0xff for i in range(0x10400))
    header = fl23_transport.SonySenserDevice.SenserPacketHeader.pack(
        size=len(payload), pFunc=0x40, sequence=0xFFFF, version=0, miconType=0, offsetType=0, response=0
    )
    stream = io.BytesIO(header + payload)
    class ChunkedDriver:
        def reset(self): pass
        def getId(self): return (0x054c, 0x0336)
        def write(self, data): pass
        def read(self, length, timeout=None): return stream.read(length)

    fl23_dev = fl23_transport.SonySenserDevice(ChunkedDriver())
    fl23_dev._sequence = 0xFFFF
    resp, out = fl23_dev.sendSenserPacket(0x40, b'\x01\x02\x03\x04')
    assert resp == 0 and out == payload
    assert fl23_dev._sequence == 0

    # Verify fl23 usbdev.find disposes multiple handles and request_service_mode never calls auth.stop() on 0E8A.
    fl23_usbdev.backend = lambda: object()
    usb_core.find = lambda **kw: iter([d1, d2])
    with pytest.raises(RuntimeError):
        fl23_usbdev.find(0x0e8a)
    assert disposed == [d1, d2]
    disposed.clear()
    auth_calls = []
    class FakeAuth:
        def __init__(self, driver): pass
        def start(self): auth_calls.append('start')
        def authenticate(self): auth_calls.append('authenticate')
        def stop(self): auth_calls.append('stop')
    import pmca.usb.sony as pmca_sony
    monkeypatch.setattr(pmca_sony, 'SonySenserAuthDevice', FakeAuth)
    monkeypatch.setattr(fl23_transport, 'Bounded', lambda d, budget=180: d)
    import pmca.usb.driver.generic as pmca_generic
    monkeypatch.setattr(pmca_generic, 'GenericUsbDriver', lambda b: b)
    usb_core.find = lambda find_all=False, idVendor=None, idProduct=None, backend=None: iter([d1 if idProduct == 0x0e8a else d2])
    switched = fl23_usbdev.request_service_mode()
    assert switched['switched'] is True
    assert auth_calls == ['start', 'authenticate']

    # Verify fl23/core backup_records ignores BK4 at offset < 12 and save_json cleans up .tmp on error.
    with pytest.raises(ValueError):
        fl23_core.backup_records(b'BK4\0' + bytes(64))
    bad_json = tmp_path / 'bad.json'
    with pytest.raises(TypeError):
        fl23_core.save_json(bad_json, {'x': object()})
    assert not bad_json.with_suffix('.json.tmp').exists()

    # Verify fl23/backup.verify() reports truncated CP units cleanly instead of IndexError.
    bk_dir = tmp_path / 'bk'
    bk_dir.mkdir()
    u01 = fl23_layout.UNIT_FILES[fl23_core.CP_KEYS[0]]
    u0d = fl23_layout.UNIT_FILES[fl23_core.CP_KEYS[1]]
    (bk_dir / u01).write_bytes(b'\0' * 16)
    (bk_dir / u0d).write_bytes(b'\0' * 16)
    manifest = {
        'format': fl23_backup.BACKUP_FORMAT, 'created': '2026-12-02T00:00:00',
        'model': fl23_core.MODEL, 'version': fl23_core.VERSION,
        'files': {u01: fl23_core.sha(b'\0' * 16), u0d: fl23_core.sha(b'\0' * 16)},
    }
    (bk_dir / fl23_backup.BACKUP_MANIFEST).write_text(json.dumps(manifest), encoding='utf-8')
    rep = fl23_backup.Backup(bk_dir).verify()
    assert rep['ok'] is False and any('色彩单元长度不符' in p for p in rep['problems'])


def test_pass9_drivers_exiftool_identity_jobs_and_fwtool_hardening(tmp_path, monkeypatch):
    import io
    import json
    import stat
    import struct
    import tarfile
    import zipfile
    from desktopapp import exiftool, identity, jobs, trustinstall
    from desktopapp.platforms import usb_drivers
    from desktopapp.vendor.fwtool import lz77, mbr
    from desktopapp.vendor.fwtool.archive import axfs, cpio, tar
    from looktool import devicejob

    # 1. exiftool rejects backslash traversal, drive prefixes, and ZIP symlinks.
    for bad in ('..\\escape.exe', 'C:escape.exe', 'exiftool-13.59_64/D:evil.exe'):
        with pytest.raises(ValueError, match='archive path'):
            exiftool.relative_name(bad)
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, 'w') as zf:
        zi = zipfile.ZipInfo('exiftool-13.59_64/link')
        zi.external_attr = (0o120777 << 16)
        zf.writestr(zi, 'target')
    with pytest.raises(ValueError, match='symlink'):
        exiftool.unpack(zbuf.getvalue(), tmp_path / 'ex', 'win32')

    # 2. usb_drivers.installer cleans up temp files on invalid download and uses timeout.
    monkeypatch.setattr(usb_drivers, 'ROOT', tmp_path / 'no-bundled')
    monkeypatch.setenv('A7C2_DESKTOP_DATA', str(tmp_path / 'data'))
    seen_timeout = []
    class BadResp:
        def __enter__(self): return self
        def __exit__(self, *a): pass
        def read(self): return b'NOT-A-ZIP'
    def fake_urlopen(req, timeout=None):
        seen_timeout.append(timeout)
        return BadResp()
    monkeypatch.setattr(usb_drivers.urllib.request, 'urlopen', fake_urlopen)
    with pytest.raises(ValueError, match='not a ZIP'):
        usb_drivers.installer()
    assert seen_timeout == [30]
    assert list((tmp_path / 'data/drivers').iterdir()) == []

    # 3. identity._write_new_file sets 0600 on POSIX private keys and refuses overwrite.
    key_path = tmp_path / 'firmware.private.pem'
    identity._write_new_file(key_path, b'SECRET', private_mode=True)
    if os.name == 'posix':
        assert stat.S_IMODE(key_path.stat().st_mode) == 0o600
    with pytest.raises(FileExistsError):
        identity._write_new_file(key_path, b'OTHER', private_mode=True)

    # 4. trustinstall.durable writes atomically and never overwrites existing files.
    img = tmp_path / 'updater.img'
    trustinstall.durable(img, b'ABCD')
    assert img.read_bytes() == b'ABCD'
    with pytest.raises(FileExistsError):
        trustinstall.durable(img, b'EFGH')
    assert img.read_bytes() == b'ABCD'

    # 5. jobs.export_support cleans up temp on error and isolates corrupt transaction summaries.
    job = tmp_path / 'job'
    ws = tmp_path / 'ws'
    job.mkdir(); ws.mkdir()
    (job / 'request.private.json').write_text(json.dumps({'action': 'direct_verify', 'arguments': {'workspace': str(ws)}}), encoding='utf-8')
    (ws / 'direct.private.json').write_text('{corrupt json', encoding='utf-8')
    (ws / 'version-restore.private.json').write_text(json.dumps({'phase': 'VERSION_SET'}), encoding='utf-8')
    summaries = jobs.transaction_summaries(job)
    assert 'read_error' in summaries['direct-summary-0.json']
    assert summaries['version-restore-summary-0.json']['phase'] == 'VERSION_SET'
    out_zip = tmp_path / 'support.zip'
    jobs.export_support(job, out_zip)
    assert out_zip.is_file()
    with pytest.raises(FileExistsError):
        jobs.export_support(job, out_zip)

    # 6. devicejob.write_json cleans up .new on NaN failure.
    dj = tmp_path / 'job.private.json'
    with pytest.raises(ValueError):
        devicejob.write_json(dj, {'bad': float('nan')})
    assert not dj.with_name(dj.name + '.new').exists()

    # 7. fwtool lz77/axfs/cpio/mbr/tar hardening.
    # Valid LZ77 0xf0 stream: literal 'A', 'B', back-ref bd=2 len=4 -> 'ABABAB', terminator (0,0).
    stream_ok = bytes([0xf0, 0b00001100, ord('A'), ord('B'), (1 << 4) | 0, 2, 0, 0])
    assert lz77.inflateLz77(io.BytesIO(stream_ok)) == b'ABABAB'
    # Invalid back-reference bd > len(out) must raise ValueError (not ZeroDivisionError / silent corruption).
    stream_bad_bd = bytes([0xf0, 0b00000001, (0 << 4) | 0, 5])
    with pytest.raises(ValueError, match='back-reference'):
        lz77.inflateLz77(io.BytesIO(stream_bad_bd))
    # Truncated LZ77 stream raises ValueError.
    with pytest.raises(ValueError, match='Truncated'):
        lz77.inflateLz77(io.BytesIO(b''))
    with pytest.raises(ValueError, match='Truncated'):
        lz77.inflateLz77(io.BytesIO(b'\x0f\x00\x05\x00abc'))
    # Truncated AXFS / CPIO / MBR headers and out-of-bounds MBR partition raise ValueError.
    with pytest.raises(ValueError):
        list(axfs.readAxfs(io.BytesIO(b'short')))
    with pytest.raises(ValueError):
        list(cpio.readCpio(io.BytesIO(b'070701')))
    bad_mbr = bytearray(512)
    bad_mbr[0x1be:0x1ce] = struct.pack('<B3sB3sII', 0, b'\0\0\0', 0x83, b'\0\0\0', 10, 50)
    bad_mbr[510:512] = b'\x55\xaa'
    with pytest.raises(ValueError, match='extends past end'):
        list(mbr.readMbr(io.BytesIO(bytes(bad_mbr))))
    # tar.readTar cleanly reads and closes.
    tbuf = io.BytesIO()
    with tarfile.open(fileobj=tbuf, mode='w') as tf:
        ti = tarfile.TarInfo('hello.txt'); ti.size = 2
        tf.addfile(ti, io.BytesIO(b'hi'))
    entries = list(tar.readTar(io.BytesIO(tbuf.getvalue())))
    assert len(entries) == 1 and entries[0].path == '/hello.txt'


def test_pass10_sound_v2_to_v3_upgrade_and_factory_layout_completeness(tmp_path):
    import json
    import sys
    sys.path[:0] = [str(ROOT / 'src/shutter_sound'), str(ROOT / 'src/vertical')]
    import boot_sound
    import candidate
    import targeted_sound
    from looktool import photofull, uploadgate, uploadpending, voicelock, whitebalance
    from verticaltool import portraitgauge, portraitlayout

    # 1. Verify factory-layout-2.01.json contains zero raw Sony bytes and covers all project windows.
    layout = json.loads((ROOT / 'src/looks/assets/factory-layout-2.01.json').read_text(encoding='utf-8'))
    assert layout['schema'] == 'a7c2-factory-layout/1'
    assert 'zlib_base64' not in json.dumps(layout)
    ap_rows = layout['programs']['appFw.so']['regions']
    cp_rows = layout['programs']['cpapp-b.bin']['regions']
    covered = lambda rows, at, sz: any(r['offset'] <= at and at + sz <= r['offset'] + r['bytes'] for r in rows)

    for at, old, _ in boot_sound.expected_windows() + list(targeted_sound.EXTRA):
        assert covered(ap_rows, at, len(old)), f'Missing AP sound window {hex(at)}'
    for at, old, _ in voicelock.WINDOWS + voicelock.WB_PRESET_WINDOWS:
        assert covered(ap_rows, at, len(old)), f'Missing AP voicelock window {hex(at)}'
    for portrait, _, delta, _ in portraitlayout.PAIRS:
        assert covered(ap_rows, portrait + delta, 4), f'Missing AP portraitlayout window {hex(portrait + delta)}'
    assert covered(ap_rows, portraitgauge.OFFSET, len(portraitgauge.BEFORE))
    assert covered(ap_rows, portraitgauge.VERTICAL_OFFSET, len(portraitgauge.VERTICAL_BEFORE))

    for at, old, _ in candidate.WINDOWS:
        assert covered(cp_rows, at, len(old)), f'Missing CP sound window {hex(at)}'
    for at, old, _ in whitebalance.WINDOWS:
        assert covered(cp_rows, at, len(old)), f'Missing CP WB window {hex(at)}'
    for at, raw in uploadpending.factory_windows():
        assert covered(cp_rows, at, len(raw)), f'Missing CP uploadpending window {hex(at)}'
    assert covered(cp_rows, photofull.PREFIX_FILE, photofull.PREFIX_END - photofull.PREFIX_FILE)
    ug = [r for r in cp_rows if r['offset'] <= uploadgate.OFFSET and uploadgate.OFFSET + 4 <= r['offset'] + r['bytes']]
    assert len(ug) == 1 and ug[0]['offset'] == uploadgate.OFFSET and ug[0]['bytes'] == 4

    # 2. Verify command.c sound_shutdown_fix upgrades stock, v1 (previous), and v2 (previous2) -> v3 in order.
    cc = shutil.which('cc')
    if os.name != 'posix' or not cc:
        pytest.skip('A POSIX host C compiler is required')
    cbytes = lambda raw: '{' + ','.join(str(v) for v in raw) + '}'
    cfg = tmp_path / 'sound_v3_cfg.h'
    cfg.write_text(f'''
static int test_setpgid(pid_t pid, pid_t pgid) {{
    if (getenv("A7C2_TEST_PGID_DENIED")) {{ errno = EPERM; return -1; }}
    return setpgid(pid, pgid);
}}
#define setpgid test_setpgid
#ifdef __APPLE__
#define st_mtim st_mtimespec
#ifndef MS_REMOUNT
#define MS_REMOUNT 32
#endif
#ifndef MS_RDONLY
#define MS_RDONLY 1
#endif
#ifndef MS_NOSUID
#define MS_NOSUID 2
#endif
#ifndef MS_NODEV
#define MS_NODEV 4
#endif
#ifndef MS_NOEXEC
#define MS_NOEXEC 8
#endif
#ifndef MS_SYNCHRONOUS
#define MS_SYNCHRONOUS 16
#endif
#ifndef MS_MANDLOCK
#define MS_MANDLOCK 64
#endif
#ifndef MS_NOATIME
#define MS_NOATIME 1024
#endif
#ifndef MS_NODIRATIME
#define MS_NODIRATIME 2048
#endif
#ifndef MS_RELATIME
#define MS_RELATIME (1UL << 21)
#endif
#ifndef ST_NODEV
#define ST_NODEV 4
#endif
#ifndef ST_NOEXEC
#define ST_NOEXEC 8
#endif
#ifndef ST_SYNCHRONOUS
#define ST_SYNCHRONOUS 16
#endif
#ifndef ST_MANDLOCK
#define ST_MANDLOCK 64
#endif
#ifndef ST_NOATIME
#define ST_NOATIME 1024
#endif
#ifndef ST_NODIRATIME
#define ST_NODIRATIME 2048
#endif
#ifndef ST_RELATIME
#define ST_RELATIME (1UL << 21)
#endif
#define mount(s, t, fs, f, d) ((void)(s), (void)(t), (void)(fs), (void)(f), (void)(d), 0)
static ssize_t a7c2_test_readlink(const char *p, char *buf, size_t sz) {{
    int fd_num = -1;
    if (sscanf(p, "/proc/self/fd/%d", &fd_num) == 1 && fd_num >= 0) {{
        char tmp[1024];
        if (fcntl(fd_num, F_GETPATH, tmp) == 0) {{
            size_t n = strlen(tmp);
            if (n > sz) n = sz;
            memcpy(buf, tmp, n);
            return (ssize_t)n;
        }}
    }}
    return readlink(p, buf, sz);
}}
#define readlink(p, b, s) a7c2_test_readlink((p), (b), (s))
#endif
#define API_FULL_NATIVE 0
#define API_FIXED_BANK 0
#define API_MENU_ICONS 0
static const unsigned slot_mask = 63, photo_available = 0, sound_available = 1, custom_audio_available = 1;
static const unsigned cp_file_size = 64U, ap_file_size = 256U;
static const struct api_guard look_cp_guards[] = {{{{0, 1, (const unsigned char[]){{0}}}}}};
static const struct api_guard look_ap_guards[] = {{{{0, 1, (const unsigned char[]){{0}}}}}};
static const struct api_guard sound_cp_guards[] = {{{{0, 1, (const unsigned char[]){{0}}}}}};
static const struct api_guard sound_ap_guards[] = {{{{0, 1, (const unsigned char[]){{0}}}}}};
static const struct api_guard custom_ap_guards[] = {{{{0, 1, (const unsigned char[]){{0}}}}}};
struct sound_ap_edit {{unsigned offset, size; const unsigned char *before, *after, *previous, *previous2;}};
static const struct sound_ap_edit sound_lifecycle_edits[] = {{
    {{16, 36, (const unsigned char[]){cbytes(targeted_sound.SHARE_OPEN_BEFORE)}, (const unsigned char[]){cbytes(targeted_sound.SHARE_OPEN_AFTER)}, 0, 0}},
    {{64, 64, (const unsigned char[]){cbytes(targeted_sound.SHARE_BEFORE[:64])}, (const unsigned char[]){cbytes(targeted_sound.SHARE_AFTER[:64])}, (const unsigned char[]){cbytes(targeted_sound.SHARE_PREVIOUS[:64])}, (const unsigned char[]){cbytes(targeted_sound.SHARE_V2[:64])}}},
    {{128, 52, (const unsigned char[]){cbytes(targeted_sound.SHARE_BEFORE[64:])}, (const unsigned char[]){cbytes(targeted_sound.SHARE_AFTER[64:])}, (const unsigned char[]){cbytes(targeted_sound.SHARE_PREVIOUS[64:])}, (const unsigned char[]){cbytes(targeted_sound.SHARE_V2[64:])}}}
}};
static const unsigned sound_variant_offset = 16;
static const unsigned char sound_variant_before[] = {{0,0,0,0}};
static const unsigned char sound_variant_after[] = {{1,0,0,0}};
static const unsigned char sound_front_before[] = {{0,0}};
static const unsigned char sound_mechanical_before[] = {{0,0}};
static const unsigned table_offset = 0, table_magic = 0, table_layout = 0;
static const unsigned photo_mask_offset = 0, photo_params_offset = 0;
static const unsigned label_ids[] = {{0x0200ab2d,0x0200ab2c,0x0200ab2e,0x0200ab2f,0x0200ab30,0x0200ab31}};
static const char *name_files[] = {{"string_english_horizontal.uxc"}};
static const unsigned name_count = 1;
#define SOUND_GATE_SIZE 4
static const unsigned sound_table_offset = 24, sound_gate_offset = 32, sound_front_offset = 40, sound_mechanical_offset = 44;
static const unsigned char sound_tables[][5] = {{{{0,0,0,0,0}},{{1,0,0,0,0}},{{2,0,0,0,0}},{{3,0,0,0,0}}}};
static const unsigned char sound_gates[][SOUND_GATE_SIZE] = {{{{0,0,0,0}},{{1,0,0,0}},{{2,0,0,0}},{{3,0,0,0}}}};
static const unsigned sound_flags[] = {{0, 1, 2, 3}};
static const unsigned sound_states = 4;
static const unsigned char sound_front[] = {{0,0}};
static const unsigned char sound_mechanical[] = {{0,0}};
''', encoding='ascii')
    binary = tmp_path / 'a7c2-api-sound-v3'
    done = subprocess.run([
        cc, '-std=c11', '-Wall', '-Wextra', '-Wno-unused-const-variable', '-Wno-unused-function',
        '-I', str(tmp_path), '-I', str(ROOT / 'src/camera_api'),
        '-DCAMERA_CONFIG="sound_v3_cfg.h"', '-DCAMERA_API_TEST=1',
        str(ROOT / 'src/camera_api/command.c'), '-o', str(binary)
    ], capture_output=True, text=True, timeout=30)
    assert done.returncode == 0, done.stderr

    for variant_name, open_bytes, share_bytes in (
        ('stock', targeted_sound.SHARE_OPEN_BEFORE, targeted_sound.SHARE_BEFORE),
        ('v1', targeted_sound.SHARE_OPEN_BEFORE, targeted_sound.SHARE_PREVIOUS),
        ('v2', targeted_sound.SHARE_OPEN_BEFORE, targeted_sound.SHARE_V2),
    ):
        cam = tmp_path / f'cam-{variant_name}'
        for d in ('cp', 'usr/lib', 'usr/share/avsystemsound', 'setting', 'tmp_wbshd', 'proc/sys/kernel/random'):
            (cam / d).mkdir(parents=True)
        (cam / 'cp/cpapp-b.bin').write_bytes(bytes(64))
        ap = bytearray(256)
        ap[16:52] = open_bytes
        ap[64:180] = share_bytes
        (cam / 'usr/lib/appFw.so').write_bytes(bytes(ap))
        (cam / 'proc/sys/kernel/random/boot_id').write_text('00000000-0000-0000-0000-000000000002\n', encoding='ascii')
        env = dict(os.environ, A7C2_TEST_ROOT=str(cam.resolve()))
        command = [str(binary), 'sound', 'electronic', 'on']
        if variant_name == 'stock':
            for args, payload in ((command, b''), ([str(binary), 'look', '1', 'Test'], bytes(1324))):
                denied = subprocess.run(args, input=payload, env=dict(env, A7C2_TEST_PGID_DENIED='1'),
                                        capture_output=True, timeout=5)
                assert denied.returncode == 1
                assert json.loads(denied.stdout.decode('utf-8')) == {
                    'state': 'failed',
                    'error': 'transaction-process-group',
                    'write_attempted': False,
                }
            assert (cam / 'usr/lib/appFw.so').read_bytes() == ap
            assert (cam / 'cp/cpapp-b.bin').read_bytes() == bytes(64)
            assert not list((cam / 'setting').iterdir())
            assert not list((cam / 'tmp_wbshd').iterdir())
        res = subprocess.run(command, env=env, start_new_session=(variant_name == 'v2'),
                             capture_output=True, text=True, timeout=5)
        assert res.returncode == 0, f'{variant_name}: {res.stdout} {res.stderr}'
        updated = (cam / 'usr/lib/appFw.so').read_bytes()
        assert updated[16:52] == targeted_sound.SHARE_OPEN_AFTER, variant_name
        assert updated[64:180] == targeted_sound.SHARE_AFTER, variant_name
        if variant_name != 'stock':
            continue

        # An actual sound write created a pending task on this boot. Interrupt
        # the following look after its first CP write has extended the file.
        app = cam / 'usr/share/app'
        app.mkdir()
        count = 2866
        uxc = bytearray(b'uxc\x07\0\0\0\0' + struct.pack('<HHI', 8, 5, count | (count << 12)) + b'\xff\xff' * count)
        struct.pack_into('<H', uxc, 16 + 2 * (0xab2d - 0xa000), 0)
        uxc.extend(struct.pack('<I4s', 0x1e00ab2d, b'ST\0\0'))
        name = app / 'string_english_horizontal.uxc'
        name.write_bytes(uxc)
        cp = cam / 'cp/cpapp-b.bin'
        cp_before = cp.read_bytes()
        task_file = cam / 'setting/a7c2-api.task'
        prior_sound = task_file.read_bytes()
        for previous in (prior_sound, prior_sound.replace(b' sound\n', b' look\n')):
            task_file.write_bytes(previous)
            look = subprocess.run([str(binary), 'look', '1', 'Test'], input=bytes(1324),
                                  env=dict(env, A7C2_API_FAIL_WRITE='2'), capture_output=True, timeout=5)
            assert look.returncode == 1
            assert json.loads(look.stdout) == dict(state='failed', error='injected-write-failure', rollback_complete=True, write_attempted=True)
            assert cp.read_bytes() == cp_before and name.read_bytes() == uxc
            assert not list((cam / 'tmp_wbshd').iterdir())
            assert task_file.read_bytes() == previous
        task_file.write_bytes(prior_sound)
        task = subprocess.run([str(binary), 'task'], env=env, check=True, capture_output=True, timeout=5)
        assert json.loads(task.stdout) == dict(state='pending_reload', operation='sound')
        another_sound = [str(binary), 'sound', 'electronic', 'off']
        denied = subprocess.run(another_sound, env=env, capture_output=True, timeout=5)
        assert denied.returncode == 1 and json.loads(denied.stdout) == dict(
            state='failed', error='pending-reload', write_attempted=False)
        (cam / 'proc/sys/kernel/random/boot_id').write_text('00000000-0000-0000-0000-000000000003\n', encoding='ascii')
        subprocess.run(another_sound, env=env, check=True, capture_output=True, timeout=5)


def test_sound_switch_canonicalizes_stock_and_legacy_cp_states(tmp_path):
    import json
    cc = shutil.which('cc')
    if os.name != 'posix' or not cc:
        pytest.skip('A POSIX host C compiler is required')
    (tmp_path / 'sound_canon_cfg.h').write_text(r'''
#ifdef __APPLE__
#define st_mtim st_mtimespec
#ifndef MS_REMOUNT
#define MS_REMOUNT 32
#endif
#ifndef MS_RDONLY
#define MS_RDONLY 1
#endif
#ifndef MS_NOSUID
#define MS_NOSUID 2
#endif
#ifndef MS_NODEV
#define MS_NODEV 4
#endif
#ifndef MS_NOEXEC
#define MS_NOEXEC 8
#endif
#ifndef MS_SYNCHRONOUS
#define MS_SYNCHRONOUS 16
#endif
#ifndef MS_MANDLOCK
#define MS_MANDLOCK 64
#endif
#ifndef MS_NOATIME
#define MS_NOATIME 1024
#endif
#ifndef MS_NODIRATIME
#define MS_NODIRATIME 2048
#endif
#ifndef MS_RELATIME
#define MS_RELATIME (1UL << 21)
#endif
#ifndef ST_NODEV
#define ST_NODEV 4
#endif
#ifndef ST_NOEXEC
#define ST_NOEXEC 8
#endif
#ifndef ST_SYNCHRONOUS
#define ST_SYNCHRONOUS 16
#endif
#ifndef ST_MANDLOCK
#define ST_MANDLOCK 64
#endif
#ifndef ST_NOATIME
#define ST_NOATIME 1024
#endif
#ifndef ST_NODIRATIME
#define ST_NODIRATIME 2048
#endif
#ifndef ST_RELATIME
#define ST_RELATIME (1UL << 21)
#endif
#define mount(s, t, fs, f, d) ((void)(s), (void)(t), (void)(fs), (void)(f), (void)(d), 0)
static ssize_t a7c2_test_readlink(const char *p, char *buf, size_t sz) {
    int fd_num = -1;
    if (sscanf(p, "/proc/self/fd/%d", &fd_num) == 1 && fd_num >= 0) {
        char tmp[1024];
        if (fcntl(fd_num, F_GETPATH, tmp) == 0) {
            size_t n = strlen(tmp);
            if (n > sz) n = sz;
            memcpy(buf, tmp, n);
            return (ssize_t)n;
        }
    }
    return readlink(p, buf, sz);
}
#define readlink(p, b, s) a7c2_test_readlink((p), (b), (s))
#endif
#define API_FULL_NATIVE 0
#define API_FIXED_BANK 0
#define API_MENU_ICONS 0
static const unsigned slot_mask = 63, photo_available = 0, sound_available = 1, custom_audio_available = 1;
static const unsigned cp_file_size = 64U, ap_file_size = 64U;
static const struct api_guard look_cp_guards[] = {{0, 1, (const unsigned char[]){0}}};
static const struct api_guard look_ap_guards[] = {{0, 1, (const unsigned char[]){0}}};
static const struct api_guard sound_cp_guards[] = {{0, 1, (const unsigned char[]){0}}};
static const struct api_guard sound_ap_guards[] = {{0, 1, (const unsigned char[]){0}}};
static const struct api_guard custom_ap_guards[] = {{0, 1, (const unsigned char[]){0}}};
struct sound_ap_edit {unsigned offset, size; const unsigned char *before, *after, *previous, *previous2;};
static const struct sound_ap_edit sound_lifecycle_edits[] = {{0, 1, (const unsigned char[]){0}, (const unsigned char[]){0}, 0, 0}};
static const unsigned sound_variant_offset = 16;
static const unsigned char sound_variant_before[] = {0,0,0,0};
static const unsigned char sound_variant_after[] = {1,0,0,0};
static const unsigned char sound_front_before[] = {0x11, 0x22};
static const unsigned char sound_mechanical_before[] = {0x33, 0x44};
static const unsigned table_offset = 0, table_magic = 0, table_layout = 0;
static const unsigned photo_mask_offset = 0, photo_params_offset = 0;
static const unsigned label_ids[] = {0x0200ab2d,0x0200ab2c,0x0200ab2e,0x0200ab2f,0x0200ab30,0x0200ab31};
static const char *name_files[] = {"string_english_horizontal.uxc"};
static const unsigned name_count = 1;
#define SOUND_GATE_SIZE 4
static const unsigned sound_table_offset = 24, sound_gate_offset = 32, sound_front_offset = 40, sound_mechanical_offset = 44;
/* Rows 0..3: canonical muted/mechanical/electronic/both. Rows 4..5: stock (flag 1) and legacy (flag 3). */
static const unsigned char sound_tables[][5] = {
    {0,0,0,0,0}, {1,1,1,1,1}, {2,2,2,2,2}, {3,3,3,3,3},
    {9,9,9,9,9}, {9,9,9,9,9},
};
static const unsigned char sound_gates[][SOUND_GATE_SIZE] = {
    {0,0,0,0}, {1,1,1,1}, {2,2,2,2}, {3,3,3,3},
    {8,8,8,8}, {7,7,7,7},
};
static const unsigned sound_flags[] = {0, 1, 2, 3, 1, 3};
static const unsigned sound_states = 6;
static const unsigned char sound_front[] = {0xAA, 0xBB};
static const unsigned char sound_mechanical[] = {0xCC, 0xDD};
''', encoding='ascii')
    binary = tmp_path / 'a7c2-api-sound-canon'
    done = subprocess.run([
        cc, '-std=c11', '-Wall', '-Wextra', '-Wno-unused-const-variable', '-Wno-unused-function',
        '-I', str(tmp_path), '-I', str(ROOT / 'src/camera_api'),
        '-DCAMERA_CONFIG="sound_canon_cfg.h"', '-DCAMERA_API_TEST=1',
        str(ROOT / 'src/camera_api/command.c'), '-o', str(binary),
    ], capture_output=True, text=True, timeout=30)
    assert done.returncode == 0, done.stderr

    for case_name, init_table, init_gate, init_front, init_mech, args, expect_idx in (
        ('stock-to-canonical-mech', b'\x09'*5, b'\x08'*4, b'\x11\x22', b'\x33\x44', ['sound', 'mechanical', 'on'], 1),
        ('legacy-to-canonical-both', b'\x09'*5, b'\x07'*4, b'\xaa\xbb', b'\xcc\xdd', ['sound', 'both', 'on'], 3),
    ):
        cam = tmp_path / case_name
        for d in ('cp', 'usr/lib', 'usr/share/avsystemsound', 'setting', 'tmp_wbshd', 'proc/sys/kernel/random'):
            (cam / d).mkdir(parents=True)
        cp = bytearray(64)
        cp[24:29] = init_table
        cp[32:36] = init_gate
        cp[40:42] = init_front
        cp[44:46] = init_mech
        (cam / 'cp/cpapp-b.bin').write_bytes(bytes(cp))
        (cam / 'usr/lib/appFw.so').write_bytes(bytes(64))
        (cam / 'proc/sys/kernel/random/boot_id').write_text('00000000-0000-0000-0000-000000000010\n', encoding='ascii')
        env = dict(os.environ, A7C2_TEST_ROOT=str(cam.resolve()))

        res = subprocess.run([str(binary)] + args, env=env, capture_output=True, text=True, timeout=5)
        assert res.returncode == 0, f'{case_name}: {res.stdout} {res.stderr}'
        body = json.loads(res.stdout)
        assert body.get('state') == 'pending_reload', (case_name, body)
        assert 'undo' not in body
        assert not list((cam / 'setting').glob('a7c2-api.undo.*'))
        after = (cam / 'cp/cpapp-b.bin').read_bytes()
        assert after[24:29] == bytes([expect_idx]) * 5, case_name
        assert after[32:36] == bytes([expect_idx]) * 4, case_name
        assert after[40:42] == b'\xaa\xbb' and after[44:46] == b'\xcc\xdd', case_name

        # Once canonical on a new boot, requesting the same state skips CP writes completely.
        (cam / 'proc/sys/kernel/random/boot_id').write_text('00000000-0000-0000-0000-000000000011\n', encoding='ascii')
        res2 = subprocess.run([str(binary)] + args, env=env, capture_output=True, text=True, timeout=5)
        assert res2.returncode == 0, f'{case_name} repeat: {res2.stdout} {res2.stderr}'
        body2 = json.loads(res2.stdout)
        assert 'undo' not in body2
        assert not list((cam / 'setting').glob('a7c2-api.undo.*'))
        assert (cam / 'cp/cpapp-b.bin').read_bytes() == after


def test_vectorized_fdat_decrypt_encrypt_and_chunked_file_parity(monkeypatch):
    import io
    from desktopapp import firmwaresign
    from desktopapp.vendor.fwtool.io import ChunkedFile
    from desktopapp.vendor.fwtool.sony import constants, fdat

    # 1. ChunkedFile O(1) cursor reads & seek match exact reference bytes.
    chunks = [bytes((i * 31 + j) & 0xff for j in range(137)) for i in range(60)]
    expected = b''.join(chunks)

    stream = ChunkedFile(lambda: iter(chunks))
    out = bytearray()
    for step in (1, 7, 136, 137, 138, 1024, 4096):
        out.extend(stream.read(step))
    out.extend(stream.read())
    assert bytes(out) == expected
    assert stream.tell() == len(expected)
    stream.seek(0)
    assert stream.read(len(expected)) == expected

    # 2. Vectorized encrypt_stream & AesCbcCrypter.decrypt match pure-Python fallback across batch boundaries.
    _, _, RSA, _, _ = firmwaresign.crypto()
    rsa_key = RSA.generate(2048)
    iv = bytes(range(16, 32))
    batch_payload = 4096 * 1020
    edge_sizes = (1, 1019, 1020, 1021, 2040, batch_payload - 1, batch_payload, batch_payload + 1, 2 * batch_payload + 777)

    for size in edge_sizes:
        plain = os.urandom(size)
        vec_enc = io.BytesIO()
        firmwaresign.encrypt_stream(io.BytesIO(plain), vec_enc, rsa_key, iv=iv)
        vec_cipher = vec_enc.getvalue()

        with monkeypatch.context() as mp:
            mp.setattr(firmwaresign, '_np', None)
            py_enc = io.BytesIO()
            firmwaresign.encrypt_stream(io.BytesIO(plain), py_enc, rsa_key, iv=iv)
            py_cipher = py_enc.getvalue()
        assert vec_cipher == py_cipher, f'encrypt mismatch at size={size}'

        crypter = fdat.AesCbcCrypter(constants.key_aes, constants.key_cxd90057_k8)
        vec_plain = crypter.decrypt(io.BytesIO(vec_cipher)).read()
        with monkeypatch.context() as mp:
            mp.setattr(fdat, '_np', None)
            py_plain = fdat.AesCbcCrypter(constants.key_aes, constants.key_cxd90057_k8).decrypt(io.BytesIO(vec_cipher)).read()
        assert vec_plain == plain == py_plain, f'decrypt mismatch at size={size}'

    # 3. Vectorized AesCbcCrypter rejects bad checksum, bad size, truncation, and missing/early end flag.
    sample = os.urandom(20 * 1020 + 500)
    enc_buf = io.BytesIO()
    firmwaresign.encrypt_stream(io.BytesIO(sample), enc_buf, rsa_key, iv=iv)
    good_cipher = enc_buf.getvalue()

    # Wrong key fails fast on block 0.
    with pytest.raises(fdat.BlockCryptException, match='Wrong checksum'):
        fdat.AesCbcCrypter(constants.key_aes, bytes(16)).decrypt(io.BytesIO(good_cipher)).read()

    # Corrupt a payload byte (past the first 16-byte AES block) in a non-zero block inside the first batch.
    bad_mid = bytearray(good_cipher)
    bad_mid[5 * 1024 + 40] ^= 0x01
    with pytest.raises(fdat.BlockCryptException, match='Wrong checksum'):
        fdat.AesCbcCrypter(constants.key_aes, constants.key_cxd90057_k8).decrypt(io.BytesIO(bytes(bad_mid))).read()

    # Truncated ciphertext (non-multiple of 1024).
    with pytest.raises(fdat.BlockCryptException, match='Invalid FDAT size'):
        fdat.AesCbcCrypter(constants.key_aes, constants.key_cxd90057_k8).decrypt(io.BytesIO(good_cipher[:-10])).read()

    # Missing terminal end flag (strip last ciphertext block, keeping IV+signature trailer).
    no_end = good_cipher[:-0x110 - 1024] + good_cipher[-0x110:]
    with pytest.raises(fdat.BlockCryptException, match='Wrong last block flag'):
        fdat.AesCbcCrypter(constants.key_aes, constants.key_cxd90057_k8).decrypt(io.BytesIO(no_end)).read()

    # Premature end flag & oversized payload in a mid-batch block (valid CBC + valid checksums).
    AES, _, _, _, _ = firmwaresign.crypto()
    def make_valid_stream(headers_and_payloads):
        raw_blocks = bytearray()
        for hdr, body in headers_and_payloads:
            b = struct.pack('<H', hdr) + body + b'\xff' * (1020 - len(body))
            csum = sum(struct.unpack('<511H', b)) & 0xffff
            raw_blocks += struct.pack('<H', csum) + b
        ecb = AES.new(constants.key_aes, AES.MODE_ECB)
        cbc = AES.new(constants.key_cxd90057_k8, AES.MODE_CBC, iv)
        enc = ecb.encrypt(bytes(raw_blocks[:512])) + cbc.encrypt(bytes(raw_blocks[512:]))
        return enc + iv + bytes(256)

    premature_end = make_valid_stream([(1020, b'a' * 1020), (1020 | 0x8000, b'b' * 1020), (500 | 0x8000, b'c' * 500)])
    with pytest.raises(fdat.BlockCryptException, match='Wrong last block flag'):
        fdat.AesCbcCrypter(constants.key_aes, constants.key_cxd90057_k8).decrypt(io.BytesIO(premature_end)).read()

    oversized_mid = make_valid_stream([(1020, b'a' * 1020), (1021 | 0x8000, b'b' * 1020)])
    with pytest.raises(fdat.BlockCryptException, match='Wrong block payload size'):
        fdat.AesCbcCrypter(constants.key_aes, constants.key_cxd90057_k8).decrypt(io.BytesIO(oversized_mid)).read()
