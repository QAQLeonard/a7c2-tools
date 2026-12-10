"""On-camera API flush budget: one journal flush per batch, ordered target writes."""
import hashlib
import json
import os
import shutil
import struct
import subprocess

import pytest

from desktopapp.paths import ROOT
from looktool import fixedbank
from test_photoformat import curve

NAMES = 6
CP_SIZE = 0x1140B80
CURVE_AT = 0x1000
FIXED_SOURCE = 0x1103000
FIXED_ROOT = 0x01209B40 - 0x108000
FIXED_BASE = 0x02A80000
FIXED_CAPACITY = 0x80000
LABELS = (0x0200ab2d, 0x0200ab2c, 0x0200ab2e, 0x0200ab2f, 0x0200ab30, 0x0200ab31)

CONFIG = r'''
#ifdef __APPLE__
#define st_mtim st_mtimespec
#define MS_REMOUNT 32
#define MS_RDONLY 1
#define MS_NOSUID 2
#define MS_NODEV 4
#define MS_NOEXEC 8
#define MS_SYNCHRONOUS 16
#define MS_MANDLOCK 64
#define MS_NOATIME 1024
#define MS_NODIRATIME 2048
#define MS_RELATIME (1UL << 21)
#define ST_NODEV 4
#define ST_NOEXEC 8
#define ST_SYNCHRONOUS 16
#define ST_MANDLOCK 64
#define ST_NOATIME 1024
#define ST_NODIRATIME 2048
#define ST_RELATIME (1UL << 21)
static ssize_t a7c2_test_readlink(const char *p, char *buf, size_t sz) {
    int n = -1; char tmp[1024];
    if (sscanf(p, "/proc/self/fd/%d", &n) == 1 && n >= 0 && fcntl(n, F_GETPATH, tmp) == 0) {
        size_t k = strlen(tmp); if (k > sz) k = sz; memcpy(buf, tmp, k); return (ssize_t)k; }
    return readlink(p, buf, sz);
}
#define readlink(p, b, s) a7c2_test_readlink((p), (b), (s))
#endif
#define mount(s, t, fs, f, d) ((void)(s), (void)(t), (void)(fs), (void)(f), (void)(d), 0)
static unsigned long a7c2_fsyncs;
static int journal_sync_fd = -1;
static void a7c2_report(void) { fprintf(stderr, "FSYNCS %lu\n", a7c2_fsyncs); }
static void a7c2_trace(char kind, int fd, long long at, size_t size) {
    struct stat st;
    if (getenv("A7C2_TRACE") && !fstat(fd, &st))
        fprintf(stderr, "%c %llu %lld %zu\n", kind, (unsigned long long)st.st_ino, at, size);
}
static int a7c2_fsync(int fd) {
    static int directory_syncs;
    const char *fail = getenv("A7C2_FAIL_TASK_DIRECTORY_SYNC");
    struct stat st;
    if (!a7c2_fsyncs++) atexit(a7c2_report);
    a7c2_trace('F', fd, 0, 0);
    if (fd == journal_sync_fd) {
        journal_sync_fd = -1;
        errno = EIO;
        return -1;
    }
    if (fail && fstat(fd, &st) == 0 && S_ISDIR(st.st_mode)) {
        ++directory_syncs;
        if (directory_syncs == 2 || (directory_syncs > 2 && !strcmp(fail, "persist"))) {
            errno = EIO;
            return -1;
        }
    }
    return fsync(fd);
}
static ssize_t a7c2_pwrite(int fd, const void *data, size_t size, off_t at) {
    static int matching_writes;
    static int short_write_fd = -1;
    const char *fail_at = getenv("A7C2_FAIL_SECOND_WRITE_AT");
    const char *journal_failure = getenv("A7C2_FAIL_JOURNAL");
    a7c2_trace('W', fd, (long long)at, size);
    if (fd == short_write_fd) {
        short_write_fd = -1;
        errno = EIO;
        return -1;
    }
    if (journal_failure && size == 8 && !memcmp(data, "COMMIT01", 8)) {
        if (!strcmp(journal_failure, "commit-sync") || !strcmp(journal_failure, "rollback-sync"))
            journal_sync_fd = fd;
        if (!strcmp(journal_failure, "commit-write")) {
            short_write_fd = fd;
            return pwrite(fd, data, 4, at);
        }
    }
    if (journal_failure && !strcmp(journal_failure, "rollback-sync") &&
        size == 8 && !memcmp(data, "RBFAIL01", 8)) journal_sync_fd = fd;
    if (journal_failure && !strcmp(journal_failure, "record-write") && at == 8 && size == 32) {
        short_write_fd = fd;
        return pwrite(fd, data, 16, at);
    }
    if (fail_at && at == strtoll(fail_at, NULL, 10) && ++matching_writes == 2) {
        errno = EIO;
        return -1;
    }
    return pwrite(fd, data, size, at);
}
static int a7c2_ftruncate(int fd, off_t size) {
    a7c2_trace('T', fd, (long long)size, 0);
    return ftruncate(fd, size);
}
#define fsync(fd) a7c2_fsync(fd)
#define pwrite(fd, data, size, at) a7c2_pwrite((fd), (data), (size), (at))
#define ftruncate(fd, size) a7c2_ftruncate((fd), (size))
#define API_FULL_NATIVE 1
#define API_FIXED_BANK 1
#define API_MENU_ICONS 0
static const unsigned slot_mask = 63, photo_available = 1, sound_available = 1, custom_audio_available = 0;
static const unsigned cp_file_size = @CP@U, ap_file_size = 64U;
static const struct api_guard look_cp_guards[] = {{0, 1, (const unsigned char[]){0}}};
static const struct api_guard look_ap_guards[] = {{0, 1, (const unsigned char[]){0}}};
static const struct api_guard sound_cp_guards[] = {{0, 1, (const unsigned char[]){0}}};
static const struct api_guard sound_ap_guards[] = {{0, 1, (const unsigned char[]){0}}};
static const struct api_guard custom_ap_guards[] = {{0, 1, (const unsigned char[]){0}}};
struct sound_ap_edit {unsigned offset, size; const unsigned char *before, *after, *previous, *previous2;};
static const struct sound_ap_edit sound_lifecycle_edits[] = {{0, 1, (const unsigned char[]){0}, (const unsigned char[]){0}, 0, 0}};
static const unsigned sound_variant_offset = 16;
static const unsigned char sound_variant_before[] = {0,0,0,0}, sound_variant_after[] = {1,0,0,0};
static const unsigned char sound_front_before[] = {0x11,0x22}, sound_mechanical_before[] = {0x33,0x44};
static const unsigned table_offset = 0, table_magic = 0, table_layout = 0;
static const unsigned photo_mask_offset = 0, photo_params_offset = 0;
static const unsigned label_ids[] = {@LABELS@};
static const char *name_files[] = {@NAMES@};
static const unsigned name_count = @COUNT@;
#define SOUND_GATE_SIZE 4
static const unsigned sound_table_offset = 24, sound_gate_offset = 32, sound_front_offset = 40, sound_mechanical_offset = 44;
static const unsigned char sound_tables[][5] = {{0,0,0,0,0},{1,1,1,1,1},{2,2,2,2,2},{3,3,3,3,3},{9,9,9,9,9},{9,9,9,9,9}};
static const unsigned char sound_gates[][SOUND_GATE_SIZE] = {{0,0,0,0},{1,1,1,1},{2,2,2,2},{3,3,3,3},{8,8,8,8},{7,7,7,7}};
static const unsigned sound_flags[] = {0,1,2,3,1,3};
static const unsigned sound_states = 6;
static const unsigned char sound_front[] = {0xAA,0xBB}, sound_mechanical[] = {0xCC,0xDD};
#define FIXED_SOURCE @SOURCE@U
#define FIXED_BYTES @BYTES@U
#define FIXED_ROOT @ROOT@U
#define FIXED_BASE @BASE@U
#define FIXED_CAPACITY @CAPACITY@U
static const unsigned char fixed_native_basis[1792] = {0};
'''


def fixed_image():
    native = bytearray(1400)
    for row in (0, 10):
        for col in range(7):
            struct.pack_into('<I', native, row * 28 + col * 4, 0x108000 + CURVE_AT)
    record = bytearray(fixedbank.FIXED_RECORD + 4)
    for col in range(14):
        record[912 + col * 576:912 + (col + 1) * 576] = curve()
    entries = [(bytes(fixedbank.GRID_BYTES), bytes(record), 0)] * 6
    return bytes(native), fixedbank.build(bytes(native), bytes(fixedbank.BASIS_BYTES), entries, 0x3f)


def title_file(title):
    count = 2866
    pointers = [0xffff] * count
    body = bytearray()
    for rid in LABELS:
        pointers[(rid & 0xffffff) - 0xa000] = len(body) // 4
        text = title.encode() + b'\0'
        body += struct.pack('<I', 0x1e000000 | (rid & 0xffffff)) + text + bytes((-len(text)) % 4)
    raw = bytearray(b'uxc\x07\0\0\0\0' + struct.pack('<HHI', 8, 5, count | (count << 12)))
    raw += b''.join(struct.pack('<H', p) for p in pointers)
    raw += bytes(((16 + count * 2 + 3) & ~3) - len(raw))
    return bytes(raw + body)


def read_title(raw, rid):
    count = 2866
    base = (16 + count * 2 + 3) & ~3
    pointer = struct.unpack_from('<H', raw, 16 + 2 * ((rid & 0xffffff) - 0xa000))[0]
    at = base + pointer * 4
    assert struct.unpack_from('<I', raw, at)[0] == 0x1e000000 | (rid & 0xffffff)
    return raw[at + 4:raw.index(b'\0', at + 4)].decode()


@pytest.fixture(scope='module')
def flush_api(tmp_path_factory):
    cc = shutil.which('cc')
    if os.name != 'posix' or not cc:
        pytest.skip('A POSIX host C compiler is required')
    work = tmp_path_factory.mktemp('api-flush')
    native, image = fixed_image()
    names = [f'string_n{i}_horizontal.uxc' for i in range(NAMES)]
    values = dict(CP=CP_SIZE, LABELS=','.join(map(str, LABELS)), NAMES=','.join(json.dumps(n) for n in names),
                  COUNT=NAMES, SOURCE=FIXED_SOURCE, BYTES=len(image), ROOT=FIXED_ROOT, BASE=FIXED_BASE,
                  CAPACITY=FIXED_CAPACITY)
    config = CONFIG
    for key, value in values.items():
        config = config.replace('@' + key + '@', str(value))
    (work / 'flush_cfg.h').write_text(config, encoding='ascii')
    binary = work / 'a7c2-api'
    done = subprocess.run([cc, '-std=c11', '-Wall', '-Wextra', '-Wno-unused-const-variable',
                           '-Wno-unused-function', '-Wno-misleading-indentation', '-Werror',
                           '-I', str(work), '-I', str(ROOT / 'src/camera_api'),
                           '-DCAMERA_CONFIG="flush_cfg.h"', '-DCAMERA_API_TEST=1',
                           str(ROOT / 'src/camera_api/command.c'), '-o', str(binary)],
                          capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr

    def camera(path):
        for folder in ('cp', 'usr/lib', 'usr/share/app', 'usr/share/avsystemsound', 'setting', 'tmp_wbshd',
                       'proc/sys/kernel/random'):
            (path / folder).mkdir(parents=True)
        with (path / 'cp/cpapp-b.bin').open('wb') as cp:
            cp.truncate(CP_SIZE)
            for at, raw in ((24, b'\x09' * 5), (32, b'\x08' * 4), (40, b'\x11\x22'), (44, b'\x33\x44'),
                            (CURVE_AT, curve()), (0x1209480 - 0x108000, native),
                            (FIXED_ROOT, struct.pack('<2I', FIXED_BASE, FIXED_CAPACITY)), (FIXED_SOURCE, image)):
                cp.seek(at)
                cp.write(raw)
        (path / 'usr/lib/appFw.so').write_bytes(bytes(64))
        for name in names:
            (path / 'usr/share/app' / name).write_bytes(title_file('ST'))
        (path / 'proc/sys/kernel/random/boot_id').write_text('00000000-0000-0000-0000-000000000001\n',
                                                              encoding='ascii')
        return path

    def run(path, args, data=b'', *, fd_limit=None, **extra):
        command = [str(binary), *args]
        if fd_limit is not None:
            command = ['/bin/sh', '-c', 'ulimit -n "$1" || exit; shift; exec "$@"', 'sh', str(fd_limit), *command]
        done = subprocess.run(command, input=data, capture_output=True, timeout=30,
                              env=dict(os.environ, A7C2_TEST_ROOT=str(path.resolve()), **extra))
        lines = done.stderr.decode().splitlines()
        flushes = [int(line.split()[1]) for line in lines if line.startswith('FSYNCS')]
        run.trace = [(kind, int(ino), int(at), int(size)) for kind, ino, at, size in
                     (line.split() for line in lines if line[:2] in ('W ', 'F ', 'T '))]
        return done.returncode, json.loads(done.stdout), flushes[0] if flushes else 0

    return camera, run, names, image


def digests(path):
    return {str(p.relative_to(path)): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(path.rglob('*')) if p.is_file() and p.parent.name != 'setting'}


def test_fixed_look_write_flushes_each_journal_batch_once(flush_api, tmp_path):
    camera, run, names, image = flush_api
    cam = camera(tmp_path / 'cam')
    code, body, flushes = run(cam, ['look', '2', 'Renamed'], bytes(1324))
    assert code == 0 and body['state'] == 'pending_reload', body
    for name in names:
        raw = (cam / 'usr/share/app' / name).read_bytes()
        assert read_title(raw, LABELS[1]) == 'Renamed' and read_title(raw, LABELS[0]) == 'ST'
    cp = (cam / 'cp/cpapp-b.bin').read_bytes()
    assert cp[FIXED_ROOT:FIXED_ROOT + 8] == struct.pack('<2I', FIXED_BASE, FIXED_CAPACITY)
    assert fixedbank.parse(cp[FIXED_SOURCE:FIXED_SOURCE + len(image)])['mask'] == 0x3f
    # Each title file keeps two ordered target flushes (record, then pointer).
    # Before batching, every row also paid its own journal flush: 4 * NAMES + 17.
    assert flushes == 2 * NAMES + 14, flushes
    journal = (cam / 'setting' / body['undo']).read_bytes()
    assert journal[:8] == b'A7IUNDO1' and journal.endswith(b'COMMIT01')


def test_sound_switch_keeps_ordered_rows_with_one_journal_flush(flush_api, tmp_path):
    camera, run, _, _ = flush_api
    cam = camera(tmp_path / 'cam')
    code, body, flushes = run(cam, ['sound', 'mechanical', 'on'])
    assert code == 0 and body['state'] == 'pending_reload', body
    cp = (cam / 'cp/cpapp-b.bin').read_bytes()
    assert cp[24:29] == b'\x01' * 5 and cp[32:36] == b'\x01' * 4
    assert cp[40:42] == b'\xaa\xbb' and cp[44:46] == b'\xcc\xdd'
    assert flushes == 12, flushes  # previously 15: four rows each flushed the journal


@pytest.mark.parametrize('failure', ['commit-sync', 'commit-write', 'record-write'])
def test_journal_has_one_terminal_marker_after_write_failure(flush_api, tmp_path, failure):
    camera, run, _, _ = flush_api
    cam = camera(tmp_path / 'cam')
    before = digests(cam)
    code, body, _ = run(cam, ['sound', 'mechanical', 'on'], A7C2_FAIL_JOURNAL=failure, A7C2_TRACE='1')
    assert code == 1
    error = 'undo-write' if failure == 'record-write' else 'undo-finish'
    assert body == dict(state='failed', error=error, rollback_complete=True)
    assert digests(cam) == before
    assert not (cam / 'tmp_wbshd/a7c2-resource-update.lock').exists()

    expected = b'A7IUNDO1'
    if failure != 'record-write':
        for offset, old in [(24, b'\x09' * 5), (32, b'\x08' * 4), (40, b'\x11\x22'), (44, b'\x33\x44')]:
            expected += struct.pack('<4Q', 0, offset, CP_SIZE, len(old)) + old
    journal, = (cam / 'setting').glob('a7c2-api.undo.*')
    assert journal.read_bytes() == expected + b'ROLLBK01'
    if failure != 'record-write':
        inode = journal.stat().st_ino
        marker_writes = [i for i, row in enumerate(run.trace) if row == ('W', inode, len(expected), 8)]
        assert len(marker_writes) == 3  # commit attempt, invalidation, completed rollback
        invalidation = marker_writes[1]
        assert run.trace[invalidation + 1] == ('F', inode, 0, 0)
        cp_inode = (cam / 'cp/cpapp-b.bin').stat().st_ino
        cp_writes = [i for i, (op, ino, _, _) in enumerate(run.trace) if op == 'W' and ino == cp_inode]
        assert len(cp_writes) == 8 and cp_writes[3] < invalidation < cp_writes[4]


def test_failed_commit_marker_invalidation_stops_rollback(flush_api, tmp_path):
    camera, run, _, _ = flush_api
    cam = camera(tmp_path / 'cam')
    code, body, _ = run(cam, ['sound', 'mechanical', 'on'], A7C2_FAIL_JOURNAL='rollback-sync', A7C2_TRACE='1')
    assert code == 1 and body == dict(state='failed', error='rollback-incomplete', rollback_complete=False)
    cp = cam / 'cp/cpapp-b.bin'
    assert len([row for row in run.trace if row[:2] == ('W', cp.stat().st_ino)]) == 4
    assert (cam / 'tmp_wbshd/a7c2-resource-update.lock').is_dir()
    assert (cam / 'setting/a7c2-api.task').read_text().startswith('failed ')


def test_fixed_look_commit_sync_failure_restores_the_previous_root(flush_api, tmp_path):
    camera, run, _, _ = flush_api
    cam = camera(tmp_path / 'cam')
    control = camera(tmp_path / 'control')
    before = digests(cam)
    args = ['look', '3', 'New']
    data = bytes(1324)
    code, body, _ = run(control, args, data)
    assert code == 0
    committed = (control / 'setting' / body['undo']).read_bytes()
    assert committed.endswith(b'COMMIT01')

    code, body, _ = run(cam, args, data, A7C2_FAIL_JOURNAL='commit-sync')
    assert code == 1 and body == dict(state='failed', error='undo-finish', rollback_complete=True)
    assert digests(cam) == before
    journal, = (cam / 'setting').glob('a7c2-api.undo.*')
    assert journal.read_bytes() == committed[:-8] + b'ROLLBK01'


def test_title_batch_reuses_undo_descriptors(flush_api, tmp_path):
    camera, run, names, _ = flush_api
    cam = camera(tmp_path / 'cam')
    code, body, _ = run(cam, ['look', '2', 'Limited'], bytes(1324), fd_limit=NAMES + 8)
    assert code == 0 and body['state'] == 'pending_reload', body
    for name in names:
        assert read_title((cam / 'usr/share/app' / name).read_bytes(), LABELS[1]) == 'Limited'


@pytest.mark.parametrize('fail_at', [1, 3, 5, 2 * NAMES + 4])
def test_batched_journal_rolls_back_every_file(flush_api, tmp_path, fail_at):
    camera, run, _, _ = flush_api
    cam = camera(tmp_path / 'cam')
    before = digests(cam)
    code, body, _ = run(cam, ['look', '3', 'Rolled back'], bytes(1324), A7C2_API_FAIL_WRITE=str(fail_at))
    assert code == 1
    assert body == dict(state='failed', error='injected-write-failure', rollback_complete=True)
    assert digests(cam) == before


def test_rollback_leaves_fixed_root_unpublished_if_slot_restore_fails(flush_api, tmp_path):
    camera, run, _, _ = flush_api
    cam = camera(tmp_path / 'cam')
    slot_offset = FIXED_SOURCE + 0x2000 + 2 * 0x3100
    code, body, _ = run(cam, ['look', '3', 'New'], bytes(1324),
                        A7C2_API_FAIL_WRITE=str(2 * NAMES + 5),
                        A7C2_FAIL_SECOND_WRITE_AT=str(slot_offset))
    assert code == 1 and body == dict(state='failed', error='rollback-incomplete', rollback_complete=False)
    with (cam / 'cp/cpapp-b.bin').open('rb') as cp:
        cp.seek(FIXED_ROOT)
        assert cp.read(4) == bytes(4)
    journal, = (cam / 'setting').glob('a7c2-api.undo.*')
    assert journal.read_bytes().endswith(b'RBFAIL01')
    assert (cam / 'tmp_wbshd/a7c2-resource-update.lock').is_dir()


@pytest.mark.parametrize('previous', [None, 'pending_reload', 'active'])
def test_running_task_sync_failure_restores_the_previous_task(flush_api, tmp_path, previous):
    camera, run, _, _ = flush_api
    cam = camera(tmp_path / 'cam')
    task = cam / 'setting/a7c2-api.task'
    old = f'{previous} 00000000-0000-0000-0000-000000000001 sound\n'
    if previous is not None:
        task.write_text(old, encoding='ascii')
    before = digests(cam)
    code, body, _ = run(cam, ['look', '3', 'New'], bytes(1324), A7C2_FAIL_TASK_DIRECTORY_SYNC='once')
    assert code == 1 and body == dict(state='failed', error='task-sync', rollback_complete=True)
    assert (task.read_text(encoding='ascii') if task.exists() else None) == (old if previous else None)
    assert not (cam / 'tmp_wbshd/a7c2-resource-update.lock').exists()
    assert digests(cam) == before


def test_running_task_restore_sync_failure_keeps_the_recovery_lock(flush_api, tmp_path):
    camera, run, _, _ = flush_api
    cam = camera(tmp_path / 'cam')
    before = digests(cam)
    code, body, _ = run(cam, ['look', '3', 'New'], bytes(1324), A7C2_FAIL_TASK_DIRECTORY_SYNC='persist')
    assert code == 1 and body == dict(state='failed', error='task-restore-incomplete', rollback_complete=False)
    journal, = (cam / 'setting').glob('a7c2-api.undo.*')
    assert journal.read_bytes().endswith(b'RBFAIL01')
    assert (cam / 'tmp_wbshd/a7c2-resource-update.lock').is_dir()
    assert digests(cam) == before


def test_failed_journal_batch_never_rolls_back_untouched_titles(flush_api, tmp_path):
    camera, run, names, _ = flush_api
    cam = camera(tmp_path / 'cam')
    titles = {(cam / 'usr/share/app' / name).stat().st_ino for name in names}
    code, body, _ = run(cam, ['look', '3', 'New'], bytes(1324), A7C2_TRACE='1', A7C2_API_FAIL_WRITE='8')
    assert code == 1 and body['rollback_complete']
    assert not [(kind, ino) for kind, ino, _, _ in run.trace if ino in titles and kind in ('W', 'T')]


def test_title_rollback_flushes_old_pointer_before_truncating(flush_api, tmp_path):
    camera, run, names, _ = flush_api
    cam = camera(tmp_path / 'cam')
    code, body, _ = run(cam, ['look', '3', 'New'], bytes(1324), A7C2_TRACE='1',
                        A7C2_API_FAIL_WRITE=str(2 * NAMES + 5))
    assert code == 1 and body['rollback_complete']
    for name in names:
        title = cam / 'usr/share/app' / name
        assert title.read_bytes() == title_file('ST')
        kinds = [kind for kind, ino, _, _ in run.trace if ino == title.stat().st_ino]
        assert kinds == ['W', 'F', 'W', 'F', 'W', 'F', 'T', 'F']


def test_target_writes_follow_a_durable_journal_and_keep_title_order(flush_api, tmp_path):
    camera, run, names, _ = flush_api
    cam = camera(tmp_path / 'cam')
    code, body, _ = run(cam, ['look', '4', 'Ordered'], bytes(1324), A7C2_TRACE='1')
    assert code == 0, body
    trace = run.trace
    journal = (cam / 'setting' / body['undo']).stat().st_ino
    titles = {(cam / 'usr/share/app' / name).stat().st_ino for name in names}
    cp = (cam / 'cp/cpapp-b.bin').stat().st_ino
    pending = False
    for kind, ino, _, _ in trace:
        if ino == journal:
            pending = kind == 'W' or (pending and kind != 'F')
        elif kind == 'W' and ino in titles | {cp}:
            assert not pending, 'a target byte was written before its journal row was flushed'
    for ino in titles:
        events = [(kind, at, size) for kind, i, at, size in trace if i == ino]
        assert [kind for kind, _, _ in events] == ['W', 'F', 'W', 'F'], events
        assert events[0][1] > events[2][1] and events[2][2] == 2  # appended record, then its pointer
    root_writes = [at for kind, i, at, _ in trace if kind == 'W' and i == cp and at == FIXED_ROOT]
    assert len(root_writes) == 2  # unpublish first, publish last
    cp_events = [(kind, at) for kind, i, at, _ in trace if i == cp]
    first, last = cp_events.index(('W', FIXED_ROOT)), len(cp_events) - 1 - cp_events[::-1].index(('W', FIXED_ROOT))
    assert cp_events[first + 1] == ('F', 0) and cp_events[last + 1] == ('F', 0)
    assert all(at != FIXED_ROOT for kind, at in cp_events[first + 2:last] if kind == 'W')
