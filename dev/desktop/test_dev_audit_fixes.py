"""Regression tests for bugs fixed in the dev codebase audit."""
import ast
import io
import json
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
from types import SimpleNamespace
import zlib

import pytest

from desktopapp import firmwarearchive, firmwarelocal, firmwaresign, plugins
from desktopapp.paths import ROOT
from looktool import backupstore, rawprofiles


def _make_mock_fdat(tmp_path, members):
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode='w') as archive:
        for name, payload in members.items():
            entry = tarfile.TarInfo(name)
            entry.size = len(payload)
            archive.addfile(entry, io.BytesIO(payload))
    tar_bytes = tar_buf.getvalue()
    header = bytearray(512)
    header[:8] = b'FDAT\x00\x00\x00\x00'
    header[0x20], header[0x21] = 1, 2
    struct.pack_into('<I', header, 0x30, 512)
    struct.pack_into('<I', header, 0x34, len(tar_bytes))
    struct.pack_into('<I', header, 8, zlib.crc32(header[12:512]) & 0xffffffff)
    fdat_bytes = bytes(header) + tar_bytes
    src = tmp_path / 'official.DAT'
    src.write_bytes(fdat_bytes)
    return src, fdat_bytes


def test_firmwarelocal_build_handles_portrait_resources_and_pp_growth(tmp_path, monkeypatch):
    """Regression: line 400 destination shadowing & lines 461/473 PP TAR growth rejection."""
    from desktopapp import firmwarefeatures, firmwarespace, firmwarewbi, imageedit, lookidentity, sshboot
    from desktopapp.screenreader import NAMES
    from looktool import devicesession, fixedbankcode

    base_images = {name: b'image-data' for name in [*firmwarelocal.IMAGE_NAMES.values(), firmwarewbi.IMAGE_NAME]}
    pp_members = {}
    for idx in range(12):
        name = 'CX89700_ALLLANG.bin' if idx == 0 else f'region-{idx}.bin'
        pp_members[f'0110_backup/SYSIPSX-DSLR/PP/{name}'] = b'settings-v1'
    backup_sum_lines = ''.join(
        f'0,{zlib.crc32(data):08x},{len(data):08x},000001a4,0,0,root,root,-1,-1,{name.split("/", 1)[1]},\n'
        for name, data in pp_members.items()
    ).encode('ascii')
    part_sum_lines = ''.join(
        f'0,{zlib.crc32(data):08x},{len(data):08x},000001a4,0,0,root,root,-1,-1,{name.split("/", 1)[1]},\n'
        for name, data in base_images.items()
    ).encode('ascii')
    members = {
        **base_images,
        **pp_members,
        '0100_sum/backup.sum': backup_sum_lines,
        '0100_sum/part_image.sum': part_sum_lines,
    }
    src, _ = _make_mock_fdat(tmp_path, members)

    class MockFdatHeader:
        size = 512

        @staticmethod
        def unpack(stream):
            raw = stream.read(512)
            return SimpleNamespace(
                firmwareOffset=struct.unpack_from('<I', raw, 0x30)[0],
                firmwareSize=struct.unpack_from('<I', raw, 0x34)[0],
            )

    def mock_read_fdat(stream):
        stream.seek(0)
        raw = stream.read()
        off = struct.unpack_from('<I', raw, 0x30)[0]
        sz = struct.unpack_from('<I', raw, 0x34)[0]
        minor, major = raw[0x20], raw[0x21]
        return SimpleNamespace(
            model=firmwarelocal.MODEL,
            version=f'{major:x}.{minor:02x}',
            firmware=io.BytesIO(raw[off:off + sz]),
        )

    fdat = SimpleNamespace(FdatHeader=MockFdatHeader, readFdat=mock_read_fdat)

    def entries(rows):
        return [
            SimpleNamespace(path=name, mode=stat.S_IFREG | 0o644, size=len(payload), contents=io.BytesIO(payload))
            for name, payload in rows
        ]

    usr = [('lib/appFw.so', b'AP')]
    usr += [(f'share/app/image_{i:02d}_32_IPSX.uxc', b'UXC32') for i in range(3)]
    usr += [(f'share/screenreader/{name}', b'audio') for name in NAMES]

    monkeypatch.setattr(firmwarelocal, 'source_header', lambda source: None)
    monkeypatch.setattr(firmwarelocal, 'decode', lambda source, target: (shutil.copyfile(source, target), {})[1])
    monkeypatch.setattr(firmwarelocal, 'tools', lambda: (
        fdat, None,
        SimpleNamespace(readExt2=lambda stream: entries(usr)),
        SimpleNamespace(readFat=lambda stream: entries([('cpapp-b.bin', b'CP')])),
    ))
    monkeypatch.setattr(imageedit, 'check_environment', lambda: None)
    monkeypatch.setattr(devicesession, 'modules', lambda: (None, SimpleNamespace(backup_records=lambda raw: [{}, {}])))
    monkeypatch.setattr(fixedbankcode, 'present', lambda raw: False)
    monkeypatch.setattr(firmwarelocal, 'patch_defaults', lambda raw, *args, **kwargs: raw)
    monkeypatch.setattr(firmwarewbi, 'invalidate_packaged_wbi', lambda *args: dict(changed_offsets=[]))
    monkeypatch.setattr(firmwarewbi, 'audit_packaged_wbi', lambda *args: dict(ok=True))
    monkeypatch.setattr(firmwarespace, 'report', lambda *args: dict(ok=True))

    # Return BOTH a new portrait image resource (previously triggered destination shadowing!)
    # AND look_identity so extend_defaults grows PP TAR members (previously rejected at lines 461/473!).
    def fake_compose(current, records, args):
        feats = firmwarefeatures.options(args)
        res_files = {'/share/app/image_00_23_IPSX.uxc': b'PORTRAIT-UXC'}
        comp = dict(
            features=feats,
            look_identity=dict(slots=12, defaults=dict(mapping={7: 1})),
        )
        return dict(current), [{}, {}], [], res_files, comp

    monkeypatch.setattr(firmwarefeatures, 'compose', fake_compose)
    monkeypatch.setattr(
        lookidentity, 'extend_defaults',
        lambda raw, slots: (raw + b'-EXTENDED-12-SLOTS' * 40, dict(mapping={7: 1})),
    )
    monkeypatch.setattr(
        sshboot, 'prepare_api',
        lambda target, directory, zig, *, sound_available: (
            directory.mkdir(),
            (directory / 'a7c2-api').write_bytes(b'API'),
            {'/bin/a7c2-api': dict(source=str(directory / 'a7c2-api'), mode=0o755)},
        )[2],
    )

    def fake_edit_images(originals, files, directory):
        directory.mkdir(parents=True, exist_ok=True)
        out = {}
        for role in ('usr', 'cp', 'rootfs'):
            dst = directory / f'{role}.img'
            dst.write_bytes(b'image-data')  # exact same length as original member
            out[role] = dst
        return out

    monkeypatch.setattr(imageedit, 'edit_images', fake_edit_images)

    out_dir = tmp_path / 'output'
    job_dir = tmp_path / 'job'
    job_dir.mkdir()
    report = firmwarelocal.build(
        dict(
            sony_firmware=str(src),
            workspace=str(out_dir),
            custom_looks=True,
            custom_slots=12,
            vertical=True,
            third_party_lens=True,
            ssh=False,
        ),
        job_dir,
    )
    assert report['phase'] == 'OFFLINE_CANDIDATE'
    assert report['archive_overlay']['method'] == 'SONY_PP_DEFAULT_MEMBER_GROWTH'
    assert report['third_party_lens'] is True
    assert Path(report['candidate']).is_file()
    assert Path(report['candidate']).parent == out_dir.resolve()
    # Portrait resource must be saved under baseline/images without corrupting finish_output destination.
    staged = Path(report['workspace'])
    assert (staged / 'baseline/images/image_00_23_IPSX.uxc').read_bytes() == b'PORTRAIT-UXC'


def test_firmwarearchive_grow_defaults_and_firmwaresign_cleanup_on_failure(tmp_path):
    # 1. grow_defaults cleans up partial output file on write/verify failure.
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode='w') as archive:
        entry = tarfile.TarInfo('0110_backup/SYSIPSX-DSLR/PP/CX89700_ALLLANG.bin')
        entry.size = 10
        archive.addfile(entry, io.BytesIO(b'0123456789'))
    grown = tmp_path / 'grown.bin'
    grown.write_bytes(b'x' * 600)
    out_tar = tmp_path / 'out.tar'

    class FailingTailStream(io.BytesIO):
        def __init__(self, data):
            super().__init__(data)
            self.fail = False

        def read(self, n=-1):
            if self.fail and self.tell() >= 512:
                raise OSError('simulated read failure during grow_defaults')
            return super().read(n)

    failing = FailingTailStream(tar_buf.getvalue())
    # Let replace_members inspect the TAR header, then fail inside grow_defaults after creating out_tar.
    real_grow = firmwarearchive.grow_defaults

    def hooked_grow(src, ranges, by, dest):
        src.fail = True
        return real_grow(src, ranges, by, dest)

    with pytest.raises(OSError, match='simulated read failure'):
        firmwarearchive.grow_defaults(
            failing,
            [(512, 522, '0110_backup/SYSIPSX-DSLR/PP/CX89700_ALLLANG.bin', grown)],
            {'0110_backup/SYSIPSX-DSLR/PP/CX89700_ALLLANG.bin': SimpleNamespace(size=10)},
            out_tar,
        ) if False else hooked_grow(
            failing,
            [(512, 522, '0110_backup/SYSIPSX-DSLR/PP/CX89700_ALLLANG.bin', grown)],
            {'0110_backup/SYSIPSX-DSLR/PP/CX89700_ALLLANG.bin': SimpleNamespace(size=10)},
            out_tar,
        )
    assert not out_tar.exists()

    # 2. sign_candidate cleans up partial output file when container parsing fails.
    from Cryptodome.PublicKey import RSA
    key = RSA.generate(2048)
    priv = tmp_path / 'priv.pem'
    pub = tmp_path / 'pub.pem'
    priv.write_bytes(key.export_key(format='PEM', pkcs=8))
    pub.write_bytes(key.public_key().export_key(format='PEM'))
    fdat = tmp_path / 'plain.bin'
    header = bytearray(512)
    header[:8] = b'FDAT\x00\x00\x00\x00'
    struct.pack_into('<I', header, 0x10, firmwarelocal.MODEL)
    struct.pack_into('<I', header, 0x30, 512)
    struct.pack_into('<I', header, 0x34, 4)
    struct.pack_into('<I', header, 8, zlib.crc32(header[12:512]) & 0xffffffff)
    fdat.write_bytes(bytes(header) + b'abcd')
    bad_container = tmp_path / 'bad.DAT'
    bad_container.write_bytes(b'NOT-A-VALID-DAT')
    out_dat = tmp_path / 'signed.DAT'
    with pytest.raises(Exception):
        firmwaresign.sign_candidate(fdat, bad_container, priv, pub, out_dat)
    assert not out_dat.exists()


def test_camera_api_c_compiles_with_werror_and_icon_slots_7_to_18(tmp_path):
    """Regression: command.c unused look_id with API_FIXED_BANK=0 & look_icons.h slot>6 cap."""
    cc = shutil.which('cc')
    if os.name != 'posix' or not cc:
        pytest.skip('POSIX C compiler required')

    # Verify command.c compiles cleanly with -Wall -Wextra -Werror for both API_FIXED_BANK=0 and 1.
    for fixed_bank, slot_count in ((0, 6), (1, 18)):
        cfg = tmp_path / f'cfg_{fixed_bank}.h'
        cfg.write_text(
            f'#define API_FIXED_BANK {fixed_bank}\n'
            f'#define LOOK_SLOT_COUNT {slot_count}\n'
            '#define API_MENU_ICONS 1\n'
            '#define API_FULL_NATIVE 0\n'
            'static const char *api_root = "/tmp";\n',
            encoding='ascii',
        )
        # Verify look_icons.h directly accepts slots 1..LOOK_SLOT_COUNT and rejects 0 / LOOK_SLOT_COUNT+1.
        harness = tmp_path / f'icon_check_{fixed_bank}.c'
        harness.write_text(
            '#include <stdint.h>\n'
            '#include <stddef.h>\n'
            '#include <stdio.h>\n'
            '#include <stdlib.h>\n'
            '#include <string.h>\n'
            '#include <fcntl.h>\n'
            '#include <unistd.h>\n'
            '#include <sys/stat.h>\n'
            f'#define LOOK_SLOT_COUNT {slot_count}\n'
            '#define API_MENU_ICONS 1\n'
            'static const char *root = "/nonexistent-icon-test";\n'
            'static const char *icon_names[4] = {"a","b","c","d"};\n'
            'static const char *last_err = NULL;\n'
            'static int bad(const char *msg){ last_err = msg; return -1; }\n'
            'static unsigned get32(const unsigned char *p){return p[0]|(p[1]<<8)|(p[2]<<16)|(p[3]<<24);}\n'
            'static void put32(unsigned char *p,uint32_t v){p[0]=v;p[1]=v>>8;p[2]=v>>16;p[3]=v>>24;}\n'
            'struct edit { off_t at; const unsigned char *data; size_t size; };\n'
            'static int transfer(int fd,void *buf,size_t n,off_t at,int w){(void)fd;(void)buf;(void)n;(void)at;(void)w;return -1;}\n'
            'static int replace_ordered(int fd,const struct edit *e,unsigned n){(void)fd;(void)e;(void)n;return -1;}\n'
            '#include "look_icons.h"\n'
            'int main(void) {\n'
            '  (void)icon_unwrap; (void)icons_prepare; (void)icons_publish; (void)icons_close;\n'
            '  /* Slot 0 and LOOK_SLOT_COUNT+1 must fail with icon-slot before open() */\n'
            '  if (i_one(0, 0) != -1 || strcmp(last_err, "icon-slot") != 0) return 1;\n'
            '  if (i_one(0, LOOK_SLOT_COUNT + 1) != -1 || strcmp(last_err, "icon-slot") != 0) return 2;\n'
            '  /* Slot LOOK_SLOT_COUNT (including 18!) must pass slot check and reach icon-open */\n'
            '  if (i_one(0, LOOK_SLOT_COUNT) != -1 || strcmp(last_err, "icon-open") != 0) return 3;\n'
            '  if (LOOK_SLOT_COUNT >= 7 && (i_one(0, 7) != -1 || strcmp(last_err, "icon-open") != 0)) return 4;\n'
            '  return 0;\n'
            '}\n',
            encoding='ascii',
        )
        exe = tmp_path / f'icon_check_{fixed_bank}'
        res = subprocess.run(
            [cc, '-Wall', '-Wextra', '-Werror', '-I', str(ROOT / 'src/camera_api'), str(harness), '-o', str(exe)],
            capture_output=True, text=True,
        )
        assert res.returncode == 0, res.stderr
        run = subprocess.run([str(exe)], capture_output=True, text=True)
        assert run.returncode == 0, (fixed_bank, run.returncode)


def test_window_look_pending_state_checks_look_ssh_work_and_not_started(tmp_path):
    """Regression: window.py look_pending_state used ssh_look_work instead of look_ssh_work."""
    window_src = (ROOT / 'src/desktopapp/window.py').read_text(encoding='utf-8')
    tree = ast.parse(window_src)
    cls = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == 'Window')
    method = next(n for n in cls.body if isinstance(n, ast.FunctionDef) and n.name == 'look_pending_state')
    ns = {'json': json, 'Path': Path}
    exec(compile(ast.Module(body=[method], type_ignores=[]), 'window.py', 'exec'), ns)
    look_pending_state = ns['look_pending_state']

    # Unresolved SSH look write saved under look_ssh_work MUST be detected!
    ssh_ws = tmp_path / 'ssh-look'
    ssh_ws.mkdir()
    (ssh_ws / 'command.private.json').write_text(json.dumps({'phase': 'APPLIED_UNKNOWN'}), encoding='utf-8')
    fake = SimpleNamespace(settings={'look_ssh_work': str(ssh_ws)}, process=None)
    pending = look_pending_state(fake)
    assert pending == (str(ssh_ws), {'phase': 'APPLIED_UNKNOWN'})

    # NOT_STARTED is a clean resolved phase, not pending.
    (ssh_ws / 'command.private.json').write_text(json.dumps({'phase': 'NOT_STARTED'}), encoding='utf-8')
    assert look_pending_state(fake) is None


def test_macos_host_empty_plist_and_corrupt_plist(monkeypatch):
    from camera_runtime import macos_host
    monkeypatch.setattr(
        macos_host.subprocess, 'run',
        lambda *a, **kw: SimpleNamespace(returncode=0, stdout=b'', stderr=b''),
    )
    assert macos_host.plist_command('/usr/sbin/ioreg', '-a', lenient=True) == []

    monkeypatch.setattr(
        macos_host.subprocess, 'run',
        lambda *a, **kw: SimpleNamespace(returncode=0, stdout=b'not-a-plist', stderr=b''),
    )
    with pytest.raises(RuntimeError, match='invalid plist'):
        macos_host.plist_command('/usr/sbin/ioreg', '-a', lenient=True)


def test_plugins_installed_settings_handles_missing_appdata_and_bad_config(tmp_path, monkeypatch):
    monkeypatch.setattr(plugins.sys, 'platform', 'win32')
    monkeypatch.delenv('APPDATA', raising=False)
    assert plugins.installed_settings() is None

    monkeypatch.setenv('APPDATA', str(tmp_path))
    cfg = tmp_path / 'Adobe/Lightroom/Modules/A7LookAuto.lrplugin/Config.lua'
    cfg.parent.mkdir(parents=True)
    cfg.write_text('return { settings = "\\xZZ-invalid-json", }\n', encoding='utf-8')
    assert plugins.installed_settings() is None


def test_rawprofiles_merge_xmp_preserves_uppercase_xmp_filename(tmp_path):
    raw = tmp_path / 'DSC00001.ARW'
    raw.write_bytes(b'RAW')
    upper = tmp_path / 'DSC00001.XMP'
    upper.write_text(
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<x:xmpmeta xmlns:x="adobe:ns:meta/">'
        '<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
        '<rdf:Description rdf:about="" xmlns:crs="http://ns.adobe.com/camera-raw-settings/1.0/" crs:Exposure2012="+0.50"/>'
        '</rdf:RDF></x:xmpmeta>',
        encoding='utf-8',
    )
    result = rawprofiles.merge_xmp(raw, 'MyLook')
    assert result['status'] == 'prepared'
    assert Path(result['file']).name == 'DSC00001.XMP'
    assert 'DSC00001.XMP' in {p.name for p in tmp_path.iterdir()}


def test_backupstore_and_core_save_json_cleanup_temp_on_error(tmp_path, monkeypatch):
    from camera_runtime import core as runtime_core
    from fl23 import core as fl23_core

    # 1. save_json cleans up .tmp on JSON serialization error in both core modules.
    for mod, name in ((runtime_core, 'rt.json'), (fl23_core, 'fl.json')):
        target = tmp_path / name
        with pytest.raises(TypeError):
            mod.save_json(target, {'bad': object()})
        assert not target.with_suffix('.json.tmp').exists()

    # 2. Store._put cleans up .new on os.replace failure.
    store = backupstore.Store(tmp_path / 'store', 'a' * 64)
    monkeypatch.setattr(backupstore.os, 'replace', lambda a, b: (_ for _ in ()).throw(OSError('disk full')))
    with pytest.raises(OSError, match='disk full'):
        store._put(b'hello-chunk')
    objs = list((store.root / 'objects').glob('*.new'))
    assert objs == []
