"""Offline tests for Sony display test-patch JPEG generator (Pillow + ExifTool)."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[3]
sys.path[:0] = [str(ROOT / 'src'), str(ROOT / 'src/looks')]

from looktool import __main__ as looktool_cli
from looktool import screenpatches

HAS_PIL = importlib.util.find_spec('PIL') is not None


def test_blog30_preset_matches_exact_suite():
    patches = screenpatches.BLOG30_PATCHES
    assert len(patches) == 30
    by_name = {name: rgb for _, name, rgb in patches}
    assert by_name['red_120'] == (120, 0, 0)
    assert by_name['red_255'] == (255, 0, 0)
    assert by_name['green_120'] == (0, 120, 0)
    assert by_name['blue_255'] == (0, 0, 255)
    assert by_name['yellow_255'] == (255, 255, 0)
    assert by_name['cyan_255'] == (0, 255, 255)
    assert by_name['magenta_255'] == (255, 0, 255)
    assert by_name['light_skin'] == (241, 149, 108)
    assert by_name['bluish_green'] == (140, 253, 153)
    assert by_name['purplish_blue'] == (7, 47, 122)
    grays = [rgb[0] for grp, _, rgb in patches if grp == 'grayscale']
    assert grays == list(range(0, 256, 15))


def test_exiftool_command_srgb_and_adobe_rgb():
    srgb = screenpatches.exiftool_command('/usr/bin/exiftool', 'donor.jpg', 'raw.jpg', 'out.jpg', color_space='srgb')
    assert srgb == ['/usr/bin/exiftool', '-tagsFromFile', 'donor.jpg', '-all:all',
                    '-EXIF:ColorSpace=sRGB', '-InteropIndex=R98', '-o', 'out.jpg', 'raw.jpg']
    adobe = screenpatches.exiftool_command('/usr/bin/exiftool', 'donor.jpg', 'raw.jpg', 'out.jpg', color_space='adobe_rgb')
    assert adobe == ['/usr/bin/exiftool', '-tagsFromFile', 'donor.jpg', '-all:all', '-unsafe',
                     '-EXIF:ColorSpace=Uncalibrated', '-InteropIndex=R03', '-o', 'out.jpg', 'raw.jpg']
    safe = screenpatches.exiftool_command('/usr/bin/exiftool', '-donor.jpg', '-raw.jpg', '-out.jpg')
    assert safe[2] == './-donor.jpg' and safe[-2:] == ['./-out.jpg', './-raw.jpg']
    assert screenpatches.resolve_patches(patches=[{'name': '', 'group': '', 'rgb': [1, 2, 3]}]) == (
        ('custom', 'patch_001', (1, 2, 3)),
    )


@pytest.mark.skipif(not HAS_PIL, reason='Pillow required to test JPEG generation')
def test_generate_patches_and_cli_with_mocked_exiftool(tmp_path):
    from PIL import Image

    donor = tmp_path / 'DSC00999.JPG'
    Image.new('RGB', (640, 480), (10, 20, 30)).save(donor, format='JPEG', quality=95)
    fake_tool = tmp_path / 'exiftool'
    fake_tool.write_text('#!/bin/sh\nexit 0\n', encoding='utf-8')
    fake_tool.chmod(0o755)

    captured_cmds = []

    def fake_runner(cmd, **kwargs):
        captured_cmds.append(list(cmd))
        src = Path(cmd[-1])
        dst = Path(cmd[cmd.index('-o') + 1])
        shutil.copyfile(src, dst)
        return subprocess.CompletedProcess(cmd, 0, stdout='1 image files created\n', stderr='')

    out_dir = tmp_path / 'patches_srgb'
    manifest = screenpatches.generate_patches(
        donor,
        out_dir,
        preset='blog30',
        size=(64, 48),
        color_space='srgb',
        exiftool_path=fake_tool,
        runner=fake_runner,
    )
    assert manifest['schema'] == 'a7c2-screen-patches/1'
    assert manifest['count'] == 30
    assert manifest['camera_io'] is False
    assert manifest['size'] == [64, 48]
    assert len(captured_cmds) == 30
    assert '-unsafe' not in captured_cmds[0]

    # Verify solid RGB content and DCF names
    assert (out_dir / 'patches.json').is_file()
    first = Image.open(out_dir / 'DSC00001.JPG')
    assert first.size == (64, 48)
    r, g, b = first.getpixel((32, 24))
    assert abs(r - 120) <= 3 and g <= 3 and b <= 3

    skin = Image.open(out_dir / 'DSC00028.JPG')
    sr, sg, sb = skin.getpixel((10, 10))
    assert abs(sr - 241) <= 3 and abs(sg - 149) <= 3 and abs(sb - 108) <= 3

    # Overwrite protection raises FileExistsError (used by desktopapp overwrite prompt)
    with pytest.raises(FileExistsError, match='already exists'):
        screenpatches.generate_patches(
            donor, out_dir, preset='grayscale18', size=(64, 48), exiftool_path=fake_tool, runner=fake_runner
        )

    # Adobe RGB passes -unsafe and match_donor_size picks 640x480
    captured_cmds.clear()
    out_adobe = tmp_path / 'patches_adobe'
    manifest2 = screenpatches.generate_patches(
        donor,
        out_adobe,
        preset='primaries9',
        match_donor_size=True,
        color_space='adobe_rgb',
        exiftool_path=fake_tool,
        runner=fake_runner,
    )
    assert manifest2['count'] == 9
    assert manifest2['size'] == [640, 480]
    assert manifest2['color_space'] == 'adobe_rgb'
    assert '-unsafe' in captured_cmds[0]


@pytest.mark.skipif(not HAS_PIL, reason='Pillow required to test JPEG CLI')
def test_screen_patches_cli_custom_json_and_executable(tmp_path, capsys):
    from PIL import Image

    donor = tmp_path / 'DONOR.JPG'
    Image.new('RGB', (160, 120), (0, 0, 0)).save(donor, format='JPEG')
    custom_json = tmp_path / 'custom.json'
    custom_json.write_text(json.dumps([
        {'name': 'pure_white', 'rgb': [255, 255, 255]},
        [10, 20, 30],
    ]), encoding='utf-8')

    # Real shell script acting as minimal exiftool (-o <out> <src>)
    fake_tool = tmp_path / 'exiftool_sim.py'
    fake_tool.write_text(
        f'#!{sys.executable}\n'
        'import shutil, sys\n'
        'argv = sys.argv[1:]\n'
        'out = argv[argv.index("-o") + 1]\n'
        'src = argv[-1]\n'
        'shutil.copyfile(src, out)\n',
        encoding='utf-8',
    )
    fake_tool.chmod(0o755)

    out_dir = tmp_path / 'cli_out'
    rc = looktool_cli.main([
        'screen-patches', str(donor), str(out_dir),
        '--patches-json', str(custom_json),
        '--match-donor-size',
        '--prefix', 'PAT',
        '--start-index', '10',
        '--exiftool', str(fake_tool),
    ])
    assert rc == 0
    out_data = json.loads(capsys.readouterr().out)
    assert out_data['count'] == 2
    assert out_data['patches'][0]['filename'] == 'PAT00010.JPG'
    assert out_data['patches'][1]['rgb'] == [10, 20, 30]
    assert (out_dir / 'PAT00010.JPG').is_file()
    assert (out_dir / 'PAT00011.JPG').is_file()


@pytest.mark.skipif(not HAS_PIL, reason='Pillow required to test donor collision guard')
def test_generate_patches_blocks_donor_overwrite_and_bad_inputs(tmp_path):
    from PIL import Image

    dcim = tmp_path / 'DCIM'
    dcim.mkdir()
    donor = dcim / 'DSC00001.JPG'
    Image.new('RGB', (64, 48), (11, 22, 33)).save(donor, format='JPEG', quality=95)
    donor_bytes = donor.read_bytes()

    fake_tool = tmp_path / 'exiftool'
    fake_tool.write_text('#!/bin/sh\nexit 0\n', encoding='utf-8')
    fake_tool.chmod(0o755)

    # Even with overwrite=True, colliding with the donor JPEG must be refused before unlinking it
    with pytest.raises(ValueError, match='overwrite donor'):
        screenpatches.generate_patches(
            donor,
            dcim,
            preset='primaries9',
            size=(64, 48),
            exiftool_path=fake_tool,
            overwrite=True,
        )
    assert donor.read_bytes() == donor_bytes

    # Reject bools and unsafe filename prefixes
    with pytest.raises(ValueError, match='quality'):
        screenpatches.generate_patches(donor, tmp_path / 'bad_q', quality=True, exiftool_path=fake_tool)
    with pytest.raises(ValueError, match='prefix'):
        screenpatches.generate_patches(donor, tmp_path / 'bad_p', prefix='..DSC', exiftool_path=fake_tool)
    with pytest.raises(ValueError, match='prefix'):
        screenpatches.generate_patches(donor, tmp_path / 'bad_p2', prefix='dsc', exiftool_path=fake_tool)
    for bad_start in (0, 9999 - 30 + 2):  # DCF file numbers must stay within 0001..9999
        with pytest.raises(ValueError, match='start_index'):
            screenpatches.generate_patches(donor, tmp_path / 'bad_s', start_index=bad_start, exiftool_path=fake_tool)
    thumb_cmd = screenpatches.exiftool_command('exiftool', 'd.jpg', 'r.jpg', 'o.jpg', thumbnail='t.jpg')
    assert thumb_cmd[-4] == '-ThumbnailImage<=t.jpg' and thumb_cmd[-3:] == ['-o', 'o.jpg', 'r.jpg']


def test_exiftool_command_replaces_donor_dimensions_and_rotation():
    cmd = screenpatches.exiftool_command('exiftool', 'd.jpg', 'r.jpg', 'o.jpg', size=(1920, 1080))
    assert cmd.index('-all:all') < cmd.index('-ExifIFD:ExifImageWidth=1920')
    assert '-ExifIFD:ExifImageHeight=1080' in cmd and '-IFD0:Orientation=Horizontal (normal)' in cmd
    cmd = screenpatches.exiftool_command('exiftool', 'd.jpg', 'r.jpg', 'o.jpg', thumbnail='t.jpg')
    assert '-IFD1:Orientation=Horizontal (normal)' in cmd
    assert {'--PreviewImage', '--MPF:all', '--ICC_Profile:all'} <= set(cmd)


@pytest.mark.skipif(not HAS_PIL, reason='Pillow required to generate test patches')
def test_photos_are_never_replaced_by_patches(tmp_path):
    from PIL import Image

    def runner(cmd, **kwargs):
        shutil.copyfile(cmd[-1], cmd[cmd.index('-o') + 1])
        return subprocess.CompletedProcess(cmd, 0, stdout='', stderr='')

    card = tmp_path / '100MSDCF'
    card.mkdir()
    donor = tmp_path / 'donor.jpg'
    Image.new('RGB', (64, 48), (1, 2, 3)).save(donor, format='JPEG')
    photo = card / 'DSC00002.JPG'
    photo.write_bytes(donor.read_bytes() + b'photo')
    options = dict(size=(16, 16), exiftool_path=sys.executable, runner=runner)
    red, blue = [(255, 0, 0)] * 3, [(0, 0, 255)] * 3

    with pytest.raises(screenpatches.ForeignOutputError, match='already exists'):
        screenpatches.generate_patches(donor, card, patches=red, overwrite=True, **options)
    assert photo.read_bytes().endswith(b'photo') and sorted(p.name for p in card.iterdir()) == ['DSC00002.JPG']

    # RAW files and other prefixes occupy their DCF number as well
    (card / 'DSC00005.ARW').write_bytes(b'raw')
    (card / '_DSC0008.JPG').write_bytes(b'adobe')
    with pytest.raises(screenpatches.ForeignOutputError, match='already exists'):
        screenpatches.generate_patches(donor, card, patches=red, start_index=4, overwrite=True, **options)
    start = screenpatches.free_start_index(card, 3)
    assert start == 9
    first = screenpatches.generate_patches(donor, card, patches=red, start_index=start, **options)
    assert [row['filename'] for row in first['patches']] == ['DSC00009.JPG', 'DSC00010.JPG', 'DSC00011.JPG']

    # A second run reuses its own numbers, and only with overwrite
    assert screenpatches.free_start_index(card, 3) == 9
    with pytest.raises(FileExistsError) as caught:
        screenpatches.generate_patches(donor, card, patches=blue, start_index=9, **options)
    assert not isinstance(caught.value, screenpatches.ForeignOutputError)
    screenpatches.generate_patches(donor, card, patches=blue, start_index=9, overwrite=True, **options)
    assert Image.open(card / 'DSC00009.JPG').getpixel((8, 8))[2] > 200

    # A failure keeps the earlier set; a photo that took over a listed name is a photo again
    before = {p.name: p.read_bytes() for p in card.iterdir()}
    failing = dict(options, runner=lambda cmd, **kw: subprocess.CompletedProcess(cmd, 1, stdout='', stderr='no'))
    with pytest.raises(RuntimeError):
        screenpatches.generate_patches(donor, card, patches=red, start_index=9, overwrite=True, **failing)
    assert {p.name: p.read_bytes() for p in card.iterdir()} == before
    (card / 'DSC00010.JPG').write_bytes(b'new photo')
    with pytest.raises(screenpatches.ForeignOutputError):
        screenpatches.generate_patches(donor, card, patches=red, start_index=9, overwrite=True, **options)
    assert (card / 'DSC00010.JPG').read_bytes() == b'new photo'

    # A new file can arrive while ExifTool is generating the batch.
    def late_photo(cmd, **kwargs):
        (card / '_DSC0014.ARW').write_bytes(b'late raw photo')
        return runner(cmd, **kwargs)

    before = {p.name: p.read_bytes() for p in card.iterdir()}
    with pytest.raises(screenpatches.ForeignOutputError):
        screenpatches.generate_patches(
            donor, card, patches=red, start_index=14, overwrite=True, **dict(options, runner=late_photo))
    assert {p.name: p.read_bytes() for p in card.iterdir()} == {**before, '_DSC0014.ARW': b'late raw photo'}


@pytest.mark.skipif(not HAS_PIL, reason='Pillow required to generate test patches')
def test_donor_is_protected_through_another_name(tmp_path):
    from PIL import Image

    donor = tmp_path / 'dsc00001.jpg'
    Image.new('RGB', (16, 16)).save(donor, format='JPEG')
    target = tmp_path / 'DSC00001.JPG'
    if not target.exists():  # case-sensitive file system: use a hard link instead
        target.hardlink_to(donor)
    before = donor.read_bytes()
    with pytest.raises(ValueError, match='overwrite donor'):
        screenpatches.generate_patches(donor, tmp_path, patches=[(1, 2, 3)], exiftool_path=sys.executable, overwrite=True)
    assert donor.read_bytes() == before


@pytest.mark.skipif(not HAS_PIL, reason='Pillow required to generate test patches')
def test_overwrite_cleans_stale_patches_but_preserves_photos(tmp_path):
    from PIL import Image

    def runner(cmd, **kwargs):
        shutil.copyfile(cmd[-1], cmd[cmd.index('-o') + 1])
        return subprocess.CompletedProcess(cmd, 0, stdout='', stderr='')

    card = tmp_path / '100MSDCF'
    card.mkdir()
    donor = tmp_path / 'donor.jpg'
    Image.new('RGB', (64, 48), (1, 2, 3)).save(donor, format='JPEG')
    opts = dict(size=(16, 16), exiftool_path=sys.executable, runner=runner)

    # First write 30 patches, then overwrite with 18: stale 19..30 are removed
    screenpatches.generate_patches(donor, card, preset='blog30', **opts)
    assert (card / 'DSC00030.JPG').is_file()
    screenpatches.generate_patches(donor, card, preset='grayscale18', overwrite=True, **opts)
    assert not (card / 'DSC00019.JPG').exists()
    assert not (card / 'DSC00030.JPG').exists()
    assert (card / 'DSC00018.JPG').is_file()

    # Regenerating 30 patches succeeds without ForeignOutputError from orphaned files
    screenpatches.generate_patches(donor, card, preset='blog30', overwrite=True, **opts)
    assert (card / 'DSC00030.JPG').is_file()

    # If a stale slot was replaced by a user photo, overwriting with 18 must NOT delete it
    (card / 'DSC00025.JPG').write_bytes(b'real user photo')
    screenpatches.generate_patches(donor, card, preset='grayscale18', overwrite=True, **opts)
    assert (card / 'DSC00025.JPG').read_bytes() == b'real user photo'


@pytest.mark.skipif(not HAS_PIL, reason='Pillow required to test patch safety guards')
def test_patch_input_bounds_manifest_paths_symlinks_and_cleanup_order(tmp_path, monkeypatch):
    from PIL import Image

    def runner(cmd, **kwargs):
        shutil.copyfile(cmd[-1], cmd[cmd.index('-o') + 1])
        return subprocess.CompletedProcess(cmd, 0, stdout='', stderr='')

    donor = tmp_path / 'donor.jpg'
    Image.new('RGB', (32, 32), (10, 20, 30)).save(donor, format='JPEG')
    opts = dict(size=(16, 16), exiftool_path=sys.executable, runner=runner)

    # free_start_index validates count strictly
    for bad_count in (0, -1, True, 10000):
        with pytest.raises(ValueError, match='count'):
            screenpatches.free_start_index(tmp_path, bad_count)

    # generate_patches validates size, quality, start_index strictly (no floats/None)
    for bad_kw in (
        {'size': None},
        {'size': (16.5, 16)},
        {'quality': 98.5},
        {'start_index': 1.5},
    ):
        with pytest.raises(ValueError):
            screenpatches.generate_patches(donor, tmp_path / 'bad_kw', **dict(opts, **bad_kw))

    # Crafted manifest with path traversal must be rejected as foreign and never delete outside files
    outside = tmp_path / 'outside.jpg'
    outside.write_bytes(b'keep me')
    import hashlib
    outside_sha = hashlib.sha256(b'keep me').hexdigest()
    crafted = tmp_path / 'crafted'
    crafted.mkdir()
    (crafted / 'patches.json').write_text(json.dumps({
        'schema': screenpatches.SCHEMA,
        'patches': [{'filename': '../outside.jpg', 'sha256': outside_sha}],
    }), encoding='utf-8')
    with pytest.raises(screenpatches.ForeignOutputError):
        screenpatches.generate_patches(donor, crafted, preset='grayscale18', overwrite=True, **opts)
    assert outside.read_bytes() == b'keep me'

    # Symlink matching stale SHA256 must not be treated as generated or unlinked
    sym_dir = tmp_path / 'sym_dir'
    sym_dir.mkdir()
    dangling = sym_dir / 'DSC00001.JPG'
    missing_photo = tmp_path / 'missing-photo.jpg'
    dangling.symlink_to(missing_photo)
    with pytest.raises(screenpatches.ForeignOutputError):
        screenpatches.generate_patches(donor, sym_dir, patches=[(255, 0, 0)], overwrite=True, **opts)
    assert dangling.is_symlink() and not missing_photo.exists()
    dangling.unlink()
    m30 = screenpatches.generate_patches(donor, sym_dir, preset='blog30', **opts)
    stale_target = tmp_path / 'stale_real.jpg'
    stale_target.write_bytes((sym_dir / 'DSC00025.JPG').read_bytes())
    (sym_dir / 'DSC00025.JPG').unlink()
    (sym_dir / 'DSC00025.JPG').symlink_to(stale_target)
    screenpatches.generate_patches(donor, sym_dir, preset='grayscale18', overwrite=True, **opts)
    assert (sym_dir / 'DSC00025.JPG').is_symlink() and stale_target.read_bytes()

    # If publishing the new manifest fails after replacing JPEGs, restore the old set.
    fail_dir = tmp_path / 'fail_manifest'
    screenpatches.generate_patches(donor, fail_dir, preset='blog30', **opts)
    before = {p.name: p.read_bytes() for p in fail_dir.iterdir()}
    orig_replace = Path.replace

    def failing_replace(self, target):
        if target == fail_dir / 'patches.json':
            raise OSError('disk full')
        return orig_replace(self, target)

    monkeypatch.setattr(Path, 'replace', failing_replace)
    with pytest.raises(OSError, match='disk full'):
        screenpatches.generate_patches(donor, fail_dir, preset='grayscale18', overwrite=True, **opts)
    assert {p.name: p.read_bytes() for p in fail_dir.iterdir()} == before
