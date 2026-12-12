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
    assert srgb == ['/usr/bin/exiftool', '-tagsFromFile', 'donor.jpg', '-all:all', '-o', 'out.jpg', 'raw.jpg']
    adobe = screenpatches.exiftool_command('/usr/bin/exiftool', 'donor.jpg', 'raw.jpg', 'out.jpg', color_space='adobe_rgb')
    assert adobe == ['/usr/bin/exiftool', '-tagsFromFile', 'donor.jpg', '-all:all', '-unsafe', '-o', 'out.jpg', 'raw.jpg']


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
