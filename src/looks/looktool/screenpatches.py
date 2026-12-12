"""Offline Sony display test-patch JPEG generator (Pillow + ExifTool).

Generates solid-color RGB JPEG test patches and transfers Sony camera JPEG
metadata (EXIF + XMP UUID markers, plus optional `-unsafe` Adobe RGB
Interoperability Index `R03`) via ExifTool so patches display directly in
camera Playback mode for colorimeter measurement.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

# 30-patch test suite from https://jacksblog-1j5.pages.dev/en/posts/sony-camera-screen/
BLOG30_PATCHES = (
    ('primary', 'red_120', (120, 0, 0)),
    ('primary', 'red_255', (255, 0, 0)),
    ('primary', 'green_120', (0, 120, 0)),
    ('primary', 'green_255', (0, 255, 0)),
    ('primary', 'blue_120', (0, 0, 120)),
    ('primary', 'blue_255', (0, 0, 255)),
    ('mixed', 'yellow_255', (255, 255, 0)),
    ('mixed', 'cyan_255', (0, 255, 255)),
    ('mixed', 'magenta_255', (255, 0, 255)),
    *(('grayscale', f'gray_{v:03d}', (v, v, v)) for v in range(0, 256, 15)),
    ('reference', 'light_skin', (241, 149, 108)),
    ('reference', 'bluish_green', (140, 253, 153)),
    ('reference', 'purplish_blue', (7, 47, 122)),
)

GRAYSCALE18_PATCHES = tuple(p for p in BLOG30_PATCHES if p[0] == 'grayscale')
PRIMARIES9_PATCHES = tuple(p for p in BLOG30_PATCHES if p[0] in ('primary', 'mixed'))

PRESETS = {
    'blog30': BLOG30_PATCHES,
    'grayscale18': GRAYSCALE18_PATCHES,
    'primaries9': PRIMARIES9_PATCHES,
}


def _validate_rgb(rgb):
    if not isinstance(rgb, (list, tuple)) or len(rgb) != 3:
        raise ValueError('Patch RGB must be a 3-element tuple/list: ' + repr(rgb))
    out = []
    for ch in rgb:
        if isinstance(ch, bool) or not isinstance(ch, int) or not (0 <= ch <= 255):
            raise ValueError('RGB channel must be int in [0, 255]: ' + repr(rgb))
        out.append(ch)
    return tuple(out)


def load_custom_patches(path):
    """Load custom patches from a JSON file ([r, g, b] or {name, rgb, group})."""
    raw = json.loads(Path(path).read_text(encoding='utf-8-sig'))
    if not isinstance(raw, list) or not raw:
        raise ValueError('Custom patches JSON must be a non-empty list')
    result = []
    for idx, item in enumerate(raw, start=1):
        if isinstance(item, dict):
            rgb = _validate_rgb(item.get('rgb'))
            name = str(item.get('name') or f'patch_{idx:03d}')
            group = str(item.get('group') or 'custom')
        else:
            rgb = _validate_rgb(item)
            name = f'patch_{idx:03d}'
            group = 'custom'
        result.append((group, name, rgb))
    return tuple(result)


def resolve_patches(preset='blog30', patches=None):
    """Return validated tuple of (group, name, (r, g, b))."""
    if patches is not None:
        out = []
        for idx, item in enumerate(patches, start=1):
            if isinstance(item, dict):
                out.append((str(item.get('group', 'custom')), str(item.get('name', f'patch_{idx:03d}')), _validate_rgb(item.get('rgb'))))
            elif isinstance(item, (list, tuple)) and len(item) == 3 and all(not isinstance(c, bool) and isinstance(c, int) for c in item):
                out.append(('custom', f'patch_{idx:03d}', _validate_rgb(item)))
            elif isinstance(item, (list, tuple)) and len(item) == 3:
                out.append((str(item[0]), str(item[1]), _validate_rgb(item[2])))
            else:
                raise ValueError('Unsupported custom patch item: ' + repr(item))
        if not out:
            raise ValueError('Patch list must not be empty')
        return tuple(out)
    key = str(preset).strip().lower()
    if key not in PRESETS:
        raise ValueError('Unknown patch preset: ' + str(preset))
    return PRESETS[key]


def resolve_exiftool(preferred=None, *, allow_download=False):
    """Resolve an ExifTool executable without unintended network calls."""
    if preferred is not None:
        p = Path(preferred)
        if not p.is_file():
            raise FileNotFoundError('Specified ExifTool executable not found: ' + str(p))
        return str(p.resolve())

    root = Path(__file__).resolve().parents[3]
    exe_name = 'exiftool.exe' if sys.platform == 'win32' else 'exiftool'
    bundled = root / 'desktop-assets/exiftool' / exe_name
    if bundled.is_file():
        return str(bundled.resolve())

    if allow_download:
        src_dir = root / 'src'
        if str(src_dir) not in sys.path:
            sys.path.insert(0, str(src_dir))
        from desktopapp import exiftool as dt_exiftool
        return dt_exiftool.ensure()

    # Check cached helper cleanly without triggering downloads
    src_dir = root / 'src'
    if str(src_dir) not in sys.path:
        sys.path.insert(0, str(src_dir))
    try:
        from desktopapp import exiftool as dt_exiftool
        from desktopapp.paths import data_root
        cache = data_root() / ('helpers/exiftool-' + dt_exiftool.VERSION + '-' + sys.platform)
        cached_exe = dt_exiftool.executable(cache)
        if (cache / 'installed.txt').is_file() and cached_exe.is_file():
            return str(cached_exe.resolve())
    except ImportError:
        pass

    found = shutil.which('exiftool')
    if found:
        return str(Path(found).resolve())

    raise FileNotFoundError(
        'ExifTool was not found. Install exiftool on PATH, pass --exiftool PATH, or pass --allow-download.'
    )


def exiftool_command(tool, donor, source_jpg, output_jpg, *, color_space='srgb'):
    """Build exact ExifTool invocation matching Sony camera metadata transfer."""
    cs = str(color_space).strip().lower()
    if cs not in ('srgb', 'adobe_rgb'):
        raise ValueError('color_space must be "srgb" or "adobe_rgb"')
    cmd = [str(tool), '-tagsFromFile', str(donor), '-all:all']
    if cs == 'adobe_rgb':
        cmd.append('-unsafe')
    cmd.extend(['-o', str(output_jpg), str(source_jpg)])
    return cmd


def _require_pillow():
    try:
        from PIL import Image
    except ImportError as exc:
        raise RuntimeError('Pillow (PIL) is required to generate JPEG test patches') from exc
    return Image


def generate_patches(
    donor,
    output_dir,
    *,
    preset='blog30',
    patches=None,
    size=(1920, 1080),
    match_donor_size=False,
    color_space='srgb',
    prefix='DSC',
    start_index=1,
    quality=98,
    exiftool_path=None,
    allow_download=False,
    overwrite=False,
    runner=subprocess.run,
):
    """Generate Sony-playback-compatible solid color JPEG test patches and patches.json."""
    Image = _require_pillow()
    donor_path = Path(donor)
    if not donor_path.is_file():
        raise FileNotFoundError('Sony donor JPEG does not exist: ' + str(donor_path))
    donor_bytes = donor_path.read_bytes()
    donor_sha = hashlib.sha256(donor_bytes).hexdigest()

    if match_donor_size:
        with Image.open(donor_path) as im:
            target_size = (int(im.width), int(im.height))
    else:
        if len(size) != 2 or any(isinstance(v, bool) for v in size) or int(size[0]) <= 0 or int(size[1]) <= 0:
            raise ValueError('Invalid patch dimensions: ' + repr(size))
        target_size = (int(size[0]), int(size[1]))

    if isinstance(quality, bool) or not (1 <= int(quality) <= 100):
        raise ValueError('JPEG quality must be in [1, 100]')
    if (
        not isinstance(prefix, str)
        or not prefix
        or '/' in prefix
        or '\\' in prefix
        or '..' in prefix
        or any(ord(ch) < 32 or ch.isspace() for ch in prefix)
    ):
        raise ValueError('Invalid filename prefix: ' + repr(prefix))
    if isinstance(start_index, bool):
        raise ValueError('Invalid start_index: ' + repr(start_index))
    start_idx = int(start_index)
    if start_idx < 0:
        raise ValueError('start_index must be >= 0')

    patch_list = resolve_patches(preset=preset, patches=patches)
    tool = resolve_exiftool(exiftool_path, allow_download=allow_download)

    out_dir = Path(output_dir)
    targets = [out_dir / f'{prefix}{start_idx + i:05d}.JPG' for i in range(len(patch_list))]
    manifest_path = out_dir / 'patches.json'
    donor_resolved = donor_path.resolve()
    if donor_resolved == manifest_path.resolve() or any(t.resolve() == donor_resolved for t in targets):
        raise ValueError('Output path would overwrite donor JPEG; pick a different output directory, prefix, or start_index')
    if not overwrite:
        for p in [*targets, manifest_path]:
            if p.exists():
                raise FileExistsError('Output already exists (pass overwrite=True to replace): ' + str(p))
    out_dir.mkdir(parents=True, exist_ok=True)

    records = []
    run_kwargs = {'capture_output': True, 'text': True, 'timeout': 30}
    if os.name == 'nt':
        run_kwargs['creationflags'] = 0x08000000

    with tempfile.TemporaryDirectory(prefix='a7c2-screen-patches-') as tmp:
        tmp_dir = Path(tmp)
        for i, ((group, name, rgb), target_path) in enumerate(zip(patch_list, targets)):
            if target_path.exists():
                target_path.unlink()
            raw_path = tmp_dir / f'raw_{i:05d}.jpg'
            Image.new('RGB', target_size, rgb).save(raw_path, format='JPEG', quality=int(quality), subsampling=0)
            cmd = exiftool_command(tool, donor_path, raw_path, target_path, color_space=color_space)
            proc = runner(cmd, **run_kwargs)
            if proc.returncode:
                raise RuntimeError(
                    f'ExifTool failed for {target_path.name} (exit {proc.returncode}): {proc.stdout}\n{proc.stderr}'.strip()
                )
            if not target_path.is_file():
                raise RuntimeError(f'ExifTool did not create expected output JPEG: {target_path}')
            records.append({
                'index': start_idx + i,
                'filename': target_path.name,
                'group': group,
                'name': name,
                'rgb': list(rgb),
            })

    manifest = {
        'schema': 'a7c2-screen-patches/1',
        'preset': 'custom' if patches is not None else str(preset).strip().lower(),
        'color_space': str(color_space).strip().lower(),
        'size': list(target_size),
        'donor_name': donor_path.name,
        'donor_sha256': donor_sha,
        'count': len(records),
        'camera_io': False,
        'patches': records,
    }
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False, allow_nan=False) + '\n', encoding='utf-8')
    return manifest
