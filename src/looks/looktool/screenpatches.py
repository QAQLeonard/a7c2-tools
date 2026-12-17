"""Offline Sony display test-patch JPEG generator (Pillow + ExifTool).

Generates solid-color RGB JPEG test patches and transfers Sony camera JPEG
metadata (EXIF + XMP UUID markers, plus optional `-unsafe` Adobe RGB
Interoperability Index `R03`) via ExifTool so patches display directly in
camera Playback mode for colorimeter measurement.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import shutil
import re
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
                out.append((str(item.get('group') or 'custom'), str(item.get('name') or f'patch_{idx:03d}'), _validate_rgb(item.get('rgb'))))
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


def _safe_arg(path):
    text = str(path)
    return './' + text if text.startswith('-') else text


def exiftool_command(tool, donor, source_jpg, output_jpg, *, color_space='srgb', thumbnail=None, size=None):
    """Build exact ExifTool invocation matching Sony camera metadata transfer."""
    cs = str(color_space).strip().lower()
    if cs not in ('srgb', 'adobe_rgb'):
        raise ValueError('color_space must be "srgb" or "adobe_rgb"')
    cmd = [str(tool), '-tagsFromFile', _safe_arg(donor), '-all:all']
    if cs == 'adobe_rgb':
        cmd.append('-unsafe')
    # Set the colour-space tags explicitly after the copy so the donor's own
    # sRGB/Adobe RGB marking can never mislabel the patches (DCF: R98 / R03).
    if cs == 'adobe_rgb':
        cmd.extend(['-EXIF:ColorSpace=Uncalibrated', '-InteropIndex=R03'])
    else:
        cmd.extend(['-EXIF:ColorSpace=sRGB', '-InteropIndex=R98'])
    if size is not None:
        # The donor's pixel dimensions and rotation describe the donor, not the patch.
        cmd.extend([f'-ExifIFD:ExifImageWidth={size[0]}', f'-ExifIFD:ExifImageHeight={size[1]}',
                    '-IFD0:Orientation=Horizontal (normal)'])
    if thumbnail is not None:
        # Replace the donor's IFD1 thumbnail; otherwise index and quick views
        # show the donor photo instead of the patch colour.
        cmd.extend(['--PreviewImage', '--MPF:all', '--ICC_Profile:all',
                    '-IFD1:Orientation=Horizontal (normal)', '-ThumbnailImage<=' + str(thumbnail)])
    cmd.extend(['-o', _safe_arg(output_jpg), _safe_arg(source_jpg)])
    return cmd


def _require_pillow():
    try:
        from PIL import Image
    except ImportError as exc:
        raise RuntimeError('Pillow (PIL) is required to generate JPEG test patches') from exc
    return Image


MANIFEST_NAME = 'patches.json'
SCHEMA = 'a7c2-screen-patches/1'


class ForeignOutputError(FileExistsError):
    """An output name is taken by a file this tool did not generate, such as a photo."""


def _dcf_number(path):
    match = re.fullmatch(r'[A-Za-z0-9_]{4}([0-9]{4})', path.stem)
    return int(match[1]) if match else None


def _generated(out_dir):
    """Names and digests recorded by an earlier run in out_dir; None for a foreign manifest."""
    path = Path(out_dir) / MANIFEST_NAME
    if path.is_symlink():
        return None
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding='utf-8'))
        if not isinstance(data, dict) or data['schema'] != SCHEMA or not isinstance(data['patches'], list):
            return None
        out = {}
        for row in data['patches']:
            if not isinstance(row, dict):
                return None
            name = row.get('filename')
            digest = row.get('sha256')
            if (not isinstance(name, str) or not re.fullmatch(r'[A-Z0-9_]{3}0[0-9]{4}\.JPG', name)
                    or not isinstance(digest, str) or not re.fullmatch(r'[0-9a-f]{64}', digest)
                    or name in out):
                return None
            out[name] = digest
        return out
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return None


def _is_generated(path, generated):
    digest = (generated or {}).get(path.name)
    return bool(digest) and not path.is_symlink() and path.is_file() and hashlib.sha256(path.read_bytes()).hexdigest() == digest


def free_start_index(output_dir, count, *, prefix='DSC'):
    """Return the first start index that touches no photo in output_dir.

    Patches from an earlier run are reused. DCF groups files by their last four
    digits, so RAWs, movies and other prefixes (such as _DSC) take a number too.
    """
    if isinstance(count, bool) or not isinstance(count, int) or not (1 <= count <= 9999):
        raise ValueError('count must be an integer in [1, 9999]')
    out_dir = Path(output_dir)
    generated = _generated(out_dir) or {}
    taken, own = set(), set()
    for path in out_dir.iterdir() if out_dir.is_dir() else ():
        number = _dcf_number(path)
        if number is not None:
            ours = path.name.startswith(prefix) and _is_generated(path, generated)
            (own if ours else taken).add(number)
    own -= taken
    for start in [*([min(own)] if own else []), *range(1, 9999 - count + 2)]:
        wanted = range(start, start + count)
        if wanted[-1] <= 9999 and taken.isdisjoint(wanted):
            return start
    raise ValueError(f'No {count} consecutive free file numbers for prefix {prefix}')


def _check_outputs(donor, targets, manifest_path, overwrite):
    """Check files and DCF numbers before staging and again before publication."""
    out_dir = manifest_path.parent
    generated = _generated(out_dir)
    existing = {p for p in [*targets, manifest_path] if p.is_symlink() or p.exists()}
    if any(p.exists() and p.samefile(donor) for p in existing):
        raise ValueError('Output path would overwrite donor JPEG; pick a different output directory, prefix, or start_index')

    numbers = {_dcf_number(p) for p in targets}
    conflicts = {p for p in existing if p != manifest_path and not _is_generated(p, generated)}
    if generated is None:
        conflicts.add(manifest_path)
    if out_dir.is_dir():
        conflicts.update(p for p in out_dir.iterdir() if p not in existing and _dcf_number(p) in numbers)
    if conflicts:
        raise ForeignOutputError('Output already exists or the DCF file number is in use: ' + str(min(conflicts)))
    if existing and not overwrite:
        raise FileExistsError('Output already exists (pass overwrite=True to replace): ' + str(min(existing)))
    return existing, generated


def _publish_patches(staging, targets, manifest_path, manifest, donor, overwrite):
    """Publish one set under a directory lock and roll back failed replacements."""
    staged_manifest = staging / MANIFEST_NAME
    staged_manifest.write_text(json.dumps(manifest, indent=2, ensure_ascii=False, allow_nan=False) + '\n',
                               encoding='utf-8')
    lock = manifest_path.parent / '.a7c2-screen-patches.lock'
    try:
        lock.mkdir()
    except FileExistsError as exc:
        raise ForeignOutputError('Another run is writing patches here. If none is, an interrupted run left '
                                 'this folder behind; delete it and retry: ' + str(lock)) from exc
    try:
        existing, generated = _check_outputs(donor, targets, manifest_path, overwrite)
        backups = staging / 'previous'
        backups.mkdir()
        for target in targets:
            if target in existing:
                shutil.copyfile(target, backups / target.name)

        written = []
        try:
            for target in [*targets, manifest_path]:
                if target not in existing:
                    try:
                        target.touch(exist_ok=False)
                    except FileExistsError as exc:
                        raise ForeignOutputError('Output already exists: ' + str(target)) from exc
                    written.append(target)
                (staging / target.name).replace(target)
                if target in existing:
                    written.append(target)
        except BaseException:
            for target in reversed(written):
                backup = backups / target.name
                if backup.exists():
                    backup.replace(target)
                else:
                    target.unlink(missing_ok=True)
            raise

        # Only remove old files whose contents still match the previous manifest.
        new_names = {p.name for p in targets}
        for old_name in generated.keys() - new_names:
            old_path = manifest_path.parent / old_name
            if _is_generated(old_path, generated) and not old_path.samefile(donor):
                old_path.unlink(missing_ok=True)
    finally:
        lock.rmdir()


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
    donor_path = donor_path.resolve()
    donor_bytes = donor_path.read_bytes()
    donor_sha = hashlib.sha256(donor_bytes).hexdigest()

    if match_donor_size:
        with Image.open(donor_path) as im:
            target_size = (int(im.width), int(im.height))
    else:
        if (
            not isinstance(size, (list, tuple))
            or len(size) != 2
            or any(isinstance(v, bool) or not isinstance(v, int) or v <= 0 for v in size)
        ):
            raise ValueError('Invalid patch dimensions: ' + repr(size))
        target_size = (size[0], size[1])

    if isinstance(quality, bool) or not isinstance(quality, int) or not (1 <= quality <= 100):
        raise ValueError('JPEG quality must be in [1, 100]')
    # DCF names are four free characters and a four-digit file number 0001..9999;
    # Sony writes them as e.g. DSC0 + 0001, which is a 3-character prefix and
    # a zero-padded five-digit field here.
    if not isinstance(prefix, str) or not re.fullmatch(r'[A-Z0-9_]{3}', prefix):
        raise ValueError('Invalid filename prefix (DCF needs 3 of A-Z, 0-9, _): ' + repr(prefix))
    if isinstance(start_index, bool) or not isinstance(start_index, int):
        raise ValueError('Invalid start_index: ' + repr(start_index))
    start_idx = start_index

    patch_list = resolve_patches(preset=preset, patches=patches)
    if start_idx < 1 or start_idx + len(patch_list) - 1 > 9999:
        raise ValueError(f'start_index must keep DCF file numbers within 0001..9999 for {len(patch_list)} patches')
    tool = resolve_exiftool(exiftool_path, allow_download=allow_download)

    out_dir = Path(output_dir)
    targets = [out_dir / f'{prefix}{start_idx + i:05d}.JPG' for i in range(len(patch_list))]
    manifest_path = out_dir / MANIFEST_NAME
    _check_outputs(donor_path, targets, manifest_path, overwrite)
    out_dir.mkdir(parents=True, exist_ok=True)

    run_kwargs = {'capture_output': True, 'text': True, 'timeout': 30}
    if os.name == 'nt':
        run_kwargs['creationflags'] = 0x08000000

    with tempfile.TemporaryDirectory(prefix='.a7c2-screen-patches-', dir=out_dir.resolve()) as tmp:
        tmp_dir = Path(tmp)

        def stage(job):
            i, (group, name, rgb), target_path = job
            staged = tmp_dir / target_path.name
            raw_path = tmp_dir / f'raw_{i:05d}.jpg'
            Image.new('RGB', target_size, rgb).save(raw_path, format='JPEG', quality=quality, subsampling=0)
            thumb_path = tmp_dir / f'thumb_{i:05d}.jpg'
            Image.new('RGB', (160, 120), rgb).save(thumb_path, format='JPEG', quality=95)
            cmd = exiftool_command(tool, donor_path, raw_path, staged, color_space=color_space, thumbnail=thumb_path, size=target_size)
            try:
                proc = runner(cmd, **run_kwargs)
            except subprocess.TimeoutExpired as exc:
                raise RuntimeError(f'ExifTool timed out for {target_path.name}') from exc
            if proc.returncode:
                raise RuntimeError(
                    f'ExifTool failed for {target_path.name} (exit {proc.returncode}): {proc.stdout}\n{proc.stderr}'.strip()
                )
            if not staged.is_file():
                raise RuntimeError(f'ExifTool did not create expected output JPEG: {target_path.name}')
            raw_path.unlink()
            return {
                'index': start_idx + i,
                'filename': target_path.name,
                'group': group,
                'name': name,
                'rgb': list(rgb),
                'sha256': hashlib.sha256(staged.read_bytes()).hexdigest(),
            }

        # ExifTool start-up dominates the run time, so transfer several patches at once.
        with ThreadPoolExecutor(max_workers=min(8, os.cpu_count() or 1)) as pool:
            records = list(pool.map(stage, zip(range(len(patch_list)), patch_list, targets)))
        manifest = {
            'schema': SCHEMA,
            'preset': 'custom' if patches is not None else str(preset).strip().lower(),
            'color_space': str(color_space).strip().lower(),
            'size': list(target_size),
            'donor_name': donor_path.name,
            'donor_sha256': donor_sha,
            'count': len(records),
            'camera_io': False,
            'patches': records,
        }
        _publish_patches(tmp_dir, targets, manifest_path, manifest, donor_path, overwrite)
    return manifest
