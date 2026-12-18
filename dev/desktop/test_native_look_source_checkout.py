"""Native builds must work without a sibling precapture checkout."""
import json
from pathlib import Path
import shutil
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'dev/desktop'))
from native_looks import stage


def test_isolated_checkout_has_all_native_look_build_sources(tmp_path):
    # This is the source collection shipped in the desktop repository. The
    # detached fixture deliberately has no adjacent precapture development tree.
    source = ROOT / 'desktop-assets/native-looks'
    checkout = tmp_path / 'desktop'
    shutil.copytree(source, checkout / 'desktop-assets/native-looks',
        ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
    output = tmp_path / 'package-sources'
    rows = stage(checkout, output)
    assert len(rows) == 41
    for file, destination in rows:
        relative = Path(file).relative_to(output)
        assert Path(file).read_bytes() == (source / relative).read_bytes()
        assert Path(destination).parts[:2] == ('desktop-assets', 'native-looks')
        assert Path(file).suffix in ('.py', '.c', '.h', '.json')
    layout = json.loads((output / 'fixed-sections/layout.json').read_text(encoding='utf-8'))
    assert set(layout) == {'legacy_code', 'legacy_functions'}
    # In-place staging is what PyInstaller does on an isolated CI checkout.
    same = stage(checkout)
    assert len(same) == len(rows)
