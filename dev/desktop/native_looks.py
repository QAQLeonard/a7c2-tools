"""Package only the source needed by the native look composer."""
import json
from pathlib import Path
import re
import shutil


MODULES = (
    'build_cp_frame_identity', 'build_cp_look_identity',
    'build_mpr_look_identity', 'build_ap_playback_identity', 'ap_extra_look_layout',
    'extend_look_defaults', 'build_ap_extra_look_model',
    'link_ap_extra_look_model', 'unhook_ap_extra_look_model', 'ap_extra_look_indices',
    'ap_extra_look_editors', 'ap_extra_look_ui', 'ap_extra_look_staged',
    'ap_extra_look_scenes', 'ap_extra_look_cached_editor',
    'ap_extra_look_remote', 'ap_extra_look_attributes',
    'ap_extra_look_full_settings', 'ap_extra_look_codec',
    'ap_extra_look_menu', 'ap_extra_look_ui_patch', 'ap_extra_look_activation',
    'ap_extra_look_resources', 'support/__init__', 'support/build',
    'support/elf', 'support/memory',
)
SOURCES = ('cp_parameter_bindings.c', 'cp_native_parameter_bridge.c',
           'ap_extra_look_model.c')


def stage(root, output=None):
    root = Path(root)
    bundled = root / 'desktop-assets/native-looks'
    development = root.parent / 'precapture/dev/precapture'
    source = development if development.is_dir() else bundled
    output = Path(output) if output is not None else bundled
    names = {name + '.py' for name in MODULES} | set(SOURCES)
    pending = list(SOURCES)
    while pending:
        name = pending.pop()
        text = (source / name).read_text(encoding='utf-8')
        for include in re.findall(r'^\s*#include\s+"([^"]+)"', text, re.M):
            relative = (Path(name).parent / include).as_posix()
            if relative not in names:
                names.add(relative)
                pending.append(relative)
    for name in sorted(names):
        src, dst = source / name, output / name
        dst.parent.mkdir(parents=True, exist_ok=True)
        if src.resolve() != dst.resolve():
            shutil.copyfile(src, dst)
    # The composer consumes only these two generic ABI declarations. Do not
    # ship the development manifest's source paths or unrelated trial records.
    layout = json.loads((source / 'fixed-sections/layout.json').read_text())
    destination = output / 'fixed-sections/layout.json'
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps({key: layout[key] for key in
        ('legacy_code', 'legacy_functions')}, indent=2) + '\n', encoding='utf-8')
    names.add('fixed-sections/layout.json')
    return [(str(output / name), str(Path('desktop-assets/native-looks') /
             Path(name).parent)) for name in sorted(names)]
