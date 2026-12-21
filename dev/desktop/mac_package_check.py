"""Verify macOS application contents without touching USB."""
import json
from pathlib import Path
import sys
import types

UNAVAILABLE = (
    'driver_install', 'driver_uninstall', 'driver_scan', 'usb_prepare',
    'zadig', 'wdi-simple', 'windows_pnp', 'usb_drivers', 'service_driver_setup',
    'service_driver_present', 'pnputil', '安装驱动', '驱动安装', '卸载驱动', '驱动准备',
)


def check_text(value, where):
    for item in UNAVAILABLE:
        if item in value.lower():
            raise ValueError(f'Unexpected Windows setup reference in {where}: {item}')


def check_code(code, name):
    for item in code.co_names:
        check_text(item, name)
    for value in code.co_consts:
        if isinstance(value, str):
            check_text(value, name)
        elif isinstance(value, types.CodeType):
            check_code(value, name)


def verify(app):
    from PyInstaller.archive.readers import CArchiveReader
    root = app / 'Contents/Resources'
    files = 0
    for package in ('desktopapp', 'camera_runtime'):
        folder = root / 'src' / package
        if not folder.is_dir():
            raise ValueError('Missing application sources: ' + package)
        for file in folder.rglob('*.py'):
            raw = file.read_text(encoding='utf-8')
            check_text(raw, file.name)
            check_code(compile(raw, file.name, 'exec'), file.name)
            files += 1
    if not (root / 'src/desktopapp/platforms/macos_usb.py').is_file():
        raise ValueError('Missing Mac USB scanner')
    for file in root.rglob('*'):
        path = file.relative_to(root).as_posix().lower()
        if path.startswith(('desktop-assets/windows/', 'src/fl23/vendor/pmca/usb/driver/windows/')):
            raise ValueError('Windows-specific component: ' + path)
        if file.name.lower() in {'driver.svg','usb_drivers.py','zadigguide.py','windows_pnp.py','wdi-simple.exe'}:
            raise ValueError('Unexpected file: ' + path)
    for filename in ('README.md','README.zh-CN.md'):
        check_text((root / filename).read_text(encoding='utf-8'), filename)
    archive = CArchiveReader(str(app / 'Contents/MacOS/A7C2Tools'))
    name = next(key for key in archive.toc if key.endswith('.pyz'))
    pyz = archive.open_embedded_archive(name)
    modules = 0
    for name in pyz.toc:
        if name.startswith(('desktopapp.', 'camera_runtime.', 'src.desktopapp.', 'src.camera_runtime.')):
            check_text(name, name)
            obj = pyz.extract(name)
            if isinstance(obj, types.CodeType):
                check_code(obj, name)
                modules += 1
    return dict(source_files=files, compiled_modules=modules, windows_setup=False, camera_io=False)
