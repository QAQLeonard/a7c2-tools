"""Reproduce selected upstream camera-model tests and record their real scope.

Run in Linux/WSL with pytest, Pillow, cc and libjpeg development files. This
checks the explicitly selected local checkout, without updating it or starting
a camera VM. A passing host component batch never qualifies native pre-capture.
"""
import argparse
import json
import os
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path


MODULES = (
    'runtime/analysis/test_cmos_source.py',
    'runtime/analysis/test_cp_capture_format.py',
    'report/virtual-optical-frame-owner/test_owner.py',
)


def verify(upstream, output, modules=None, compiler=None):
    upstream = upstream.resolve()
    output.mkdir(parents=True, exist_ok=False)
    revision = subprocess.check_output(
        ['git', '-C', str(upstream), 'rev-parse', 'HEAD'], text=True).strip()
    modules = modules or MODULES
    environment = dict(os.environ)
    if compiler:
        environment['CC'] = compiler
    command = [sys.executable, '-B', '-m', 'pytest', '--color=no', '-q', '-rs',
               '-p', 'no:cacheprovider', '--import-mode=importlib',
               '--junitxml=' + str(output / 'host-tests.xml'), *modules]
    result = subprocess.run(command, cwd=upstream, env=environment, capture_output=True,
                            text=True, timeout=180)
    (output / 'stdout.log').write_text(result.stdout, encoding='utf-8')
    (output / 'stderr.log').write_text(result.stderr, encoding='utf-8')
    suites = ET.parse(output / 'host-tests.xml').getroot()
    cases = list(suites.iter('testcase'))
    counts = dict(tests=len(cases),
                  failures=sum(c.find('failure') is not None for c in cases),
                  errors=sum(c.find('error') is not None for c in cases),
                  skipped=sum(c.find('skipped') is not None for c in cases))
    counts['passed'] = counts['tests'] - sum(counts[k] for k in ('failures', 'errors', 'skipped'))
    report = dict(
        camera_IO=False,
        upstream_url='https://github.com/chocotan/a7c2-qemu',
        upstream_checkout=str(upstream), upstream_commit=revision,
        command=command, returncode=result.returncode, counts=counts,
        selected_test_modules=list(modules),
        compiler_override=compiler,
        tests_use_original_upstream_C_sources=True,
        tests_include_native_host_compilation_and_sanitizers=True,
        system_QEMU_started=False, original_AP_executed=False,
        original_CP_RTOS_executed=False,
        original_MPR_Fsys_card_capture_executed=False,
        physical_sensor_or_device_test=False,
        full_precapture_VM_qualified=False,
        scope='selected upstream host component tests; see selected_test_modules',
    )
    (output / 'report.private.json').write_text(json.dumps(report, indent=2), encoding='utf-8')
    print(json.dumps(report, indent=2))
    return result.returncode


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--upstream', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--module', action='append', choices=MODULES)
    parser.add_argument('--cc', choices=('cc', 'clang'))
    args = parser.parse_args()
    raise SystemExit(verify(args.upstream, args.output, args.module, args.cc))
