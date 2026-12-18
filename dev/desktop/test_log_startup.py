"""Run the /log dispatch in a disposable shell; never touch camera storage."""
from pathlib import Path
import os,shutil
import shlex
import subprocess
import time
import pytest
from desktopapp import startup,sshboot

ORIGINAL=b'''#!/bin/sh
if true; then
    echo DRIVERS
    /usr/bin/bootin.elf &
fi
echo CONTINUED
'''

def test_hook_dispatches_after_vendor_boot_in_its_own_shell():
    value=startup.patch_log_hook(ORIGINAL)
    assert value.index(b'echo DRIVERS')<value.index(b'/usr/bin/bootin.elf &')<value.index(b'sh /log/a7c2-start.sh')
    assert value.count(b'/usr/bin/bootin.elf &')==1
    assert b'. /log/'not in value and b'set -e'not in value
    assert startup.patch_log_hook(value)==value
    legacy=ORIGINAL.replace(startup.VENDOR_BOOT,startup.LEGACY_LOG_HOOK+startup.VENDOR_BOOT)
    assert startup.patch_log_hook(legacy)==value
    combined=sshboot.patch_startup(ORIGINAL)
    assert combined.index(b'bootin.elf &')<combined.index(b'sh /log/')<combined.index(b'wifi-ssh')
    assert sshboot.patch_startup(combined)==combined
    previous=ORIGINAL.replace(startup.VENDOR_BOOT,startup.PREVIOUS_LOG_HOOK+startup.VENDOR_BOOT)
    assert startup.patch_log_hook(previous)==value
    old_ssh=previous.replace(startup.VENDOR_BOOT,startup.VENDOR_BOOT+b'    /usr/lib/a7c2-tools/ssh/wifi-ssh </dev/null >/dev/null 2>&1 &\n')
    assert sshboot.patch_startup(old_ssh)==combined


@pytest.mark.parametrize('with_ssh', [False, True])
def test_log_script_can_wait_for_remaining_init_without_blocking_boot(tmp_path, with_ssh):
    shell = shutil.which('sh')
    if not shell:
        pytest.skip('A POSIX shell is required')
    script = tmp_path / 'start.sh'
    continued = shlex.quote((tmp_path / 'init-continued').as_posix())
    finished = tmp_path / 'hook-finished'
    script.write_text(f'''until [ -f {continued} ]; do sleep 0.05; done
: > {shlex.quote(finished.as_posix())}
''', encoding='utf-8')
    original = ORIGINAL.replace(b'echo CONTINUED', f': > {continued}'.encode())
    patch = sshboot.patch_startup if with_ssh else startup.patch_log_hook
    code = (patch(original).decode()
            .replace('/log/a7c2-start.sh', shlex.quote(script.as_posix()))
            .replace('/bin/busybox sh', '/bin/sh')
            .replace('/usr/bin/bootin.elf &', 'echo VENDOR_BOOT')
            .replace('/usr/lib/a7c2-tools/ssh/wifi-ssh', ':')
            .replace('cat /proc/udm/upm_bootmode', 'printf NORM'))
    try:
        done = subprocess.run([shell, '-c', code], stdin=subprocess.DEVNULL,
                              capture_output=True, text=True, timeout=2)
        assert done.returncode == 0
        assert 'VENDOR_BOOT' in done.stdout
    finally:
        # Allow the synthetic hook to exit even when the old code times out.
        (tmp_path / 'init-continued').touch()
    deadline = time.monotonic() + 2
    while not finished.exists() and time.monotonic() < deadline:
        time.sleep(0.01)
    assert finished.is_file()


def test_log_hook_skips_non_normal_boot(tmp_path):
    shell = shutil.which('sh')
    if not shell:
        pytest.skip('A POSIX shell is required')
    script = tmp_path / 'start.sh'
    marker = tmp_path / 'hook-ran'
    script.write_text(f': > {shlex.quote(marker.as_posix())}\n', encoding='utf-8')
    code = (startup.patch_log_hook(ORIGINAL).decode()
            .replace('/log/a7c2-start.sh', shlex.quote(script.as_posix()))
            .replace('/bin/busybox sh', '/bin/sh')
            .replace('/usr/bin/bootin.elf &', 'echo VENDOR_BOOT')
            .replace('cat /proc/udm/upm_bootmode', 'printf UPDT'))
    done = subprocess.run([shell, '-c', code + '\nwait\n'], capture_output=True,
                          text=True, check=True, timeout=5)
    assert done.stdout.splitlines() == ['DRIVERS', 'VENDOR_BOOT', 'CONTINUED']
    assert not marker.exists()

@pytest.mark.parametrize('body',[None,'exit 9\n','exit 0\n','exit 0\nexit 3\n','this is not shell syntax (\n','sleep 3\n'])
def test_missing_failed_or_exiting_log_script_does_not_stop_vendor_boot(tmp_path,body):
    target=tmp_path/'start.sh';main=tmp_path/'main.sh'
    windows=__import__('os').name=='nt'
    shell=shutil.which('sh')
    if windows and not shell:
        git=shutil.which('git')
        candidate=(Path(git).resolve().parents[1]if git else Path(os.environ.get('ProgramFiles','C:/Program Files'))/'Git')/'bin/sh.exe'
        if candidate.is_file():shell=str(candidate)
    if not shell:pytest.skip('A POSIX shell is required to execute the camera startup fixture')
    linux=lambda p:p.as_posix()
    if body is not None:target.write_text('echo HOOK_RAN\n'+body,encoding='utf-8',newline='\n')
    code=startup.patch_log_hook(ORIGINAL).decode().replace('/log/a7c2-start.sh',linux(target)).replace('/bin/busybox sh','/bin/sh').replace('/usr/bin/bootin.elf &','echo VENDOR_BOOT').replace('cat /proc/udm/upm_bootmode','printf NORM')
    main.write_text(code,encoding='utf-8',newline='\n')
    command=[shell,linux(main)]
    started=time.monotonic()
    done=subprocess.run(command,stdin=subprocess.DEVNULL,capture_output=True,text=True,timeout=2)
    assert done.returncode==0 and 'VENDOR_BOOT'in done.stdout and 'CONTINUED'in done.stdout,done.stderr
    assert time.monotonic()-started<2
    assert 'HOOK_RAN'not in done.stdout
    assert done.stdout.splitlines() == ['DRIVERS', 'VENDOR_BOOT', 'CONTINUED']
    assert done.stderr == ''
