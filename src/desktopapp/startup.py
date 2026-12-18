"""Run the optional /log hook independently of vendor boot."""
from pathlib import Path

LOG_SCRIPT='/log/a7c2-start.sh'
VENDOR_BOOT=b'    /usr/bin/bootin.elf &\n'
LEGACY_LOG_HOOK=b'''    if [ "$(cat /proc/udm/upm_bootmode 2>/dev/null)" = NORM ] && [ -r /log/a7c2-start.sh ]; then
        /bin/busybox sh /log/a7c2-start.sh || :
    fi
'''
PREVIOUS_LOG_HOOK=b'''    if [ "$(cat /proc/udm/upm_bootmode 2>/dev/null)" = NORM ] && [ -r /log/a7c2-start.sh ]; then
        /bin/busybox sh /log/a7c2-start.sh >/dev/null 2>&1 &
    fi
'''

LOG_HOOK=b'''    if [ -r /log/a7c2-start.sh ] && [ -f /log/a7c2-start.sh ]; then
        (
            if [ "$(cat /proc/udm/upm_bootmode)" = NORM ]; then
                exec /bin/busybox sh /log/a7c2-start.sh
            fi
        ) </dev/null >/dev/null 2>&1 &
    fi
'''

def patch_log_hook(original):
    if original is None or original.count(VENDOR_BOOT)!=1:
        raise ValueError('Original C2 init2 /log script seam differs')
    for hook in (LOG_HOOK,PREVIOUS_LOG_HOOK,LEGACY_LOG_HOOK):
        if original.count(hook)>1:
            raise ValueError('Multiple C2 init2 /log hooks')
        original=original.replace(hook,b'',1)
    if LOG_SCRIPT.encode()in original:
        raise ValueError('Existing C2 init2 /log script seam differs')
    return original.replace(VENDOR_BOOT,VENDOR_BOOT+LOG_HOOK,1)


def prepare_hook(rootfs,output):
    from .firmwarelocal import tools
    output=Path(output);output.mkdir(parents=True,exist_ok=False)
    ext2=tools()[2];original=None
    with Path(rootfs).open('rb')as image:
        for row in ext2.readExt2(image):
            if row.path=='/sbin/init2':original=row.contents.read();break
    patched=patch_log_hook(original)
    if patched==original:return {}
    target=output/'init2';target.write_bytes(patched)
    return {'/sbin/init2':dict(source=str(target),mode=0o755)}
