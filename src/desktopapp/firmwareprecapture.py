"""Remove the optional 4.x controller entries for a public firmware output."""
from io import BytesIO

from elftools.elf.elffile import ELFFile
from keystone import Ks, KS_ARCH_ARM64, KS_ARCH_ARM, KS_MODE_ARM, KS_MODE_THUMB, KS_MODE_LITTLE_ENDIAN

MODULES = ('/lib/a7c2-tools/precapture/core.so', '/lib/a7c2-tools/precapture/binding.so')
LIBRARY = b'/usr/lib/a7c2-tools/precapture/binding.so\0'
ENTRY = 0x51A6DE0
FACTORY_INIT = 0x165CFB8


def present(ap):
    return LIBRARY in ap


def remove(current):
    ap, cp = current['appFw.so'], current['cpapp-b.bin']
    if not present(ap):
        return {}, dict(removed_modules=[], already_disabled=True, camera_io=False)
    elf = ELFFile(BytesIO(ap))
    length = 64 + len(LIBRARY)
    segment = next(segment for segment in elf.iter_segments()
        if segment['p_type'] == 'PT_LOAD' and segment['p_vaddr'] <= ENTRY
        and ENTRY + length <= segment['p_vaddr'] + segment['p_filesz'])
    offset = segment['p_offset'] + ENTRY - segment['p_vaddr']
    original = bytes.fromhex('fd7bbfa9fd03009174d812970000009000803891410080d2a6dd1297fd7bc1a8c0035fd6')
    if ap[offset:offset + len(original)] != original or ap[offset + 64:offset + length] != LIBRARY:
        raise ValueError('AP预拍摄初始化入口与已有4.x布局不一致')
    arm64 = Ks(KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN)
    arm = Ks(KS_ARCH_ARM, KS_MODE_ARM)
    thumb = Ks(KS_ARCH_ARM, KS_MODE_THUMB)
    target_ap = bytearray(ap)
    jump = bytes(arm64.asm(f'b {FACTORY_INIT}', ENTRY)[0])
    target_ap[offset:offset + length] = jump + bytes(length - len(jump))
    target_cp = bytearray(cp)
    zero = bytes(arm.asm('mov r0,#0;bx lr')[0])
    unsupported = bytes(arm.asm('mvn r0,#94;bx lr')[0])
    gates = (
        (0xCCE4, bytes.fromhex('100012e30300001a'), zero),
        (0xA97C, bytes.fromhex('30109fe50000a0e3'), zero),
        (0xACF4, bytes.fromhex('f0412de918d04de2'), unsupported),
    )
    changes = []
    for position, before, after in gates:
        if cp[position:position + len(before)] not in (before, after):
            raise ValueError('CP预拍摄控制入口冲突：' + hex(position))
        target_cp[position:position + len(after)] = after
        changes.append(dict(offset=position, bytes=len(after)))
    address = 0x4B66F4
    position = address - 0x108000
    before = bytes(thumb.asm('bl 0xc2f780', address)[0])
    after = bytes(thumb.asm('bl 0x4b3e90', address)[0])
    if cp[position:position + len(before)] not in (before, after):
        raise ValueError('CP原生消息分发入口冲突')
    target_cp[position:position + len(after)] = after
    changes.append(dict(offset=position, bytes=len(after)))
    return {'appFw.so': bytes(target_ap), 'cpapp-b.bin': bytes(target_cp)}, dict(
        removed_modules=list(MODULES), AP_entry=ENTRY, AP_bytes=length,
        CP_entries=changes, factory_initializer=FACTORY_INIT,
        look_metadata_functions_retained=True, camera_io=False)
