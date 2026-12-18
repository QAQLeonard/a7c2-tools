"""Shared startup ownership, original caller ABI and known-loader upgrades."""
import struct
import pytest
import boot_sound
import targeted_sound as sound
from test_targeted_sound import ap_fixture,cp_fixture


def test_existing_nine_kind_loader_only_needs_shared_buffer_upgrade():
    original=ap_fixture()
    previous=boot_sound.patch(original,[r for r in sound.windows(original) if r[0] not in sound.SHARE_UPGRADE_OFFSETS])
    assert boot_sound.installed(previous)
    fixed,edits=sound.program_plan(previous,cp_fixture(),'both')
    assert {at for at,_,_ in edits}==sound.SHARE_UPGRADE_OFFSETS
    assert edits[-1][0]==sound.SHARE_ALLOC_CALL
    assert boot_sound.restore_plan(fixed['appFw.so'])[0]==original
    inverse=[(0,at,after,before) for at,before,after in edits]
    ordered=sorted(inverse,key=boot_sound.restore_priority)
    assert ordered[0][1]==sound.SHARE_ALLOC_CALL


@pytest.mark.parametrize('previous,current,expected',[
    ([],b'mechanical',None),
    ([(b'mechanical',0x8401)],b'mechanical',0x8401),
    ([(b'mechanical',0x8401)],b'electronic',None),
    ([(b'mechanical',0)],b'mechanical',None),
    ([(b'mechanical',0xffffffff)],b'mechanical',None),
    ([(b'other',0x8401),(b'mechanical',0x8402)],b'mechanical',0x8402),
])
def test_native_helper_preserves_caller_and_only_shares_earlier_loaded_file(previous,current,expected,current_index=19):
    from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE
    from unicorn.arm64_const import UC_ARM64_REG_SP,UC_ARM64_REG_X0,UC_ARM64_REG_X1,UC_ARM64_REG_X19,UC_ARM64_REG_X22,UC_ARM64_REG_X29,UC_ARM64_REG_X30,UC_ARM64_REG_PC
    cpu=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    for at,size in ((sound.SHARE_OPEN_HELPER&~4095,4096),(sound.SHARE_HELPER&~4095,4096),(0x2885000,4096),(0x34d3000,4096),(0x10000000,0x20000)):
        cpu.mem_map(at,size)
    cpu.mem_write(sound.SHARE_OPEN_HELPER,sound.SHARE_OPEN_AFTER)
    cpu.mem_write(sound.SHARE_HELPER,sound.SHARE_AFTER)
    table,frame,request,response=0x10000000,0x10008000,0x10010000,0x10010100
    for index,(name,handle) in enumerate(previous):
        cpu.mem_write(table+176*index+40,struct.pack('<I',handle))
        cpu.mem_write(table+176*index+44,name+b'\0')
    cpu.mem_write(frame+0x1dc,current+b'\0');cpu.mem_write(request,struct.pack('<III',0x70817,1,0))
    cpu.reg_write(UC_ARM64_REG_SP,frame+0x1000);cpu.reg_write(UC_ARM64_REG_X29,frame)
    cpu.reg_write(UC_ARM64_REG_X0,request);cpu.reg_write(UC_ARM64_REG_X1,response)
    cpu.reg_write(UC_ARM64_REG_X22,current_index);cpu.reg_write(UC_ARM64_REG_X19,0x12345678)
    cpu.reg_write(UC_ARM64_REG_X30,0x12345000);selected=[]
    def hook(uc,at,size,_):
        if at==0x2885488:
            uc.reg_write(UC_ARM64_REG_X0,table);uc.reg_write(UC_ARM64_REG_PC,uc.reg_read(UC_ARM64_REG_X30))
        elif at==0x34d3628:
            selected.append(at)
            assert uc.reg_read(UC_ARM64_REG_X0)==request and uc.reg_read(UC_ARM64_REG_X1)==response
            assert struct.unpack('<III',uc.mem_read(request,12))==(0x70817,1,expected)
            # dmm_alloc_share writes status=0 at [resp+0x18] and returns to SHARE_OPEN_HELPER.
            uc.mem_write(response+0x18,struct.pack('<I',0))
            uc.reg_write(UC_ARM64_REG_PC,uc.reg_read(UC_ARM64_REG_X30))
        elif at in (0x34d35e8,0x34d35a8):selected.append(at);uc.emu_stop()
    cpu.hook_add(UC_HOOK_CODE,hook);cpu.emu_start(sound.SHARE_HELPER,0,count=10000)
    assert selected==([0x34d35e8] if expected is None else [0x34d3628,0x34d35a8])
    assert cpu.reg_read(UC_ARM64_REG_SP)==frame+0x1000
    assert cpu.reg_read(UC_ARM64_REG_X30)==0x12345000
    assert cpu.reg_read(UC_ARM64_REG_X19)==0x12345678 and cpu.reg_read(UC_ARM64_REG_X22)==current_index
    assert cpu.reg_read(UC_ARM64_REG_X0)==request and cpu.reg_read(UC_ARM64_REG_X1)==response
    assert struct.unpack('<III',cpu.mem_read(request,12))==(0x70817,1,expected or 0)


def test_share_open_helper_aborts_before_dmm_open_on_share_error():
    from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE
    from unicorn.arm64_const import UC_ARM64_REG_SP,UC_ARM64_REG_X0,UC_ARM64_REG_X1,UC_ARM64_REG_X19,UC_ARM64_REG_X22,UC_ARM64_REG_X29,UC_ARM64_REG_X30,UC_ARM64_REG_PC
    cpu=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    for at,size in ((sound.SHARE_OPEN_HELPER&~4095,4096),(sound.SHARE_HELPER&~4095,4096),(0x2885000,4096),(0x34d3000,4096),(0x10000000,0x20000),(0x12345000,4096)):
        cpu.mem_map(at,size)
    cpu.mem_write(sound.SHARE_OPEN_HELPER,sound.SHARE_OPEN_AFTER)
    cpu.mem_write(sound.SHARE_HELPER,sound.SHARE_AFTER)
    table,frame,request,response=0x10000000,0x10008000,0x10010000,0x10010100
    cpu.mem_write(table+40,struct.pack('<I',0x8401));cpu.mem_write(table+44,b'mechanical\0')
    cpu.mem_write(frame+0x1dc,b'mechanical\0');cpu.mem_write(request,struct.pack('<III',0x70817,1,0))
    cpu.reg_write(UC_ARM64_REG_SP,frame+0x1000);cpu.reg_write(UC_ARM64_REG_X29,frame)
    cpu.reg_write(UC_ARM64_REG_X0,request);cpu.reg_write(UC_ARM64_REG_X1,response)
    cpu.reg_write(UC_ARM64_REG_X22,19);cpu.reg_write(UC_ARM64_REG_X19,0x12345678)
    cpu.reg_write(UC_ARM64_REG_X30,0x12345000);selected=[]
    def hook(uc,at,size,_):
        if at==0x2885488:
            uc.reg_write(UC_ARM64_REG_X0,table);uc.reg_write(UC_ARM64_REG_PC,uc.reg_read(UC_ARM64_REG_X30))
        elif at==0x34d3628:
            selected.append(at)
            uc.mem_write(response+0x18,struct.pack('<I',0x10001))
            uc.reg_write(UC_ARM64_REG_PC,uc.reg_read(UC_ARM64_REG_X30))
        elif at in (0x34d35e8,0x34d35a8,0x12345000):selected.append(at);uc.emu_stop()
    cpu.hook_add(UC_HOOK_CODE,hook);cpu.emu_start(sound.SHARE_HELPER,0,count=10000)
    assert selected==[0x34d3628,0x12345000]
    assert cpu.reg_read(UC_ARM64_REG_SP)==frame+0x1000
    assert cpu.reg_read(UC_ARM64_REG_X19)==0x12345678 and cpu.reg_read(UC_ARM64_REG_X22)==19
    assert cpu.reg_read(UC_ARM64_REG_X0)==request and cpu.reg_read(UC_ARM64_REG_X1)==response
    assert struct.unpack('<I',cpu.mem_read(response+0x18,4))[0]==0x10001


def test_electronic_gets_its_own_buffer_even_with_identical_mechanical_file():
    test_native_helper_preserves_caller_and_only_shares_earlier_loaded_file(
        [(b'same.bin',0x8401),(b'same.bin',0x8401)],b'same.bin',None,current_index=2)


def test_previous_cross_group_shared_helper_upgrades_and_restores():
    original=ap_fixture();previous=bytearray(boot_sound.patch(original,sound.windows(original)))
    previous[sound.SHARE_OPEN_HELPER:sound.SHARE_OPEN_HELPER+len(sound.SHARE_OPEN_BEFORE)]=sound.SHARE_OPEN_BEFORE
    previous[sound.SHARE_HELPER:sound.SHARE_HELPER+len(sound.SHARE_PREVIOUS)]=sound.SHARE_PREVIOUS
    assert boot_sound.installed(bytes(previous))
    result,edits=sound.program_plan(bytes(previous),cp_fixture(),'both')
    offsets=[at for at,_,_ in edits]
    assert offsets==[sound.SHARE_OPEN_HELPER,sound.SHARE_HELPER,sound.SHARE_HELPER+64]
    assert result['appFw.so'][sound.SHARE_OPEN_HELPER:sound.SHARE_OPEN_HELPER+36]==sound.SHARE_OPEN_AFTER
    assert result['appFw.so'][sound.SHARE_HELPER:sound.SHARE_HELPER+116]==sound.SHARE_AFTER
    assert boot_sound.restore_plan(bytes(previous))[0]==original
    assert boot_sound.restore_plan(result['appFw.so'])[0]==original


def test_v2_share_only_helper_upgrades_atomically_to_v3_and_restores():
    original=ap_fixture();v2=bytearray(boot_sound.patch(original,sound.windows(original)))
    v2[sound.SHARE_OPEN_HELPER:sound.SHARE_OPEN_HELPER+len(sound.SHARE_OPEN_BEFORE)]=sound.SHARE_OPEN_BEFORE
    v2[sound.SHARE_HELPER:sound.SHARE_HELPER+len(sound.SHARE_V2)]=sound.SHARE_V2
    assert boot_sound.installed(bytes(v2))
    result,edits=sound.program_plan(bytes(v2),cp_fixture(),'both')
    offsets=[at for at,_,_ in edits]
    # Chunk 1 of SHARE_HELPER is identical between v2 and v3; SHARE_OPEN_HELPER lands before Chunk 2.
    assert offsets==[sound.SHARE_OPEN_HELPER,sound.SHARE_HELPER+64]
    assert result['appFw.so'][sound.SHARE_OPEN_HELPER:sound.SHARE_OPEN_HELPER+36]==sound.SHARE_OPEN_AFTER
    assert result['appFw.so'][sound.SHARE_HELPER:sound.SHARE_HELPER+116]==sound.SHARE_AFTER
    assert boot_sound.restore_plan(bytes(v2))[0]==original
    assert boot_sound.restore_plan(result['appFw.so'])[0]==original


def test_restore_priority_disarms_boot_and_all_sound_and_cp_hooks_before_helpers():
    from looktool import direct
    ap_rows=[
        (0,boot_sound.SLICE_HELPER,b'\0'*56,b'\1'*56),
        (0,sound.SHARE_OPEN_HELPER,b'\0'*36,b'\1'*36),
        (0,sound.SHARE_HELPER,b'\0'*64,b'\1'*64),
        (0,sound.SHARE_ALLOC_CALL,b'\0'*4,b'\1'*4),
        (0,boot_sound.SLICE_CALL,b'\0'*4,b'\1'*4),
        (0,boot_sound.BOOT,b'\0'*16,b'\1'*16),
    ]
    ordered_ap=[at for _,at,_,_ in sorted(ap_rows,key=boot_sound.restore_priority)]
    assert ordered_ap[0]==boot_sound.BOOT
    assert set(ordered_ap[1:3])=={sound.SHARE_ALLOC_CALL,boot_sound.SLICE_CALL}
    assert ordered_ap.index(boot_sound.SLICE_CALL)<ordered_ap.index(boot_sound.SLICE_HELPER)
    assert ordered_ap.index(sound.SHARE_ALLOC_CALL)<ordered_ap.index(sound.SHARE_OPEN_HELPER)
    assert ordered_ap.index(sound.SHARE_ALLOC_CALL)<ordered_ap.index(sound.SHARE_HELPER)

    mixed_rows=ap_rows+[
        (1,0x1354bc,b'\0'*14,b'\1'*14),
        (1,0x13550c,b'\0'*2,b'\1'*2),
        (1,0x13554c,b'\0'*2,b'\1'*2),
        (1,0x324d3a,b'\0'*108,b'\1'*108),
        (1,0x324e62,b'\0'*144,b'\1'*144),
        (1,0x682ac8,b'\0'*4,b'\1'*4),
    ]
    ordered=[(c,a) for c,a,_,_ in sorted(mixed_rows,key=direct.restore_priority)]
    assert ordered[0]==(0,boot_sound.BOOT)
    assert ordered.index((0,boot_sound.SLICE_CALL))<ordered.index((0,boot_sound.SLICE_HELPER))
    assert ordered.index((1,0x13550c))<ordered.index((1,0x1354bc))
    assert ordered.index((1,0x13554c))<ordered.index((1,0x1354bc))
    assert ordered.index((1,0x682ac8))<ordered.index((1,0x324d3a))
    assert ordered.index((1,0x682ac8))<ordered.index((1,0x324e62))
