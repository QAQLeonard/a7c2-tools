"""Offline plan for a bounded original Liro log-site identity observation.

No installer/device access. Reuses the existing successful STILL_INFO log call;
only its text and two argument-load instructions change. Native sends,pixels,
buffers,allocation,lifetime and scheduling stay outside this plan.
"""
import argparse,hashlib,json,struct
from pathlib import Path
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE
from unicorn import arm64_const as R

BASE=0xffffffc001000000
TEXT=0x431022
OLD=b'[CAM_MP]: [%d] %s: STILL INFO SEND OK!!!\0'
NEW=b'[PCID] F=%u P=%u N=%u\0'
LOADS=(0x203684,0x203688)


def plan(raw):
    if struct.unpack_from('<Q',raw)[0]!=BASE+0x58 or raw[8:12]!=b'ORIL':
        raise ValueError('Target Liro header differs')
    if raw[TEXT:TEXT+len(OLD)]!=OLD:raise ValueError('Original log site text differs')
    # Original ADRP x2,stage-name page; ADD x2,x2,#0xc. This is one existing
    # varargs logger call,not space for a new stub or a new code placement.
    at=LOADS[0];page_delta=((0x431000&~4095)-(at&~4095))>>12
    expected_adrp=0x90000002|((page_delta&3)<<29)|(((page_delta>>2)&0x7ffff)<<5)
    if struct.unpack_from('<2I',raw,at)!=(expected_adrp,0x91003042):
        raise ValueError('Original stage-name argument instructions differ')
    if struct.unpack_from('<I',raw,0x203678)[0]!=(0xb9400000|((0x98//4)<<10)|(21<<5)|1):
        raise ValueError('Original native frame-counter load differs')
    changes=[]
    for at,reg,off in ((LOADS[0],2,0x7bc),(LOADS[1],3,0x9c)):
        replacement=struct.pack('<I',0xb9400000|((off//4)<<10)|(21<<5)|reg)
        changes.append((at,raw[at:at+4],replacement))
    changes.append((TEXT,OLD,NEW+bytes(len(OLD)-len(NEW))))
    candidate=bytearray(raw)
    for at,old,new in changes:candidate[at:at+len(old)]=new
    inverse=bytearray(candidate)
    for at,old,new in changes:
        assert inverse[at:at+len(new)]==new
        inverse[at:at+len(old)]=old
    assert bytes(inverse)==raw and len(candidate)==len(raw)
    return bytes(candidate),changes


def verify(original,candidate):
    results=[]
    for raw,changed in ((original,False),(candidate,True)):
        u=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
        u.mem_map(BASE,(len(raw)+4095)&~4095);u.mem_write(BASE,raw)
        context=0x60000000;stack=0x61000000
        u.mem_map(context,4096);u.mem_map(stack,0x4000)
        u.reg_write(R.UC_ARM64_REG_X21,context)
        end=BASE+0x20b5a4;seen=[]
        def stop(cpu,at,n,_):
            if at==end:seen.append(at);cpu.emu_stop()
        u.hook_add(UC_HOOK_CODE,stop)
        cases=[]
        for frame,identity,index in ((0,0,0),(100,0x12345678,7),(0xffffffff,0xffffffff,0xffffffff)):
            end=BASE+0x20b5a4
            u.reg_write(R.UC_ARM64_REG_SP,stack+0x3000)
            for off,v in ((0x98,frame),(0x7bc,identity),(0x9c,index)):
                u.mem_write(context+off,struct.pack('<I',v))
            before=bytes(u.mem_read(context,4096));seen.clear()
            u.emu_start(BASE+0x203678,0xffffffffffffffff,count=30)
            assert seen==[end]
            args=[u.reg_read(getattr(R,f'UC_ARM64_REG_X{i}')) for i in range(4)]
            assert args[0]==BASE+TEXT and args[1]==frame
            if changed:assert args[2:]==[identity,index]
            else:assert args[2]==BASE+0x43100c
            # Original logger saves native varargs,then stops BEFORE its
            # imported kernel memset. Independently enter its post-clear slice
            # with a declared empty output buffer;no memset return is invented.
            seen.clear();end=BASE+0x2f67c
            u.emu_start(BASE+0x20b5a4,0xffffffffffffffff,count=100)
            assert seen==[end]
            logger_sp=u.reg_read(R.UC_ARM64_REG_SP)
            u.mem_write(logger_sp+0xdc,bytes(0x81))
            seen.clear();end=BASE+0x20b42c
            u.emu_start(BASE+0x20b5e4,0xffffffffffffffff,count=100000)
            assert seen==[end]
            length=u.reg_read(R.UC_ARM64_REG_W2)
            assert u.reg_read(R.UC_ARM64_REG_X0)==2 and length<=128
            line=bytes(u.mem_read(u.reg_read(R.UC_ARM64_REG_X1),length)).decode('ascii')
            if changed:assert line==f'[PCID] F={frame} P={identity} N={index}'
            assert bytes(u.mem_read(context,4096))==before
            cases.append(dict(frame=frame,identity=identity,index=index,formatted_line=line))
        results.append(dict(changed=changed,argument_cases=cases,logger_transport_executed=False,
                            original_varargs_and_formatter_executed=True,post_kernel_clear_slice_is_explicit=True,
                            context_unchanged=True))
    return results


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--liro',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();a.output.mkdir(exist_ok=False);raw=a.liro.read_bytes();candidate,changes=plan(raw)
    checks=verify(raw,candidate)
    (a.output/'NOT-INSTALLED-av-cam.bin').write_bytes(candidate)
    (a.output/'exact-inverse-av-cam.bin').write_bytes(raw)
    d=dict(schema='OFFLINE_LIRO_ORIGINAL_LOG_IDENTITY_OBSERVER/1',camera_IO=False,
        source_sha256=hashlib.sha256(raw).hexdigest(),candidate_sha256=hashlib.sha256(candidate).hexdigest(),
        windows=[dict(file_offset=hex(at),before=old.hex(),after=new.hex()) for at,old,new in changes],
        native_argument_checks=checks,inverse_exact=True,file_extent_unchanged=True,
        extra_native_calls_or_allocations=False,physical_logger_or_boot_verified=False,
        observation_fields=dict(F='native context+98 from CP Frame+208',
            P='native context+7bc from CP Frame+5bec',N='native context+9c from CP Frame+20c'),
        CP_RAW_handle_observation_or_installer_supplied=False,
        limits=['Existing logger availability and current loaded Liro image need physical qualification',
                'This is a diagnostic component,not pre-capture or a complete combined hardware candidate'])
    (a.output/'plan.private.json').write_text(json.dumps(d,indent=2)+'\n',encoding='utf-8')
    print('3 fixed windows,existing native log call,6 argument cases,exact inverse;not installed')


if __name__=='__main__':main()
