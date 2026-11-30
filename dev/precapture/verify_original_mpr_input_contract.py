"""Execute the original MPR input validator, not an image/writer substitute.

Only diagnostic logging is an actor; its return never determines validation.
Internal ELF relocations are applied, all other service entries stay boundaries.
No firmware verification digest is calculated. No device or user VM I/O.
"""
import argparse,json,struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE
from unicorn import arm64_const as R

RAM,STACK,STOP=0x30000000,0x31000000,0x32000000
INPUT,PARAM,IMAGE=RAM,RAM+0x1000,RAM+0x4000


def verify(path,out):
    out.mkdir(exist_ok=False)
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    with path.open('rb')as f:
        elf=ELFFile(f);syms=list(elf.get_section_by_name('.dynsym').iter_symbols())
        for seg in elf.iter_segments():
            if seg['p_type']!='PT_LOAD':continue
            lo=seg['p_vaddr']&~4095;hi=(seg['p_vaddr']+seg['p_memsz']+4095)&~4095
            u.mem_map(lo,hi-lo);u.mem_write(seg['p_vaddr'],seg.data())
        for sec in elf.iter_sections():
            if sec['sh_type']!='SHT_RELA':continue
            for rel in sec.iter_relocations():
                kind=rel['r_info_type'];s=syms[rel['r_info_sym']]
                if kind==1027:value=rel['r_addend']
                elif kind in(257,1025)and s['st_shndx']!='SHN_UNDEF':value=s['st_value']+rel['r_addend']
                else:continue
                u.mem_write(rel['r_offset'],struct.pack('<Q',value))
        name='_ZN3mpr11stillrecord12_check_errorEPNS_18recordStillParam_tERKNS_18recordStillInParamE'
        assert next(s['st_value']for s in syms if s.name==name)==0xe3938
    for at,n in ((RAM,0x10000),(STACK,0x10000),(STOP,4096)):u.mem_map(at,n)
    logs=[]
    def code(cpu,at,size,_):
        if at==STOP:cpu.emu_stop()
        elif at==0xdf8d4:
            p=cpu.reg_read(R.UC_ARM64_REG_X0);n=cpu.reg_read(R.UC_ARM64_REG_W1)
            logs.append(bytes(cpu.mem_read(p,n)).hex())
            # Diagnostic actor only. _check_error's result remains original w19.
            cpu.reg_write(R.UC_ARM64_REG_PC,cpu.reg_read(R.UC_ARM64_REG_LR))
    u.hook_add(UC_HOOK_CODE,code)
    def put(at,v):u.mem_write(at,struct.pack('<I',v&0xffffffff))
    def ptr(at,v):u.mem_write(at,struct.pack('<Q',v))
    def call(param=PARAM):
        u.reg_write(R.UC_ARM64_REG_X0,param);u.reg_write(R.UC_ARM64_REG_X1,INPUT)
        u.reg_write(R.UC_ARM64_REG_SP,STACK+0x8000);u.reg_write(R.UC_ARM64_REG_LR,STOP)
        u.emu_start(0xe3938,STOP,count=30000)
        assert u.reg_read(R.UC_ARM64_REG_PC)==STOP
        return struct.unpack('<i',struct.pack('<I',u.reg_read(R.UC_ARM64_REG_W0)))[0]
    cases=[]
    for kind in(1,2,4):
        data_fields=(0x120,0x128,0x12c)if kind==2 else(0xa0,0xa8,0xac)
        fields=(0x90,0x98,0x9c,*data_fields)
        errors=(-5,-5,-5,-7,-7,-7)if kind==2 else((-2,-2,-2,-3,-3,-3)if kind==1 else(-9,-9,-9,-10,-10,-10))
        p_off={1:8,2:0x18,4:0x28}[kind]
        for selected in(0,1):
            def reset():
                u.mem_write(RAM,bytes(0x10000));put(PARAM+0xc,0)
                for index in(0,1):put(PARAM+0x20c+index*0x588,-1)
                put(PARAM+0x1f4+selected*0x588,kind)
                put(PARAM+0x20c+selected*0x588,selected)
                ptr(INPUT+p_off+selected*8,IMAGE)
                for offset in fields:put(IMAGE+offset,0x100+offset)
            reset();assert call()==0
            cases.append(dict(format=kind,slot=selected,case='valid_descriptors',result=0))
            for offset,expected in zip(fields,errors):
                reset();put(IMAGE+offset,0);got=call();assert got==expected,(kind,selected,offset,got)
                cases.append(dict(format=kind,slot=selected,case='missing_field',offset=hex(offset),result=got))
            reset();ptr(INPUT+p_off+selected*8,0);expected={1:-21,2:-22,4:-23}[kind]
            got=call();assert got==expected
            cases.append(dict(format=kind,slot=selected,case='missing_image_pointer',result=got))
    u.mem_write(PARAM,bytes(0x2000));put(PARAM+0x20c,-1);put(PARAM+0x794,-1)
    assert call()==0;cases.append(dict(case='both_formats_unselected',result=0))
    put(PARAM+0x20c,0);put(PARAM+0x1f4,3)
    assert call()==-14;cases.append(dict(case='unsupported_format',result=-14))
    put(PARAM+0xc,3);assert call()==0
    cases.append(dict(case='native_state3_bypasses_image_check',result=0))
    assert call(0)==-1;cases.append(dict(case='missing_registered_parameter',result=-1))
    # A zero area key causes no release; an already-seen key is not released
    # twice. A new key stops BEFORE the original DMM release service.
    area,seen=RAM+0x6000,RAM+0x6100;free_cases=[]
    for key,initial in((0,()),(0x1234,(0x1234,)),(0x5678,(0x1234,))):
        u.mem_write(area,bytes(0x100));u.mem_write(seen,bytes(0x100));put(area,key)
        for j,v in enumerate(initial):put(seen+j*4,v)
        for reg,v in((R.UC_ARM64_REG_X0,seen),(R.UC_ARM64_REG_W1,len(initial)),(R.UC_ARM64_REG_X2,area),
                      (R.UC_ARM64_REG_SP,STACK+0x8000),(R.UC_ARM64_REG_LR,STOP)):u.reg_write(reg,v)
        u.ctl_exits_enabled(True);u.ctl_set_exits([STOP,0x2b24f0])
        try:u.emu_start(0xe3bb4,0xffffffffffffffff,count=30000)
        finally:u.ctl_exits_enabled(False)
        at=u.reg_read(R.UC_ARM64_REG_PC)
        assert at==(0x2b24f0 if key and key not in initial else STOP)
        free_cases.append(dict(key=key,previous=list(initial),boundary=hex(at),new_release_entered=at==0x2b24f0,
                               release_executed=False))
    report=dict(schema='ORIGINAL_MPR_INPUT_CONTRACT/1',camera_IO=False,validator_cases=cases,
        original_validator_executed=True,diagnostic_logger_is_actor=True,area_deduplication_cases=free_cases,
        descriptor_acceptance_is_not_valid_pixels=True,ISP_or_writer_executed=False,
        complete_native_precapture=False)
    (out/'report.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    return dict(input_cases=len(cases),release_cases=len(free_cases),complete_native_precapture=False)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--mpr',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();print(json.dumps(verify(a.mpr,a.output)))
