"""Original MPR dispatcher maps100c to Finished and100d to Countdown.

Uses actual ELF relocations and native slot loads. Stops before the native
instrumentation/helper and original callback. Explicit post-helper slices do
not supply a successful helper return. Payload's object tag is not the source.
"""
import argparse,hashlib,json,struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE
from unicorn import arm64_const as R

RAM,STACK,STOP=0x20000000,0x30000000,0x40000000
FINISH,COUNTDOWN=RAM+0x1000,RAM+0x1100


def audit(path):
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);raw=path.read_bytes()
    with path.open('rb') as f:
        e=ELFFile(f);symbols=list(e.get_section_by_name('.dynsym').iter_symbols());sy={s.name:s for s in symbols}
        assert sy['_ZN3mpr14SendIssueEventENS_5EVTIDEm']['st_value']==0xb4f88
        for s in e.iter_segments():
            if s['p_type']!='PT_LOAD':continue
            lo=s['p_vaddr']&~4095;hi=(s['p_vaddr']+s['p_memsz']+4095)&~4095
            u.mem_map(lo,hi-lo);u.mem_write(s['p_vaddr'],s.data())
        for sec in e.iter_sections():
            if sec['sh_type']!='SHT_RELA':continue
            for r in sec.iter_relocations():
                kind=r['r_info_type'];s=symbols[r['r_info_sym']]
                if kind==1027:value=r['r_addend']
                elif kind in (257,1025,1026) and s['st_shndx']!='SHN_UNDEF':value=s['st_value']+r['r_addend']
                else:continue
                u.mem_write(r['r_offset'],struct.pack('<Q',value))
        for name,target in (('_ZN3mpr28gp_evtStillWriteFinishedFuncE',FINISH),
                            ('_ZN3mpr29gp_evtStillWriteCountdownFuncE',COUNTDOWN)):
            u.mem_write(sy[name]['st_value'],struct.pack('<Q',target))
    for at,n in ((RAM,0x2000),(STACK,0x4000),(STOP,4096)):u.mem_map(at,n)
    # The synthetic callback slots above lie in the original loaded image;
    # only callback function addresses and payload/stack use explicit fixtures.
    boundaries=set()
    def stop(cpu,at,size,_):
        if at in boundaries:cpu.emu_stop()
    u.hook_add(UC_HOOK_CODE,stop)
    cases=[]
    for event,continuation,slot,target in ((0x100c,0xb5338,'Finished',FINISH),
                                           (0x100d,0xb5370,'Countdown',COUNTDOWN)):
        body=struct.pack('<I',0x100d)+bytes(84);u.mem_write(RAM,body)
        for r,v in ((R.UC_ARM64_REG_W0,event),(R.UC_ARM64_REG_X1,RAM),
                    (R.UC_ARM64_REG_SP,STACK+0x3000),(R.UC_ARM64_REG_LR,STOP)):u.reg_write(r,v)
        boundaries.clear();boundaries.add(0xb4564)
        u.emu_start(0xb4f88,0xffffffffffffffff,count=2000)
        assert u.reg_read(R.UC_ARM64_REG_PC)==0xb4564
        assert u.reg_read(R.UC_ARM64_REG_X0)==RAM and u.reg_read(R.UC_ARM64_REG_W1)==88
        boundaries.clear();boundaries.add(target)
        u.emu_start(continuation,0xffffffffffffffff,count=100)
        assert u.reg_read(R.UC_ARM64_REG_PC)==target and u.reg_read(R.UC_ARM64_REG_X0)==RAM
        assert bytes(u.mem_read(RAM,88))==body
        cases.append(dict(dispatch_event=event,selected_native_slot=slot,payload_object_tag=0x100d,
                          helper_or_original_callback_executed=False))
    return dict(schema='OFFLINE_ORIGINAL_MPR_FINISHED_SLOT_DISPATCH/1',camera_IO=False,
        source_sha256=hashlib.sha256(raw).hexdigest(),cases=cases,
        dispatch_event_is_not_payload_object_tag=True,physical_finished_event_observed=False)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('mpr','output'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();d=audit(a.mpr)
    with a.output.open('x',encoding='utf-8') as f:json.dump(d,f,indent=2)
    print('Original100c Finished /100d Countdown slot routing;payload tag alone is insufficient')


if __name__=='__main__':main()
