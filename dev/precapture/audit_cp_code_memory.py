"""Audit native cache-range argument preparation without executing cache MCRs.

All contexts/addresses/cache line widths here are explicit fixtures. No live
page table, cache state, SMP rendezvous or code execution is qualified.
"""
import argparse,json,struct
from pathlib import Path
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_WRITE
from unicorn import arm_const as R
from capstone import Cs,CS_ARCH_ARM,CS_MODE_ARM

BASE,CONTEXT,STACK,STOP=0x108000,0x33000000,0x33010000,0x35000000
def audit(cp,out):
    out.mkdir(exist_ok=False);raw=cp.read_bytes();rows=[]
    md=Cs(CS_ARCH_ARM,CS_MODE_ARM)
    # Original kernel range helpers, verified by their complete disassembly.
    functions={'instruction':(0x61c2cc,0x61c328,0x61c308),'data_clean':(0x61c6dc,0x61c7b8,0x61c728)}
    disassembly=[]
    for name,(entry,end,boundary) in functions.items():
        disassembly.append(name+' '+hex(entry))
        instructions=list(md.disasm(raw[entry-BASE:end-BASE],entry))
        assert sum(i.size for i in instructions)==end-entry
        assert any(i.address==boundary and i.mnemonic=='mcr' for i in instructions)
        disassembly.extend(hex(i.address)+' '+i.mnemonic+' '+i.op_str for i in instructions)
        for start,size,line in ((0x36002000,0,32),(0x36002003,1,32),(0x36002003,33,32),(0x36002000,65536,32),(0x36002003,65,64)):
            u=Uc(UC_ARCH_ARM,UC_MODE_ARM);u.ctl_set_cpu_model(R.UC_CPU_ARM_CORTEX_A9)
            u.mem_map(0x61c000,4096);u.mem_write(0x61c000,raw[0x61c000-BASE:0x61d000-BASE])
            for address in (CONTEXT,STACK,STOP):u.mem_map(address,4096)
            u.mem_write(CONTEXT+0x24,struct.pack('<II',line,line))
            observed=[]
            def code(cpu,address,length,unused):
                if address==STOP:return
                assert entry<=address<end,'Native helper left admitted range'
                if address==boundary:
                    regs=(R.UC_ARM_REG_R1,R.UC_ARM_REG_R2) if name=='instruction' else (R.UC_ARM_REG_R3,R.UC_ARM_REG_R4)
                    observed.append(tuple(cpu.reg_read(r) for r in regs));cpu.emu_stop()
            def memory(cpu,kind,address,length,value,unused):
                assert CONTEXT<=address<address+length<=CONTEXT+4096 or STACK<=address<address+length<=STACK+4096
                if CONTEXT<=address<CONTEXT+4096:assert kind!=UC_MEM_WRITE
            u.hook_add(UC_HOOK_CODE,code);u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,memory)
            for reg,value in ((R.UC_ARM_REG_R0,CONTEXT),(R.UC_ARM_REG_R1,start),(R.UC_ARM_REG_R2,size),(R.UC_ARM_REG_SP,STACK+0xf00),(R.UC_ARM_REG_LR,STOP)):
                u.reg_write(reg,value)
            u.emu_start(entry,STOP,count=10000)
            if size:
                expected=(start&~(line-1),((start&(line-1))+size+line-1)&~(line-1))
                assert observed==[expected] and u.reg_read(R.UC_ARM_REG_PC)==boundary
            else:assert not observed and u.reg_read(R.UC_ARM_REG_PC)==STOP
            rows.append(dict(helper=name,start=hex(start),bytes=size,synthetic_line_bytes=line,
                first_MCR_arguments=observed,cache_MCR_executed=False))
    permissions=[]
    for kind in (1,2):
        for flags in (12,15,14):
            u=Uc(UC_ARCH_ARM,UC_MODE_ARM);u.ctl_set_cpu_model(R.UC_CPU_ARM_CORTEX_A9)
            u.mem_map(0x61a000,4096);u.mem_write(0x61a000,raw[0x61a000-BASE:0x61b000-BASE]);u.mem_map(STOP,4096)
            descriptor=0x3600201f if kind==1 else 0x36010c12
            for reg,value in ((R.UC_ARM_REG_R1,descriptor),(R.UC_ARM_REG_R2,flags),(R.UC_ARM_REG_R3,kind),(R.UC_ARM_REG_LR,STOP)):
                u.reg_write(reg,value)
            u.emu_start(0x61ab60,STOP,count=1000)
            assert u.reg_read(R.UC_ARM_REG_PC)==STOP
            value=u.reg_read(R.UC_ARM_REG_R0)
            if kind==1:
                physical=value&0xfffff000;ap=((value>>4)&3)|((value>>7)&4);xn=bool(value&1)
                assert physical==descriptor&0xfffff000
            else:
                physical=value&0xfff00000;ap=((value>>10)&3)|((value>>13)&4);xn=bool(value&16)
                assert physical==descriptor&0xfff00000
            assert ap==(7 if flags&1 else 1) and xn==(not bool(flags&2))
            permissions.append(dict(kind='page' if kind==1 else 'section',flags=flags,AP=ap,XN=xn,
                physical_bits_preserved=True,descriptor_written_to_live_table=False))
    wrappers=[]
    for address in range(0x610000,0x61d000,4):
        word=struct.unpack_from('<I',raw,address-BASE)[0]
        if word>>24 not in (0xea,0xeb):continue
        displacement=(word&0xffffff)<<2
        if displacement&0x2000000:displacement-=0x4000000
        if address+8+displacement==0x614348:
            wrappers.append(hex(address));disassembly.append('dispatch call '+hex(address))
            disassembly.extend(hex(i.address)+' '+i.mnemonic+' '+i.op_str for i in md.disasm(raw[address-BASE-24:address-BASE+4],address-24))
    (out/'native-memory.private.txt').write_text('\n'.join(disassembly))
    result=dict(camera_IO=False,cases=rows,permission_conversions=permissions,kernel_dispatch_call_candidates=wrappers,
        helper_context_is_fixture=True,cache_operations_executed=False,SMP_dispatch_semantics_qualified=False,
        physical_page_permissions_observed=False,live_code_loading=False)
    (out/'report.private.json').write_text(json.dumps(result,indent=2));return result

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('cp','output'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();r=audit(a.cp,a.output);print(len(r['cases']),'native cache-range cases; stopped before every cache operation; no camera I/O')
