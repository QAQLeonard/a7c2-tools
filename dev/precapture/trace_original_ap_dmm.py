"""Inspect and execute original AP kernel DMM initialization boundaries."""
import argparse,json
from pathlib import Path
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_LITTLE_ENDIAN
from support.native_mpr_runtime import MPRRuntime,RAM


def trace(mpr,libraries,libc,out,config=None):
    out.mkdir(exist_ok=False);r=MPRRuntime(mpr,libraries,libc,out);md=Cs(CS_ARCH_ARM64,CS_MODE_LITTLE_ENDIAN)
    lines=[]
    for name in('dmm_config_GetConfigData','dmm_module_GetConfigData','dmm_unit_tbl_Init','dmm_ext_tbl_Init','dmm_unit_ctrl_Init'):
        if name not in r.kernel_symbols:continue
        a=r.kernel_symbols[name];lines.append('FUNCTION '+name+' '+hex(a))
        for i in md.disasm(bytes(r.u.mem_read(a,0x180)),a):
            lines.append(f'{i.address:08x} {i.mnemonic:8} {i.op_str}')
            if i.mnemonic=='ret':break
    (out/'relocated-bootstrap.txt').write_text('\n'.join(lines),encoding='utf-8')
    steps=[];calls=[('dmm_config_Init',())]
    if config is not None:
        data=config.read_bytes();r.u.mem_write(RAM+0x40000,data)
        # Explicit already-loaded configuration source, matching original
        # dmm_module_GetConfigData's offset/data members. Native parser runs.
        getter=r.kernel_symbols['dmm_module_GetConfigData'];source=r.word(getter+0x110,8)
        r.kernel_config_source=source
        r.put(source+8,0,8);r.put(source+0x10,RAM+0x40000,8)
        r.u.mem_map(0x60000000,0x400000)
        calls.append(('dmm_ctrl_Init',(0,0x60000000)))
    else:calls.append(('dmm_config_GetConfigData',()))
    for name,args in calls:
        try:result=r.call(r.kernel_symbols[name],*args,budget=4000000);steps.append(dict(name=name,result=hex(result)))
        except Exception as error:r.save_boundary(error,dict(stage='original_AP_DMM',name=name));raise
    if config is not None:
        output=RAM+0x60000;r.put(output,0xffffffff)
        name='dmm_unit_ctrl_Alloc'
        try:
            result=r.call(r.kernel_symbols[name],0x69e,1,output,budget=4000000)
            steps.append(dict(name=name,unit_type=hex(0x69e),result=hex(result),native_handle=hex(r.word(output))))
        except Exception as error:r.save_boundary(error,dict(stage='original_AP_DMM',name=name));raise
    (out/'report.json').write_text(json.dumps(dict(steps=steps,AP_DMM_allocation_complete=False),indent=2),encoding='utf-8')
    print(json.dumps(steps))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in('mpr','libraries','libc','output'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--config',type=Path)
    a=p.parse_args();trace(a.mpr,a.libraries,a.libc,a.output,a.config)
