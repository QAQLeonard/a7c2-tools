"""Compare added MR-byte propagation across original native double buffers.

Both original commit/reader functions and their memcpy bodies execute. C2
metadata accompanies only observed full native copies; partial reader updates
retain the added bytes, as in the donor. No image completion or OS service is
made successful through an actor. This does not install controller hooks.
"""
import argparse
import itertools
import json
import struct
from pathlib import Path

from unicorn import UC_HOOK_CODE
from unicorn import arm_const as R
from support.build import compile_shared
from support.elf import image_loader, STACK, STOP
from audit_native_end_preclean import Native

STATE=0x45000000
LAYOUTS=(
    dict(control=(0x200b5a0,0x1868ae0,0x2013da8,0x7e8,0xfd0),
         work=(0x1869ab4,0x1868330,0x186bf24,0x3d4,0x7a8),
         commit=(0x8776be,0x87761a),reader=(0x8777b6,0x877784),memcpy=0x61e60c),
    dict(control=(0x1f0d460,0x173bb80,0x1f16030,0x7ec,0xfd8),
         work=(0x173cb88,0x173b330,0x173e42c,0x424,0x848),
         commit=(0x8da934,0x8da890),reader=(0x8daa86,0x8daa54),memcpy=0x6704b0))


def verify(zig,cp,donor,output):
    output.mkdir(exist_ok=False);root=Path(__file__).resolve().parent
    elf=output/'mr-buffers.elf'
    compile_shared(zig,'arm',elf,[root/'cp_native_mr_buffers.c'],optimization='-O2')
    u,symbols=image_loader(elf,'arm',('pc_mr_native_image_copy','pc_mr_native_images_clear','pc_mr_native_image_flag'))
    u.mem_map(STATE,4096)
    models=(Native(cp,output),Native(donor,output))
    addresses=[]
    for n,layout in zip(models,LAYOUTS):
        rows=[]
        for key in ('control','work'):
            first,committed,reader,stride,index=layout[key]
            for at,size in ((first,stride*3),(committed,index+0x20),(reader,stride)):n.map(at,size)
            rows.append([first+i*stride for i in range(3)]+[committed+i*stride for i in range(2)]+[reader])
        addresses.append(rows)
    observed=[]
    def copy_observer(cpu,at,size,unused):
        if at==LAYOUTS[0]['memcpy']:
            observed.append(tuple(cpu.reg_read(r) for r in (R.UC_ARM_REG_R0,R.UC_ARM_REG_R1,R.UC_ARM_REG_R2)))
    models[0].cpu.hook_add(UC_HOOK_CODE,copy_observer)
    def compiled(name,args):
        sp=STACK+0x3000
        for i in range(13):u.reg_write(getattr(R,'UC_ARM_REG_R'+str(i)),0xabc00000+i)
        for i,value in enumerate(args):
            if i<4:u.reg_write(getattr(R,'UC_ARM_REG_R'+str(i)),value)
            else:u.mem_write(sp+(i-4)*4,struct.pack('<I',value))
        u.reg_write(R.UC_ARM_REG_SP,sp);u.reg_write(R.UC_ARM_REG_LR,STOP)
        u.emu_start(symbols[name],STOP,count=1000)
        assert u.reg_read(R.UC_ARM_REG_PC)==STOP and u.reg_read(R.UC_ARM_REG_SP)==sp
        assert [u.reg_read(getattr(R,'UC_ARM_REG_R'+str(i))) for i in range(4,12)]==[0xabc00000+i for i in range(4,12)]
        return u.reg_read(R.UC_ARM_REG_R0)
    def donor_flags():
        return bytes(models[1].cpu.mem_read(at+offset,1)[0]
            for kind,offset in ((0,0x7ea),(1,0x40d)) for at in addresses[1][kind])
    def initialize(seed,active,dirty):
        flags=bytes((seed+i*17)&255 for i in range(12))
        u.mem_write(STATE,flags+b'\xa5\x5a')
        for model,(n,layout) in enumerate(zip(models,LAYOUTS)):
            for kind,key in enumerate(('control','work')):
                stride=layout[key][3]
                for index,at in enumerate(addresses[model][kind]):
                    n.cpu.mem_write(at,bytes([0x30+index])*stride)
                    if model==1:n.cpu.mem_write(at+(0x7ea if kind==0 else 0x40d),bytes([flags[kind*6+index]]))
                committed,meta=layout[key][1],layout[key][4]
                n.cpu.mem_write(committed+meta,bytes([active,dirty,0,0]))
        assert bytes(u.mem_read(STATE,12))==donor_flags()
    trajectories=copies=transitions=partial=0
    for kind,slot,active,dirty,seed in itertools.product((0,1),range(3),(0,1),(0,1,15,128,143),(0,1,255)):
        initialize(seed,active,dirty)
        for phase in ('commit','reader'):
            observed.clear()
            for model,(n,layout) in enumerate(zip(models,LAYOUTS)):
                args=((0,addresses[model][kind][slot]),) if phase=='commit' else ()
                n.run(layout[phase][kind],regs=args)
            for destination,source,size in observed:
                assert compiled('pc_mr_native_image_copy',(STATE,kind,destination,source,size))==0
                copies+=1
            actual=bytes(u.mem_read(STATE,12));expected=donor_flags()
            if actual!=expected:
                fault=dict(kind=kind,slot=slot,active=active,dirty=dirty,seed=seed,phase=phase,
                           copies=observed,actual=actual.hex(),donor=expected.hex())
                (output/'failure.private.json').write_text(json.dumps(fault,indent=2));raise AssertionError(fault)
            assert bytes(u.mem_read(STATE+12,2))==b'\xa5\x5a'
            transitions+=1
            if phase=='reader' and kind==0 and dirty&15==1:partial+=1
        # Original clear suffixes reset the input MR flags only in the
        # specific producer images, preserving committed and reader images.
        models[1].run(0x930f90,0x930f9e,((4,addresses[1][0][slot]),(9,addresses[1][1][slot])))
        models[0].run(0x8ba614,0x8ba61a,((10,addresses[0][0][slot]),))
        assert compiled('pc_mr_native_images_clear',(STATE,addresses[0][0][slot],addresses[0][1][slot]))==0
        assert bytes(u.mem_read(STATE,12))==donor_flags()
        trajectories+=1
    # Reject unknown images before any mutation; a partial copy is not a
    # license to propagate the MR flag. No guessed ready flag is supplied.
    before=bytes(u.mem_read(STATE,14));negative=0
    for args in ((STATE,2,0,0,0),(STATE,0,0,addresses[0][0][0],0x7e8),
                 (STATE,1,addresses[0][1][5],0,0x3d4)):
        assert compiled('pc_mr_native_image_copy',args)==0xffffffea
        assert bytes(u.mem_read(STATE,14))==before;negative+=1
    assert compiled('pc_mr_native_image_copy',(STATE,0,addresses[0][0][5],addresses[0][0][0],1))==0
    assert bytes(u.mem_read(STATE,14))==before;negative+=1
    report=dict(camera_IO=False,installed=False,original_double_buffer_trajectories=trajectories,
        original_commit_reader_transition_pairs=transitions,C2_full_memcpy_companion_calls=copies,
        native_partial_control_updates_preserve_MR_cases=partial,
        original_clear_suffix_pairs=trajectories,unknown_or_partial_copy_controls=negative,
        original_memcpy_bodies_and_native_getters_executed=True,native_success_actors=False,
        native_copy_sites_hooked=False,linked_into_controller=False,complete_precapture=False)
    (output/'report.private.json').write_text(json.dumps(report,indent=2));return report


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('zig','cp','donor','output'):p.add_argument('--'+name,type=Path,required=True)
    args=p.parse_args();print(json.dumps(verify(args.zig,args.cp,args.donor,args.output),indent=2))
