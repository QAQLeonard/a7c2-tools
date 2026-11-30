"""Decode and execute the native stage6 phase routers, stopping at operations.

No phase completion, DSP return, ISP pixel processing or service success is
invented. The holder and its phase byte are explicit research inputs.
"""
import argparse,json,struct
from pathlib import Path
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB,CS_OP_IMM
from unicorn import arm_const as R
from support.capture_native import NativeCapture,BASE,OWNER,STACK,STOP

ROUTERS={1:(0x481c74,4,0x481c7c),2:(0x481c98,8,0x481ca0),
         3:(0x481cd0,6,0x481cd8),4:(0x481d00,10,0x481d08),
         5:(0x481d44,14,0x481d4c),6:(0x481d9c,10,0x481da4),
         7:(0x481de0,14,0x481de8),8:(0x481e38,5,0x481e40)}


def audit(path,out):
    out.mkdir(exist_ok=False);raw=path.read_bytes();md=Cs(CS_ARCH_ARM,CS_MODE_THUMB);md.detail=True
    n=NativeCapture(raw,cpu_model=R.UC_CPU_ARM_CORTEX_A15);u=n.u
    variants=[];leaves=set();executions=[]
    for variant,(entry,count,tbb)in ROUTERS.items():
        table=tbb+4;steps=[]
        for phase in range(count):
            branch=table+2*raw[table-BASE+phase]
            ins=next(md.disasm(raw[branch-BASE:branch-BASE+4],branch))
            assert ins.mnemonic=='b.w'and ins.operands[0].type==CS_OP_IMM
            target=ins.operands[0].imm;leaves.add(target)
            u.mem_write(OWNER+0x27,bytes([phase]))
            got=n.run(entry-BASE,(target-BASE,),((R.UC_ARM_REG_R0,OWNER),
                (R.UC_ARM_REG_SP,STACK+0x8000),(R.UC_ARM_REG_LR,STOP|1)))
            assert got['address']==target and got['args'][0]==OWNER
            steps.append(dict(phase=phase,branch=hex(branch),operation=hex(target)))
            executions.append(dict(variant=variant,phase=phase,boundary=hex(target),operation_executed=False))
        # Original out-of-range phase returns5; it cannot become an operation.
        u.mem_write(OWNER+0x27,bytes([count]))
        got=n.run(entry-BASE,(),((R.UC_ARM_REG_R0,OWNER),(R.UC_ARM_REG_SP,STACK+0x8000),(R.UC_ARM_REG_LR,STOP|1)))
        assert got['address']==STOP and u.reg_read(R.UC_ARM_REG_R0)==5
        variants.append(dict(variant=variant,router=hex(entry),phase_steps=steps,out_of_range_result=5))
    rows=[]
    for target in sorted(leaves):
        rows.append('OPERATION '+hex(target))
        for ins in md.disasm(raw[target-BASE:target-BASE+0x1c0],target):
            rows.append(f'{ins.address:08x} {ins.mnemonic:8} {ins.op_str}')
    (out/'native-operation-inputs.txt').write_text('\n'.join(rows),encoding='utf-8')
    stage_table=[]
    for i in range(21):
        owner,kind,callback,descriptors,limit,task=struct.unpack_from('<6I',raw,0x110eca4-BASE+24*i)
        stage_table.append(dict(index=i,owner=hex(owner),native_kind=kind,selector=hex(callback),
            descriptors=hex(descriptors),limit=limit,task=hex(task)))
    result=dict(schema='ORIGINAL_ISP_STAGE6_PHASE_ORDER/1',camera_IO=False,
        stage_table=stage_table,variants=variants,executed_router_cases=len(executions)+len(ROUTERS),
        original_branch_and_phase_read_executed=True,input_holder_offset=hex(0x27),
        input_Frame_pointer_offset=0,variant_selected_by_original_Frame_descriptor_at=hex(0x5a9c),
        variant_selection_configuration_services_not_executed=True,operation_calls_not_executed=True,
        complete_ISP_input_semantics_recovered=False,complete_native_precapture=False)
    (out/'report.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    return dict(router_cases=result['executed_router_cases'],variants=len(variants),ISP_pixels_processed=False)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--cp',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();print(json.dumps(audit(a.cp,a.output)))
