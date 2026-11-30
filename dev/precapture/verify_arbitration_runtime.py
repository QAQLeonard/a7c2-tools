"""One small stateful donor-port batch; transport is an explicit model.

This verifies request selection and notice arguments, not native delivery,
source ownership, sensor start, RAW lifetime or camera readiness.
"""
import argparse,json,struct
from pathlib import Path
from unicorn import arm_const as R
from support.build import compile_shared
from support.elf import image_loader,MEM,STACK,STOP

def verify(zig,out):
    out.mkdir(exist_ok=False);root=Path(__file__).parent
    fixture=out/'notice-model.c'
    fixture.write_text('''#include "cp_arbitration_runtime.h"
struct journal {u32 count,overflow;struct precapture_request_edge events[16];};
void model_notice(void *context,u32 active,u32 request,u32 value,u32 parameter){
 struct journal *log=context;if(log->count==16){log->overflow=1;return;}
 struct precapture_request_edge *e=&log->events[log->count++];
 e->enabled=active;e->request=request;e->context=value;e->parameter=parameter;
}
''')
    elf=out/'runtime.elf';compile_shared(zig,'thumb',elf,
        [root/'cp_arbitration_policy.c',root/'cp_arbitration_runtime.c',fixture],extra_flags=['-I'+str(root)])
    u,symbols=image_loader(elf,'thumb',('precapture_arbitration_step','model_notice'))
    state,view,table,result,log=MEM,MEM+32,MEM+128,MEM+400,MEM+512
    u.mem_write(state,bytes(16));cases=[]
    def call(name,active,candidate,current,mask,want,events,*,owner=0x1a00000,invalid=False,status=1):
        data=bytearray(0xf4)
        for i in range(14):
            flag=(mask>>i)&1;data[0x14+i*16]=flag
            struct.pack_into('<I',data,0x18+i*16,0x210000+16*i if flag else 0)
        if invalid:data[0x14]=2
        u.mem_write(table,bytes(data));u.mem_write(result,bytes([0xa5])*4);u.mem_write(log,bytes(264))
        u.mem_write(view,struct.pack('<8I',owner,active,candidate,current,table,len(data),symbols['model_notice'],log))
        before=bytes(u.mem_read(state,16))
        for register,value in [(R.UC_ARM_REG_R0,state),(R.UC_ARM_REG_R1,view),
            (R.UC_ARM_REG_R2,result),(R.UC_ARM_REG_SP,STACK+0x3000),(R.UC_ARM_REG_LR,STOP|1)]:u.reg_write(register,value)
        u.emu_start(symbols['precapture_arbitration_step'],STOP,count=10000)
        assert u.reg_read(R.UC_ARM_REG_PC)==STOP
        actual=u.reg_read(R.UC_ARM_REG_R0);actual=actual-(1<<32) if actual&(1<<31) else actual
        assert actual==status,(name,actual,status)
        count,overflow=struct.unpack('<II',u.mem_read(log,8));assert not overflow
        notices=[list(struct.unpack('<4I',u.mem_read(log+8+16*i,16))) for i in range(count)]
        assert notices==events,(name,notices,events)
        if status>=0:assert struct.unpack('<I',u.mem_read(result,4))[0]==want
        else:assert bytes(u.mem_read(result,4))==bytes([0xa5])*4 and bytes(u.mem_read(state,16))==before
        assert bytes(u.mem_read(table,len(data)))==bytes(data)
        cases.append(dict(name=name,status=actual,selected=want,notices=notices,state=list(struct.unpack('<4I',u.mem_read(state,16)))))
    call('ordinary_OFF_passthrough',0,1,0,2,1,[],status=0)
    call('pre_capture_start',1,13,0,1<<13,13,[[1,13,0x2100d0,0]])
    call('full_press_keeps_stream',1,1,13,(1<<13)|2,13,[[1,1,0x210010,0]])
    call('duplicate_no_second_notice',1,1,13,(1<<13)|2,13,[])
    call('full_release_notice',1,13,13,1<<13,13,[[0,1,0,0]])
    call('stop_request_notice',0,0,13,0,0,[[0,13,0,0]])
    call('terminal_handover',0,0,0,0,0,[])
    call('ordinary_after_handover',0,1,0,2,1,[],status=0)
    call('ordinary_inflight_not_interrupted',1,13,1,(1<<13)|2,1,[[1,13,0x2100d0,0]])
    call('different_owner_not_taken_over',1,13,0,1<<13,13,[],owner=0x1a01000,status=0)
    call('invalid_native_table_retained',1,13,1,(1<<13)|2,0,[],invalid=True,status=-22)
    u.mem_write(state+12,struct.pack('<I',1))
    call('fault_retains_state',1,13,1,(1<<13)|2,0,[],status=-5)
    report=dict(schema='OFFLINE_STATEFUL_ARBITRATION_PORT/1',camera_IO=False,cases=cases,
        transport='explicit compiled model_notice;no native messages',
        ordinary_passthrough_and_handover=True,duplicate_notice_suppressed=True,
        source_lifetime_and_budget_admission=False,installed=False)
    (out/'report.private.json').write_text(json.dumps(report,indent=2));return report
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('zig','output'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();r=verify(a.zig,a.output);print(len(r['cases']),'stateful ARM cases; one compact batch;no camera IO')
if __name__=='__main__':main()
