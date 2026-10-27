"""Original AP menu call -> declared trampoline -> loaded module boundary.

No Sony sender is executed. A separate post-call context is explicit;the
result verifies branch/ABI/ownership layout,not native service completion.
"""
import argparse,json,struct
from pathlib import Path
from unicorn import UC_HOOK_CODE
from unicorn import arm64_const as R
from support.elf import image_loader
from support.ap_model import call_component
from support.memory import MEM,STACK,STOP
from build_ap_integration_candidate import construct,CALL,SENDER,RECORD_CALL,RECORD_ORIGINAL

AP_BASE=0x100000000


def verify(original,current,core):
    candidate,layout=construct(original,current)
    results=[]
    for bound in (False,True):
        u,sy=image_loader(core,'aarch64',('precapture_module_call',))
        entry=sy['precapture_module_call']
        def call(op,body=b'',output=0,n=0):
            if body:u.mem_write(MEM,body)
            return call_component(u,entry,(1,op,MEM if body else 0,len(body),output,n))
        assert call(1,struct.pack('<8I',7,0,8,1,9,20,0,0))==1
        assert call(13,output=MEM+0x600,n=16)==1
        callback=struct.unpack('<IIQ',u.mem_read(MEM+0x600,16))[2]
        pages=set()
        for rva in (CALL,SENDER,layout['trampoline_RVA'],layout['owned_callback_RVA']):
            page=(AP_BASE+rva)&~4095
            if page not in pages:u.mem_map(page,4096);pages.add(page)
        u.mem_write(AP_BASE+CALL,candidate[CALL:CALL+4])
        at=layout['trampoline_RVA'];u.mem_write(AP_BASE+at,candidate[at:at+layout['trampoline_bytes']])
        u.mem_write(AP_BASE+SENDER,candidate[SENDER:SENDER+16])
        u.mem_write(AP_BASE+layout['owned_callback_RVA'],struct.pack('<Q',callback if bound else 0))
        payload=MEM+0x100;packet=struct.pack('<HBB4B',500,3,2,6,5,0,0)
        u.mem_write(payload,packet)
        reached=[];targets={AP_BASE+SENDER,AP_BASE+CALL+4}
        def stop(cpu,pc,size,_):
            if pc in targets:reached.append(pc);cpu.emu_stop()
        u.hook_add(UC_HOOK_CODE,stop)
        preserved={getattr(R,f'UC_ARM64_REG_X{i}'):0x1e000000+i for i in range(19,30)}
        for reg,v in preserved.items():u.reg_write(reg,v)
        for reg,v in ((R.UC_ARM64_REG_X0,0x6c),(R.UC_ARM64_REG_X1,payload),
                      (R.UC_ARM64_REG_SP,STACK+0x2000),(R.UC_ARM64_REG_LR,STOP)):
            u.reg_write(reg,v)
        u.emu_start(AP_BASE+CALL,0xffffffffffffffff,count=20000)
        assert reached==[AP_BASE+SENDER]
        assert u.reg_read(R.UC_ARM64_REG_X0)==0x6c and u.reg_read(R.UC_ARM64_REG_X1)==payload
        assert bytes(u.mem_read(payload,8))==packet
        # Independent AFTER-native-call continuation. Only caller-saved
        # scratch state is adversarial;no native status is provided as proof.
        continuation=u.reg_read(R.UC_ARM64_REG_LR)
        for i in range(19):u.reg_write(getattr(R,f'UC_ARM64_REG_X{i}'),0xde000000+i)
        reached.clear();u.emu_start(continuation,0xffffffffffffffff,count=20000)
        assert reached==[AP_BASE+CALL+4]
        assert u.reg_read(R.UC_ARM64_REG_SP)==STACK+0x2000
        assert all(u.reg_read(reg)==value for reg,value in preserved.items())
        assert call(7,output=MEM+0x700,n=36)==1
        view=struct.unpack('<9I',u.mem_read(MEM+0x700,36))
        assert view[1]==int(bound) and view[2]==0
        results.append(dict(callback_bound=bound,original_sender_arguments_preserved=True,
            original_post_BL_destination_preserved=True,callee_registers_SP_preserved=True,
            original_sender_executed=False,conditional_return_context_explicit=True))
    record_cases=[]
    for bound in (False,True):
        from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM
        u=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
        pages=set()
        for rva in (RECORD_CALL,RECORD_ORIGINAL,layout['record_trampoline_RVA'],layout['record_callback_RVA']):
            page=(AP_BASE+rva)&~4095
            if page not in pages:u.mem_map(page,4096);pages.add(page)
        for at,n in ((MEM,4096),(STACK,0x4000),(STOP,4096)):u.mem_map(at,n)
        u.mem_write(AP_BASE+RECORD_CALL,candidate[RECORD_CALL:RECORD_CALL+4])
        at=layout['record_trampoline_RVA'];u.mem_write(AP_BASE+at,candidate[at:at+layout['record_trampoline_bytes']])
        callback=MEM+0x800
        u.mem_write(AP_BASE+layout['record_callback_RVA'],struct.pack('<Q',callback if bound else 0))
        reached=[];targets={callback if bound else AP_BASE+RECORD_ORIGINAL,AP_BASE+RECORD_CALL+4}
        def stop_record(cpu,pc,size,_):
            if pc in targets:reached.append(pc);cpu.emu_stop()
        u.hook_add(UC_HOOK_CODE,stop_record)
        saved={getattr(R,f'UC_ARM64_REG_X{i}'):0x1f000000+i for i in range(19,30)}
        for reg,v in saved.items():u.reg_write(reg,v)
        u.reg_write(R.UC_ARM64_REG_X0,MEM);u.reg_write(R.UC_ARM64_REG_X1,MEM+0x400)
        u.reg_write(R.UC_ARM64_REG_SP,STACK+0x2000);u.reg_write(R.UC_ARM64_REG_LR,STOP)
        u.emu_start(AP_BASE+RECORD_CALL,0xffffffffffffffff,count=100)
        assert reached==[callback if bound else AP_BASE+RECORD_ORIGINAL]
        assert u.reg_read(R.UC_ARM64_REG_X0)==MEM and u.reg_read(R.UC_ARM64_REG_X1)==MEM+0x400
        if bound:assert u.reg_read(R.UC_ARM64_REG_X2)==AP_BASE+RECORD_ORIGINAL
        continuation=u.reg_read(R.UC_ARM64_REG_LR)
        for i in range(19):u.reg_write(getattr(R,f'UC_ARM64_REG_X{i}'),0xde000000+i)
        # Explicit post-original/observer context,not a successful native API.
        u.reg_write(R.UC_ARM64_REG_W0,0x89abcdef)
        reached.clear();u.emu_start(continuation,0xffffffffffffffff,count=100)
        assert reached==[AP_BASE+RECORD_CALL+4] and u.reg_read(R.UC_ARM64_REG_W0)==0x89abcdef
        assert u.reg_read(R.UC_ARM64_REG_SP)==STACK+0x2000
        assert all(u.reg_read(reg)==v for reg,v in saved.items())
        record_cases.append(dict(bound=bound,request_output_original_pointer_preserved=True,
            native_status_and_post_BL_destination_preserved=True,original_API_executed=False))
    return dict(schema='OFFLINE_AP_DECLARED_MENU_AND_RECORD_TRAMPOLINE_ABI/2',camera_IO=False,
        layout=layout,cases=results,record_cases=record_cases,body_loading_or_menu_visibility_proven=False)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('original-ap','current-ap','core','output'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();report=verify(a.original_ap.read_bytes(),a.current_ap.read_bytes(),a.core)
    with a.output.open('x',encoding='utf-8') as f:json.dump(report,f,indent=2)
    print('Null fallback and bound AP menu paths preserve original call ABI;no Sony sender executed')


if __name__=='__main__':main()
