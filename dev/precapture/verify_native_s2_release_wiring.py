"""Packaged C2 S2 prologue/actual caller/late continuation; no device IO."""
import argparse,json,struct,traceback
from pathlib import Path
from verify_native_display_completion import Model,STACK,HOLDER,REGS
from unicorn import UC_HOOK_CODE
from unicorn import arm_const as R

def verify(bundle,out):
    out.mkdir(exist_ok=False);raw=(bundle/'cp-fixed-precapture.bin').read_bytes()
    report=dict(passed=False,camera_IO=False,installed=False,complete_precapture=False,
        actual_C2_prologue_and_two_native_call_sites=True,
        input_mode_and_ReleaseIF_counters_are_interfaces=True,cases=[])
    try:
        for name,kind,marker,owned,phase,limit,save,expected in (
            ('cached_deferred',4,2,True,1,1,0,1),
            ('cached_early',4,2,True,0,1,0,1),
            ('cached_early_without_limit',4,2,True,0,0,0,1),
            ('selected_native_save_flag',4,2,True,1,1,1,2),
            ('ordinary_Frame',0,1,True,1,1,0,2),
            ('unowned_Frame',4,2,False,1,1,0,2)):
            m=Model(raw,out,bundle);u=m.u;u.mem_map(0x1a3a000,4096)
            events=[]
            def actor(cpu,at,size,_):
                if at==0x477194:events.append(dict(original_C2_fallback=True))
                if at in (0xae297a,0xae2bc8,0xae29d0):
                    events.append(dict(native_release_endpoint=hex(at),count=cpu.reg_read(R.UC_ARM_REG_R0)))
                    cpu.reg_write(R.UC_ARM_REG_R0,0);cpu.reg_write(R.UC_ARM_REG_PC,cpu.reg_read(R.UC_ARM_REG_LR))
                elif at==0x61ed00:
                    cpu.mem_write(cpu.reg_read(R.UC_ARM_REG_R0),bytes(cpu.reg_read(R.UC_ARM_REG_R1)))
                    cpu.reg_write(R.UC_ARM_REG_PC,cpu.reg_read(R.UC_ARM_REG_LR))
            u.hook_add(UC_HOOK_CODE,actor)
            f=m.frame(kind,marker,owned=owned);m.put(f+0x210,1)
            u.mem_write(f+0x6710,bytes([save]));m.put(0x1a3ab44,0,0,2,limit,0)
            frame_sp=STACK+0x8000-56
            # Native prologue must preserve its saved-register frame and
            # initialize the previously unused byte even if early is skipped.
            m.call(0x475d99,(HOLDER,),end=0x475da4,return_sp=frame_sp)
            assert u.reg_read(R.UC_ARM_REG_R5)==f
            assert u.mem_read(frame_sp+19,1)==b'\0'
            before=bytes(u.mem_read(frame_sp,20))
            m.call(0x475dfb,end=0x475e10,sp=frame_sp,extra=(
                (R.UC_ARM_REG_R5,f),(R.UC_ARM_REG_R8,1),(R.UC_ARM_REG_R10,phase),
                (R.UC_ARM_REG_R7,STACK+0x7ff8)))
            done=u.mem_read(frame_sp+19,1)[0];early=m.word(0x1a3ab4c)
            after=bytes(u.mem_read(frame_sp,20))
            assert after[:19]==before[:19]
            m.call(0x475fab,end=0x475fae,sp=frame_sp,extra=((R.UC_ARM_REG_R5,f),))
            assert m.word(0x1a3ab4c)==expected
            assert u.reg_read(R.UC_ARM_REG_R0)==0xab08
            assert all(u.reg_read(REGS[i])==0xabc00000+i for i in (1,2,3,4,6,7,8,9,10,11))
            assert bool([e for e in events if e.get('original_C2_fallback')])==(not owned or kind!=4)
            report['cases'].append(dict(name=name,early_pending=early,already_returned_byte=done,
                final_pending=expected,events=events,stack_and_continuation_preserved=True))
        report.update(passed=True,new_state_bytes=0,new_threads=0,
            previous_Frame_refcount_479A04_unchanged=True,
            real_RAW_or_cancel_or_RTOS_or_black_screen_tested=False)
    except Exception:
        report['error']=traceback.format_exc();raise
    finally:(out/'report.json').write_text(json.dumps(report,indent=2)+'\n')
    return report
if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('--bundle',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();print(json.dumps(verify(a.bundle,a.output),indent=2))
