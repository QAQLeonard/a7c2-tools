"""Run newly bound C2 latch and periodic wait through their real call sites.

Use the native first/second producers and full native commit/reader calls.
Only the following image-update callee and established OS/transport services
are actors. No sensor output, capture success or card completion is supplied.
"""
import argparse,json,struct
from pathlib import Path
from unicorn import arm_const as R
from verify_cp_native_mr_gateways import NativeWindows
from verify_cp_native_mr_runtime import CODE,STATE,STACK,REGS


class Cycle(NativeWindows):
    def actor(self,cpu,at,size,unused):
        if at==0x8a0e7a:
            args=tuple(cpu.reg_read(r)for r in REGS[:4])
            words=struct.unpack('<4I',cpu.mem_read(cpu.reg_read(R.UC_ARM_REG_SP),16))
            self.after_wait=(args,words)
            cpu.reg_write(R.UC_ARM_REG_R0,0x5a5a)
            cpu.reg_write(R.UC_ARM_REG_PC,cpu.reg_read(R.UC_ARM_REG_LR));return
        return super().actor(cpu,at,size,unused)

    def native_latch(self,value=0):
        result=self.call(0x32a830,(value,),extra=((11,self.owner),),end=0x32a834)
        assert result==int(value in (0,1))
        assert self.u.reg_read(R.UC_ARM_REG_R11)==self.owner

    def cycle(self):
        args=(0x111,0x222,0x333,0x444,0x555,0x666,0x777,0x888)
        assert self.call(0x8c7860,args,end=0x8c7864)==0x5a5a
        assert self.after_wait==(args[:4],args[4:])


def verify(cp,controller,gateways,out):
    out.mkdir(exist_ok=False);cases=0
    for code in (CODE,0x37000000):
        w=Cycle(cp,controller,gateways,out,code)
        for loaded in (False,True):
            w.prepare(loaded=loaded,enabled=1)
            w.native_latch(3);w.cycle()
            assert not w.queue
            cases+=1
        w.prepare(loaded=True,enabled=1)
        w.buffer_setup(0,0);w.native_request();w.invoke_next();w.native_apply()
        w.setbyte(w.owner+0x244,1);w.setbyte(w.owner+0x940,1)
        w.native_latch()
        assert int.from_bytes(w.u.mem_read(w.latch+2,2),'little')==1
        w.first_result(0x200b5a0,1);w.complete_images(0x200b5a0,0x1869ab4)
        # Explicit matching request/applied IDs in the original work-source
        # image, then use native commit/reader copies to publish them. The
        # production adapter must read those fields, not assume readiness.
        w.u.mem_write(0x1869ab4+0x15c,struct.pack('<H',123))
        w.u.mem_write(0x1869ab4+0x20c,struct.pack('<H',123))
        for at,args in ((0x8776be,(0x200b5a0,)),(0x87761a,(0x1869ab4,)),
                        (0x8777b6,()),(0x877784,())):w.call(at,args)
        assert w.byte(w.first)==w.byte(w.second)==1
        # Original cyclic-ID policy waits for current to advance beyond the
        # detected/applied ID. Equal IDs are deliberately not completion.
        w.setbyte(w.owner+0x244,2)
        w.cycle()
        assert len(w.queue)==1 and not w.word(w.wait+4),w.snapshot()
        assert not any(e[0]=='reply'for e in w.events)
        w.invoke_next();assert w.events[-1][0]=='reply'
        # A normal later latch with no registered callback clears the old
        # identifier, without reinitializing the controller or camera state.
        w.native_latch()
        assert int.from_bytes(w.u.mem_read(w.latch+2,2),'little')==0xffff
        cases+=1
        # OFF parameter application and its real latch site must clear a
        # stale enable/identifier; the previous active-only wrapper skipped it.
        w.put(STATE+16,0);w.u.mem_write(w.latch+2,b'\x56\x34')
        w.native_apply();w.native_latch()
        assert w.word(w.latched_enabled)==0
        assert int.from_bytes(w.u.mem_read(w.latch+2,2),'little')==0xffff
        cases+=1
    report=dict(camera_IO=False,installed=False,complete_precapture=False,
        newly_bound_native_latch_cycle_scenarios=cases,
        actual_sites=['0x32a830','0x8c7860'],
        actual_first_second_producers_and_native_commit_readers=True,
        periodic_wait_runs_before_original_image_update=True,
        all_original_register_and_stack_arguments_forwarded=True,
        ready_callback_queues_clear_before_reply=True,
        OFF_and_no_callback_latches_clear_stale_identifier=True,
        image_update_OS_events_and_terminal_transport_are_actors=True)
    (out/'report.private.json').write_text(json.dumps(report,indent=2)+'\n')
    return report


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('cp','controller','gateways','output'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();print(json.dumps(verify(a.cp,a.controller,a.gateways,a.output),indent=2))
