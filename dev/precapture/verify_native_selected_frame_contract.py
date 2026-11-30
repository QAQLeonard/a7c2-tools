"""Two native-dedicated selected-Frame interface cycles, no sensor admission claim.

Uses original Task136, selected job, DMM views and Frame final cleanup in the
same runtime. Downstream AP packing executes original appFw instructions.
ISP-to-AP serialization and save completion are explicit interfaces.
"""
import argparse,json,struct,traceback
from collections import deque
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_INVALID
from unicorn import arm_const as R
from support.capture_native import NativeCapture,BASE,STACK,STOP
from support.backing_config import REGIONS
from support.stock_properties import property_bytes

TASK=Path('E:/CodexData/a7c2-precapture-20261110')
QUEUE,HPOOL=0x1a45c70,0x1a31f40
CTX,TCB,FRAMES,PARENT,SCRATCH,HEAP=0x31000000,0x31002000,0x35000000,0x35030000,0x35040000,0x36000000
REGS=[getattr(R,'UC_ARM_REG_R'+str(i)) for i in range(13)]


def recordstill_contract(n,call,frame,handle,scratch,out,cycle,index):
    from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM
    from unicorn import arm64_const as A
    from audit_frame_identity_bridge import load_elf
    u=n.u
    def word(at):return int.from_bytes(u.mem_read(at,4),'little')
    # Execute the original RAW descriptor producer on the SAME queued Frame.
    before=bytes(u.mem_read(frame,0x6800))
    call('original_same_Frame_RAW_descriptor',0x4a69a6,stop=0x4a69e2,extra=(
        (R.UC_ARM_REG_R8,frame),(R.UC_ARM_REG_R4,frame+0x5c58)))
    descriptor=bytes(u.mem_read(frame+0x5c58+0xb4,16))
    width,height=struct.unpack_from('<2H',before,0x21c)
    assert struct.unpack('<4I',descriptor)==(handle,word(frame+0x5ec0),width*height,word(frame+0x5ec4))
    # Native DMM acquires an AP view. Transport of this descriptor into
    # RawInfo is explicitly modeled here; no original Liro receive is faked.
    call('original_AP_DMM_lock',0x5ee6f0,0x6c,thumb=False)
    assert call('original_AP_DMM_hold',0xc1e778,0x5056e,handle)==0
    assert call('original_AP_DMM_view',0xc1ea52,handle,1,scratch+0xa00,scratch+0xa80)==0
    call('original_AP_DMM_unlock',0x5ee8a8,0x6c,thumb=False)
    v=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    load_elf(v,Path('P:/a7c2-fl23/firmware/a7c2-2.01/components/appFw.so'))
    RAM,ST,WORK,PAYLOAD,MPR,STOP64=0x60000000,0x70000000,0x60004000,0x60006000,0x60008000,0x71000000
    for at,size in ((RAM,0x10000),(ST,0x10000),(STOP64,4096)):v.mem_map(at,size)
    raw=PAYLOAD+0xcc
    v.mem_write(PAYLOAD,struct.pack('<I',2));v.mem_write(PAYLOAD+0x688,struct.pack('<I',word(frame+0x5bec)))
    v.mem_write(raw+0x120,descriptor)
    def run(entry,end,regs):
        for reg,value in regs:v.reg_write(reg,value)
        v.emu_start(entry,end,count=30000)
        assert v.reg_read(A.UC_ARM64_REG_PC)==end
    run(0x34acdbc,0x34ace84,((A.UC_ARM64_REG_X20,WORK),(A.UC_ARM64_REG_X22,PAYLOAD),
        (A.UC_ARM64_REG_X24,ST+0x100),(A.UC_ARM64_REG_X29,ST),(A.UC_ARM64_REG_SP,ST+0x8000)))
    selected=struct.unpack('<Q',v.mem_read(WORK+8,8))[0]
    assert selected==raw and struct.unpack('<Q',v.mem_read(WORK+0x20,8))[0]==0
    run(0x357ca60,0x303c694,((A.UC_ARM64_REG_X19,WORK),(A.UC_ARM64_REG_X29,ST),
        (A.UC_ARM64_REG_X22,MPR)))
    request=ST+0xb8;ptr=struct.unpack('<Q',v.mem_read(request+0x18,8))[0]
    assert ptr==raw and bytes(v.mem_read(ptr+0x120,16))==descriptor
    assert word(frame+0x208)==struct.unpack_from('<I',before,0x208)[0]
    assert word(frame+0xb98)==struct.unpack_from('<I',before,0xb98)[0]
    # The save-completion actor releases its view of this handle, then the
    # caller resumes the original Frame/parent/delegate final cleanup.
    call('original_AP_completion_DMM_lock',0x5ee6f0,0x6c,thumb=False)
    assert call('original_AP_DMM_unview',0xc1eb4c,handle)==0
    assert call('original_AP_DMM_release',0xc1ebd6,handle)==0
    call('original_AP_completion_DMM_unlock',0x5ee8a8,0x6c,thumb=False)
    return dict(frame=frame,handle=handle,width=width,height=height,pixel_count=width*height,
        frame_number=word(frame+0x208),subindex=word(frame+0x20c),timestamp=word(frame+0xb98),
        native_AP_RawInfo_key=int.from_bytes(v.mem_read(ptr+0x120,4),'little'),
        original_CP_descriptor_and_AP_RecordStill_packing=True,
        RAW_view_acquired_and_released_by_original_DMM=True,
        timestamp_checked_at_ISP_Frame_boundary_only=True,
        ISP_to_RawInfo_serialization_and_MPR_completion_are_models=True)

def check(bundle,out,*,frame_admission=None):
    final_return=True
    out.mkdir(exist_ok=False)
    raw=(bundle/'cp-fixed-precapture.bin').read_bytes()
    n=NativeCapture(raw,cpu_model=R.UC_CPU_ARM_CORTEX_A15);n.external.clear();u=n.u
    events=[];selected=[];stage='setup';heap={};next_heap=HEAP;pending={};tail=deque(maxlen=24)
    fallback=False;prepare_result=0
    def mapped(at,size):
        cursor=at&~4095;end=(at+size+4095)&~4095
        for lo,hi,_ in sorted(u.mem_regions()):
            if hi<cursor:continue
            if lo>=end:break
            if cursor<lo:u.mem_map(cursor,lo-cursor)
            cursor=max(cursor,hi+1)
        if cursor<end:u.mem_map(cursor,end-cursor)
    def put(at,*values):u.mem_write(at,struct.pack('<'+'I'*len(values),*(v&0xffffffff for v in values)))
    def word(at):return struct.unpack('<I',u.mem_read(at,4))[0]
    for at,size in ((0x1100000,0x1800000),(0x2700000,0x400000),(CTX,0x10000),
                    (FRAMES,0x50000),(HEAP,0x10000),(0x38000000,0x60000),(0x2c16000,0x8000)):
        mapped(at,size)
    def actor(cpu,at,size,_):
        nonlocal next_heap
        tail.append(hex(at))
        args=[cpu.reg_read(r) for r in REGS[:4]];value=0
        if at==0x50ff1c:
            job=struct.unpack('<5I',cpu.mem_read(args[1],20))
            if job[2]!=0xb1014f:return
            # The preceding stage5 is a declared completed-ISP input here.
            # Its completion notification leaves this downstream contract;
            # consume this transport before its holder can be returned.
            assert args[3]==5 and word(args[2]+0x20)==5
            events.append(dict(actor='prior_stage5_completion_transport',holder=args[2],stage=args[3]))
        elif at==0x485d28:
            holder=args[0];frame=word(holder)
            selected.append(dict(holder=holder,frame=frame,handle=word(frame+0x5adc),
                timestamp=word(frame+0xb98),save=u.mem_read(frame+0x6710,1)[0],
                frame_class=word(frame+0xbb4),sdk_type=word(frame+0x1698)))
            (out/('selected-'+str(len(selected))+'.frame.bin')).write_bytes(u.mem_read(frame,0x6800))
            events.append(dict(actor='downstream_ISP_interface',**selected[-1]))
            if final_return:return # Observe; native processing/job packing now executes.
        elif at==0xb106ca:
            if final_return:return
            assert args[1]==6
        elif at==0x45b3d4:
            events.append(dict(actor='request_preparation_interface',request=args[0],header=args[1]))
            value=prepare_result
        elif at==0xae2ccc:
            # Native D009 CapID service is outside this producer contract.
            # This is an explicit non-pressure input, not measured capacity.
            events.append(dict(actor='CapID_pressure_interface',sample=100));value=100
        elif final_return and at in (0x510fdc,0x511660):
            pending.update(site=at,args=args,context=cpu.context_save());cpu.emu_stop();return
        elif final_return and at in (0x473f24,0x473fd8,0xb0f356,0xb0f988):
            events.append(dict(native_cleanup=hex(at),object=args[0]));return
        elif fallback and at in (0x497490,0xb177ca,0xb15efc):
            events.append(dict(actor='ordinary_original_route',entry=hex(at),holder=args[0]));value=7
        elif at==0x618aec:
            value=next_heap;next_heap+=0x100;heap[value]=args[0]
        elif at==0x618b8c:
            assert args[0] in heap;del heap[args[0]]
        elif at in (0xb4361c,0x59d7dc):pass
        elif at==0xb4457a:
            caller=cpu.reg_read(R.UC_ARM_REG_LR)
            if final_return and caller==0x473f5f:
                events.append(dict(actor='original_Capture_Release_Free_log',handle=args[2]))
            else:raise AssertionError(('native diagnostic',stage,hex(caller),args))
        elif at==0xb1fb5c:events.append(dict(actor='AP_notification_transport'))
        elif at in (0x5e6d8c,0x5e7814):
            if final_return and args[0]==0x0e:return # Execute real Frame pool semaphore.
            assert args[0]==0x10
        elif at==0x5f5710:assert word(CTX)==word(CTX+4)
        else:return
        cpu.reg_write(R.UC_ARM_REG_R0,value);cpu.reg_write(R.UC_ARM_REG_PC,cpu.reg_read(R.UC_ARM_REG_LR))
    def fault(cpu,kind,at,size,value,_):
        events.append(dict(fault=hex(at),PC=hex(cpu.reg_read(R.UC_ARM_REG_PC)),tail=list(tail),
            registers=[hex(cpu.reg_read(r))for r in REGS]));return False
    u.hook_add(UC_HOOK_CODE,actor);u.hook_add(UC_HOOK_MEM_INVALID,fault)
    u.cpr_write(15,0,1,0,2,0,False,0xf00000);u.reg_write(R.UC_ARM_REG_FPEXC,0x40000000)
    def call(label,at,*args,thumb=True,stop=STOP,extra=(),budget=500000,sp=STACK+0x8000):
        nonlocal stage
        stage=label
        for r,v in zip(REGS,args):u.reg_write(r,v)
        for r,v in extra:u.reg_write(r,v)
        pending.clear()
        u.reg_write(R.UC_ARM_REG_SP,sp);u.reg_write(R.UC_ARM_REG_LR,STOP|1)
        u.reg_write(R.UC_ARM_REG_CPSR,0x13);n.stops={stop}
        u.emu_start(at|int(thumb),stop,count=budget)
        while pending:
            request=dict(pending);pending.clear()
            assert request['site']==0x510fdc and request['args'][1:3]==[0,5],request
            handle=request['args'][0]
            assert call('native_final_DMM_lock',0x5ee6f0,0x6c,thumb=False,sp=STACK+0x5000)==0
            result=call('native_final_DMM_release',0xc1ebd6,handle,sp=STACK+0x5000)
            assert result==0
            assert call('native_final_DMM_unlock',0x5ee8a8,0x6c,thumb=False,sp=STACK+0x5000)==0
            events.append(dict(actor='IPC_transport_original_DMM_release',handle=handle,status=result))
            u.context_restore(request['context']);u.reg_write(R.UC_ARM_REG_R0,result)
            continuation=u.reg_read(R.UC_ARM_REG_LR);n.stops={stop}
            u.emu_start(continuation,stop,count=budget)
        assert u.reg_read(R.UC_ARM_REG_PC)==stop,hex(u.reg_read(R.UC_ARM_REG_PC))
        return u.reg_read(R.UC_ARM_REG_R0)
    report=dict(passed=False,scope='NATIVE_DEDICATED_SELECTED_FRAME_SAVE_RETURN_CONTRACT',camera_IO=False,
        native_sensor_or_original_ISP_or_photo_writer=False,events=events)
    try:
        call('original_BSS_clear',0x60d334,thumb=False,stop=0x60d358,budget=3000000)
        put(0x1b30708,CTX);put(0x1b30d30,TCB);put(CTX,TCB+135*88,TCB+135*88);put(CTX+12,1)
        for number,lock in ((53,CTX+0x1000),(54,CTX+0x1100),(107,CTX+0x1200)):
            put(0x1b29194+number*4,lock)
        put(CTX+0x1208,0x55)
        manifest=json.loads((bundle/'report.private.json').read_text())
        meta=json.loads((bundle/'controller/feature.private.json').read_text())
        u.mem_write(0x2700000,(bundle/'fixed-code.bin').read_bytes())
        for dst,src,size in manifest['initialized_state_copies']:u.mem_write(dst,raw[src:src+size])
        state=manifest['state'];put(state+16,1);put(state+52,1)
        with (bundle/'controller/precapture-control.elf').open('rb')as f:
            elf=ELFFile(f);symbols={s.name:s['st_value']-meta['ELF_code_origin']+0x2700400
                for s in elf.get_section_by_name('.symtab').iter_symbols()if s['st_value']}
        parameters=call('feature_parameters',symbols['precapture_feature_parameters'],thumb=False)
        for at,args in ((0xb0995a,()),(0xb11cce,()),(0xb1446a,()),(0xb10e2c,()),
                        (0xb0dd8e,()),(0xb11a8e,(0x1a3aae0,))):call('native_queue_setup',at,*args)
        for i in range(90):
            _,_,size,at=struct.unpack_from('<4I',raw,0xeb12b8-BASE+i*16);mapped(at,size)
        call('original_MBF_initialize',0x5ec280,thumb=False)
        call('native_configuration',symbols['precapture_native_config_apply'],state+80,QUEUE,1,500,thumb=False)
        model,_=property_bytes(Path('P:/a7c2-fl23/firmware/a7c2-2.01/components/CX89700_ALLLANG.bin').read_bytes(),0x02a6000c)
        u.mem_write(0x1aa4b4a,model[:16]);assert word(0x1aa4b4e)&0xffff==0
        seed=TASK/'isp-mpr-frame-01/frame-allocator-seed';info=json.loads((seed/'complete.json').read_text())
        for at,size in REGIONS:mapped(at,size);u.mem_write(at,(seed/(hex(at)+'.bin')).read_bytes())
        u.mem_write(0x120614c,bytes.fromhex(info['diagnostic']));handles=[info['handle']]
        call('native_DMM_lock',0x5ee6f0,0x6c,thumb=False)
        assert call('native_DMM_allocate',0xc1e45a,0x5056e,0x31,SCRATCH)==0
        call('native_DMM_unlock',0x5ee8a8,0x6c,thumb=False);handles.append(word(SCRATCH))
        pool=0x110ec44
        if final_return:
            # Same original pool/delegate slices as the isolated cleanup,
            # now BEFORE producer/queue selection, so the selected objects
            # themselves reach final cleanup rather than a parallel fixture.
            pool=0x110ec44
            put(pool+12,0x1234);put(0x110ec34,2);put(STACK+0x8028,12*0x67b8)
            call('native_Frame_pool_backing_init',0x479600,0x38000000,stop=0x479652,
                extra=((R.UC_ARM_REG_R9,pool),(R.UC_ARM_REG_R8,12)))
            anchor=call('native_Frame_pool_anchor',0xb0f904,pool,SCRATCH)
            sem=0x1b29a48+13*20
            put(sem,sem,sem,CTX+0x3000,0,0);put(CTX+0x3000,0)
        cycles=[]
        for cycle in range(2):
            if cycle:
                handles=[]
                for unused in range(2):
                    call('native_next_DMM_lock',0x5ee6f0,0x6c,thumb=False)
                    assert call('native_next_DMM_allocate',0xc1e45a,0x5056e,0x31,SCRATCH)==0
                    call('native_next_DMM_unlock',0x5ee8a8,0x6c,thumb=False)
                    handles.append(word(SCRATCH))
            parent=call('native_parent_pool_get',0xb0f904,pool,SCRATCH)
            u.mem_write(parent,bytes(0x67b8));put(parent,0xe756b8,1)
            # Parent constructor's original member-delegate values are an
            # explicit object input; the final delegate itself executes.
            put(parent+8,0xb0dd85,0,0x473fd9,0)
            for j in range(9):put(parent+0x52e8+j*4,-1)
            frames=[];depths=[];selected.clear()
            for i,(ms,handle)in enumerate(zip((900+cycle*2000,1000+cycle*2000),handles)):
                frame=FRAMES+i*0x7000;tick=10000000+ms*2000
                if final_return:
                    frame=call('native_Frame_pool_get',0xb0f904,pool,SCRATCH)
                    u.mem_write(frame,bytes(0x67b8))
                    for j in range(35):put(frame+0x5ad8+j*4,-1)
                    call('native_delegate_constructor',0xb0d8da,stop=0xb0d8f4,extra=((R.UC_ARM_REG_R5,0),))
                    call('native_Frame_delegate_copy',0x473b7a,stop=0x473b8a,extra=(
                        (R.UC_ARM_REG_R11,frame),(R.UC_ARM_REG_R9,STACK+0x8054)))
                    if i:call('native_parent_AddReference',0x473d50,parent)
                call('native_holder_get',0xb09858,HPOOL,SCRATCH);holder=u.reg_read(R.UC_ARM_REG_R0)
                # Completed/admitted Frame class, buffer, geometry and time
                # are supplied at this downstream interface boundary.
                for off,value in ((0,0xe75694),(4,2),(0x208,cycle*2+i),(0x210,1),(0xb98,tick),
                    (0x5aa0,parent),(0x5adc,handle),(0x6078,1),(0x66e8,2),(0x5ec0,0x200),(0x5ec4,0x1800)):
                    put(frame+off,value)
                u.mem_write(frame+0x21c,struct.pack('<2H',32,24));put(holder,frame)
                put(holder+0x20,5) # Declared completed stage5 at this interface.
                # The completed/admitted class4 Frame is the declared ISP input.
                # This test does NOT bypass the unresolved C2 capability producer
                # or claim to establish native admission. No Frame flag1 is set.
                if frame_admission:
                    frame_admission(n,call,put,word,frame,symbols,state,out)
                else:
                    put(frame+0xbb4,4);put(frame+0x1698,2)
                    assert call('admit_header',symbols['pc_parameter_bind_header'],parameters,frame,1,thumb=False)==0
                descriptor=call('native_stage5_selector',0x4818d4,SCRATCH,holder)
                frames.append(dict(frame=frame,holder=holder,handle=handle,tick=tick,descriptor=descriptor))
                assert word(frame+0xbb4)==4
                if i==1:call('original_full_press_history',0x474fac,cycle*2+i,tick)
                call('native_record_snapshot',0x49aa3a,stop=0x7a7488,extra=((R.UC_ARM_REG_R4,frame),))
                call('native_clock_store',0x49aa48,tick,stop=0x49aa88)
                call('native_frame_history_transfer',0x4753b8,stop=0x4753c6,extra=((R.UC_ARM_REG_R6,frame),))
                # Original table481C24[7] branches481C4C -> B15D98.
                u.mem_write(holder+0x27,b'\x07')
                assert call('native_dedicated_phase7_retention',0x481c18,holder)==3
                call('native_Task136_consume',0x510020,0x1a3aae0,stop=0x510096)
                depths.append(word(QUEUE+12))
            assert depths==[1,0],depths
            assert [s['handle']for s in selected]==handles
            assert [s['save']for s in selected]==[1,1]
            if final_return:
                rows=[]
                # Consume actual selected jobs; do not free Frames while their
                # real downstream mailbox still owns a scheduled job.
                put(CTX,TCB+136*88,TCB+136*88);put(CTX+12,1)
                for s in selected:
                    call('native_selected_job_receive',0x5ed998,57,SCRATCH+0x800,0,thumb=False)
                    job=struct.unpack('<7I',u.mem_read(SCRATCH+0x800,28))
                    assert job[-2:]==(s['holder'],0),job
                    frame=s['frame'];handle=s['handle'];before=word(frame+4)
                    # Writer is an explicit completed-save interface. No photo
                    # is fabricated and no native writer success is claimed.
                    # Transfer this exact selected buffer to the AP save interface.
                    contract=recordstill_contract(n,call,frame,handle,SCRATCH,out,cycle,len(rows))
                    events.append(dict(actor='RecordStill_and_save_completed_interface',**contract))
                    call('native_external_Frame_reference_drop',0x473df4,frame)
                    assert word(frame+4)==before-1
                    remaining=word(frame+4)
                    assert remaining==1,remaining
                    call('native_selected_Frame_final_drop',0x473df4,frame)
                    call('native_selected_holder_return',0xb098fe,HPOOL,s['holder'])
                    rows.append(dict(frame=frame,handle=handle,save_contract=contract,before_refcount=before,
                        native_final_cleanup=True,Frame_pool_free=word(pool+8),RAW_metadata_free=word(0x22b4730)))
                assert word(pool+8)==11 and word(0x22b4730)==1023
                assert not heap and word(HPOOL+8)==500
                cycles.append(dict(cycle=cycle+1,selected=list(selected),frames=frames,queue_depths=depths,
                    same_selected_Frame_final_return=rows,Frame_pool_free=word(pool+8),
                    RAW_metadata_free=word(0x22b4730),holder_pool_free=word(HPOOL+8),metadata_outstanding=len(heap)))
                call('original_record_stop_for_next_cycle',0xb11c44)
        report.update(passed=True,cycles=cycles,
            original_dedicated_retention_Task136_selected_job_and_final_cleanup=True,
            AP_RecordStill_pointer_packing_and_original_DMM_hold_release=True,
            source_admission_is_explicit_input_and_unproven=True,
            original_sensor_ISP_encoder_or_file_writer=False,
            actual_photo_file_created=False,full_second_contract_cycle_executed=True,
            ordinary_JPEG_adapter_not_used=True,Frame_capability_flag_not_forced=True,
            RawInfo_scope='Minimal typed-pointer/RAW AreaInfo contract only; not a complete valid ISP-produced MPR payload',
            original_Capture_FIFO_MPR_validator_or_Liro_serialization_executed=False,
            models=['completed class4 sensor Frame and geometry/time','ISP metadata to AP RawInfo serialization',
                'save completion at MPR interface','metadata heap','scheduler backing','IPC transport',
                'prior completed stage5 notification transport; no original upstream busy-list claim'])
    except Exception:
        report.update(stage=stage,PC=hex(u.reg_read(R.UC_ARM_REG_PC)),LR=hex(u.reg_read(R.UC_ARM_REG_LR)),
            error=traceback.format_exc(),selected=selected);raise
    finally:(out/'report.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    return report

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--bundle',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();r=check(a.bundle,a.output);print(json.dumps({k:v for k,v in r.items()if k not in ('events','cycles')},indent=2))
