"""New class0 producer -> JPEG prequeue -> original Task136 connection.

Native type/class/selector/queue instructions execute. Sensor image contents,
request preparation service, scheduler backing and downstream ISP are explicit
interfaces. This is not a sensor, original photo writer or hardware test.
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

def check(bundle,out,final_return=False):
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
        if at==0x485d28:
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
    report=dict(passed=False,scope='NEW_JPEG_PRODUCER_CONNECTION',camera_IO=False,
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
        parent=PARENT
        if final_return:
            # Same original pool/delegate slices as the isolated cleanup,
            # now BEFORE producer/queue selection, so the selected objects
            # themselves reach final cleanup rather than a parallel fixture.
            pool=0x110ec44
            put(pool+12,0x1234);put(0x110ec34,2);put(STACK+0x8028,12*0x67b8)
            call('native_Frame_pool_backing_init',0x479600,0x38000000,stop=0x479652,
                extra=((R.UC_ARM_REG_R9,pool),(R.UC_ARM_REG_R8,12)))
            anchor=call('native_Frame_pool_anchor',0xb0f904,pool,SCRATCH)
            parent=call('native_parent_pool_get',0xb0f904,pool,SCRATCH)
            u.mem_write(parent,bytes(0x67b8));put(parent,0xe756b8,1)
            # Parent constructor's original member-delegate values are an
            # explicit object input; the final delegate itself executes.
            put(parent+8,0xb0dd85,0,0x473fd9,0)
            for j in range(9):put(parent+0x52e8+j*4,-1)
            sem=0x1b29a48+13*20
            put(sem,sem,sem,CTX+0x3000,0,0);put(CTX+0x3000,0)
        frames=[];depths=[]
        for i,(ms,handle)in enumerate(zip((900,1000),handles)):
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
            # Sensor-completed buffer, geometry and timestamp are supplied at
            # the native Frame interface; category is NOT supplied here.
            for off,value in ((0,0xe75694),(4,2),(0x208,i),(0x210,1),(0xb98,tick),
                (0x5aa0,parent),(0x5adc,handle),(0x6078,1),(0x66e8,2),(0x5ec0,0x200),(0x5ec4,0x1800)):
                put(frame+off,value)
            u.mem_write(frame+0x21c,struct.pack('<2H',32,24));put(holder,frame)
            assert call('admit_header',symbols['pc_parameter_bind_header'],parameters,frame,1,thumb=False)==0
            put(STACK+0x8000,0,0,0)
            call('native_SDK_type_producer',0x8b8038,stop=0x8b804c,extra=(
                (R.UC_ARM_REG_R6,frame+0x20),(R.UC_ARM_REG_R8,0),(R.UC_ARM_REG_R10,0),
                (R.UC_ARM_REG_R5,0),(R.UC_ARM_REG_R3,1),(R.UC_ARM_REG_R9,frame+0xc20),(R.UC_ARM_REG_R4,SCRATCH)))
            assert word(frame+0x1698)==1
            put(STACK+0x8008,frame+0x1698)
            call('native_class_decision',0x4a9c92,stop=0x4a9da0,extra=(
                (R.UC_ARM_REG_R10,frame),(R.UC_ARM_REG_R6,frame+0x5c10),(R.UC_ARM_REG_R5,0)))
            assert word(frame+0xbb4)==0
            if i==0:
                call('native_parent_class_publish',0x4a9e86,stop=0x4a9ea2,extra=(
                    (R.UC_ARM_REG_R10,frame),(R.UC_ARM_REG_R8,frame+0x5aa0)))
                put(STACK+0x8008,frame+0x5aa0)
                call('native_later_frame_class_inherit',0xb0c710,stop=0xb0c722,
                    extra=((R.UC_ARM_REG_R4,FRAMES+0x7000),))
                assert word(FRAMES+0x7000+0xbb4)==word(parent+0x5a44)==0
            descriptor=call('native_stage5_selector',0x4818d4,SCRATCH,holder)
            frames.append(dict(frame=frame,holder=holder,handle=handle,tick=tick,descriptor=descriptor))
            # Actual JPEG descriptor callback dispatches through its native
            # phase byte. Other phases' ISP/device services are outside scope.
            for phase in (1,6):
                u.mem_write(holder+0x27,bytes([phase]))
                assert call('new_JPEG_phase_'+str(phase),0x481b30,holder)==0
            if i==1:call('original_full_press_history',0x474fac,i,tick)
            call('native_record_snapshot',0x49aa3a,stop=0x7a7488,extra=((R.UC_ARM_REG_R4,frame),))
            call('native_clock_store',0x49aa48,tick,stop=0x49aa88)
            call('native_frame_history_transfer',0x4753b8,stop=0x4753c6,extra=((R.UC_ARM_REG_R6,frame),))
            u.mem_write(holder+0x27,b'\x0a')
            assert call('new_JPEG_phase10_native_retention',0x481b30,holder)==3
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
                events.append(dict(actor='save_completed_interface',frame=frame,handle=handle))
                call('native_external_Frame_reference_drop',0x473df4,frame)
                assert word(frame+4)==before-1
                remaining=word(frame+4)
                assert remaining==1,remaining
                call('native_selected_Frame_final_drop',0x473df4,frame)
                call('native_selected_holder_return',0xb098fe,HPOOL,s['holder'])
                rows.append(dict(frame=frame,handle=handle,before_refcount=before,
                    native_final_cleanup=True,Frame_pool_free=word(pool+8),RAW_metadata_free=word(0x22b4730)))
            assert word(pool+8)==11 and word(0x22b4730)==1023
            assert not heap and word(HPOOL+8)==500
            reused=call('native_next_Frame_get',0xb0f904,pool,SCRATCH)
            assert reused in [s['frame']for s in selected]+[parent]
            call('native_next_DMM_lock',0x5ee6f0,0x6c,thumb=False)
            assert call('native_next_DMM_allocate',0xc1e45a,0x5056e,0x31,SCRATCH)==0
            next_handle=word(SCRATCH)
            call('native_next_DMM_unlock',0x5ee8a8,0x6c,thumb=False)
            report.update(same_selected_Frame_final_return=rows,next_Frame=reused,next_RAW_handle=next_handle,
                Frame_parent_holder_and_RAW_returned=True,save_completion_is_interface_only=True)
        # Only newly changed ordinary compatibility routes are checked.
        fallback=True;holder=SCRATCH+0x200;put(holder,SCRATCH+0x400)
        for phase,original in ((1,0x497490),(6,0xb177ca),(10,0xb15efc)):
            u.mem_write(holder+0x27,bytes([phase]))
            assert call('ordinary_JPEG_phase_'+str(phase),0x481b30,holder)==7
            assert events[-1]['entry']==hex(original)
        report.update(passed=True,model_property_halfword=0,native_type=1,native_class=0,
            source_frames=frames,queue_depths=depths,selected=selected,
            native_SDK_class_parent_and_JPEG_dispatch_executed=True,
            original_Task136_and_retention_executed=True,per_header_fallback_preserved=True,
            models=['completed sensor Frame buffer/geometry/time','prepare request service',
                    'CapID pressure sample100 (not measured capacity)',
                    'metadata heap','scheduler backing','downstream ISP/write interface'])
    except Exception:
        report.update(stage=stage,PC=hex(u.reg_read(R.UC_ARM_REG_PC)),LR=hex(u.reg_read(R.UC_ARM_REG_LR)),
            error=traceback.format_exc(),selected=selected);raise
    finally:(out/'report.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    return report

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--bundle',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    p.add_argument('--final-return',action='store_true')
    a=p.parse_args();r=check(a.bundle,a.output,a.final_return);print(json.dumps({k:v for k,v in r.items()if k!='events'},indent=2))
