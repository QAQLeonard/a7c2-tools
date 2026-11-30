"""Follow one retained Frame into the ORIGINAL post-selection processing task.

Frame/S2/time inputs and task switches are explicit emulator fixtures. Original
holder allocation, rolling queue, selection, parameters and MBF code execute.
Unmodeled property/ISP/writer services stop BEFORE execution, with no invented
return value or saved-image claim. No digest or camera operation is used.
"""
import argparse,json,struct,traceback
from pathlib import Path
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_INVALID
from unicorn import arm_const as R
from support.native_handoff import audit,QUEUE,POOL,CONTEXT,LOCK,LOCK_TABLE,STACK
from support.capture_native import BASE,OWNER,STOP


def trace(bundle,out):
    out.mkdir(exist_ok=False)
    cp=(bundle/'cp-fixed-precapture.bin').read_bytes()
    meta=json.loads((bundle/'report.private.json').read_text())
    events=[];frontier={}
    def scenario(n,u,reset,run,get,put,extend):
        extend(((0x35000000,0x40000),(0x36000000,0x7000),(0x1a31000,0xa000),
                (0x1720000,4096),(0x1743000,4096),(0x2700000,0x400000),
                (0x18ae000,0x2000),(0x1868000,4096),(0x201d000,0x2000),
                (0x25da000,0x5000)))
        reset(0)
        # Original SDK static object + its original30-key descriptor cache.
        # These declared BSS ranges are initialization fixtures. Execute the
        # native constructors/table population, without supplying metadata
        # descriptors, fake successful SDK calls or additional image buffers.
        u.cpr_write(15,0,1,0,2,0,False,0xf00000)
        u.reg_write(R.UC_ARM_REG_FPEXC,0x40000000)
        for entry,args in ((0x98bcbe,(0x18aee1c,)),(0x98a4b2,()),(0x87318a,())):
            assert run(entry-BASE,args)['address']==STOP
        events.append(dict(event='original_SDK_parameter_cache_initialized',
            supported_keys=get(0x1868100),key_table=hex(get(0x18680fc))))
        u.mem_write(0x2700000,(bundle/'fixed-code.bin').read_bytes())
        for dst,src,size in meta['initialized_state_copies']:u.mem_write(dst,cp[src:src+size])
        # Isolated active-controller input. No successful enable or sensor
        # start is claimed from these explicit state words.
        put(meta['state']+16,1);put(meta['state']+52,1)
        put(LOCK_TABLE+54*4,LOCK+0x80)
        run(0xa0195a);run(0xa05d8e);run(0xa09a8e,(0x1a3aae0,))
        # Set the native rolling policy in this fixture; no setting/API claim.
        put(QUEUE+0x14,0);put(QUEUE+0x18,500)
        selected=[];entered=[];history=[];stage_selection=[]
        # native_handoff already executes the original trace filter with its
        # declared mask. Keep it executing here rather than stopping on a
        # diagnostic-only entry and mistaking it for an image dependency.
        service=(0xb08b54,0x618aec,0x618b8c,0x4b3c48,0xb4457a,
                 0x79a158,0x4a6b50,0xb19b82)
        def observe(cpu,at,size,unused):
            history.append(hex(at));history[:]=history[-28:]
            if at==0x485d28:
                holder=cpu.reg_read(R.UC_ARM_REG_R0);frame=get(holder)
                selected.append(dict(holder=hex(holder),frame=hex(frame),counter=get(frame+0x208),
                    RAW_handle=hex(get(frame+0x5adc)),save=u.mem_read(frame+0x6710,1)[0]))
            if at in(0xb10264,0xb11348,0xb1196a,0xb0994a,0x487e60,
                0x479d8c,0xb0ffde,0xb115f8,0xb13a74,0xb09954):entered.append(hex(at))
            if at in(0xb09cca,0xb10e08):
                job=cpu.reg_read(R.UC_ARM_REG_R0)
                events.append(dict(event='original_frozen_job_invoke',site=hex(at),
                    words=[hex(get(job+i*4))for i in range(5)]))
            if at==0xb0994a:
                holder=cpu.reg_read(R.UC_ARM_REG_R0);pipeline=get(holder+4)
                events.append(dict(event='original_holder_delegate_input',holder=hex(holder),
                    words=[hex(get(holder+i*4))for i in range(8)],pipeline=hex(pipeline),
                    pipeline_words=[hex(get(pipeline+i*4))for i in range(4)]))
            if at==0xb13a74:
                holder=cpu.reg_read(R.UC_ARM_REG_R1);frame=get(holder)
                descriptor=get(frame+0x5a9c)
                stage_selection.append(dict(holder=hex(holder),frame=hex(frame),
                    derived_parameter_index=get(frame+0x5a98),descriptor=hex(descriptor),
                    native_descriptor_kind=get(descriptor)))
        def invalid(cpu,kind,at,size,value,unused):
            frontier.update(kind='unmapped_dependency',PC=hex(cpu.reg_read(R.UC_ARM_REG_PC)),
                LR=hex(cpu.reg_read(R.UC_ARM_REG_LR)),address=hex(at),bytes=size,history=history.copy())
            return False
        u.hook_add(UC_HOOK_CODE,observe);u.hook_add(UC_HOOK_MEM_INVALID,invalid)
        frames=[]
        def frame(index,tick,full=False):
            # Restore this explicit producer actor's dispatch context. The
            # receiver below uses a distinct task context; carrying its flag
            # back here would select an uninitialized RTOS semaphore fixture.
            put(CONTEXT+0xc,0)
            at=0x35000000+index*0x7000
            data=bytearray(0x6800)
            for off,value in((0,0xe75694),(4,1),(0x208,index),(0x210,0x13),(0xb98,tick),
                (0xbb4,4),(0x5adc,0x8400+index),(0x5c04,3),(0x66e8,2)):
                struct.pack_into('<I',data,off,value)
            u.mem_write(at,bytes(data))
            # Original Frame producer4753C6..4753F6 constructs the input
            # descriptor and calls46E884. Raw pool allocation plus memset
            # omitted its +26 processing flag and silently took release-only.
            # Keep original construction/flag/category/pipeline binding; no
            # fixture write enables a processing byte or changes Frame class.
            constructed=n.run(0x4753c6-BASE,(0x4753f6-BASE,),
                ((R.UC_ARM_REG_R6,at),(R.UC_ARM_REG_SP,STACK+0x1f00),
                 (R.UC_ARM_REG_LR,STOP|1)),instruction_budget=50000)
            assert constructed['address']==0x4753f6
            holder=u.reg_read(R.UC_ARM_REG_R0)
            assert get(holder)==at and u.mem_read(holder+0x26,1)[0]==1
            events.append(dict(event='original_input_holder_constructed',frame=hex(at),
                holder=hex(holder),processing_byte=u.mem_read(holder+0x26,1)[0],
                native_holder_factory='0x46e884'))
            # Keep an explicit external producer reference while tracing the
            # downstream task, exactly as the existing handoff fixture does.
            # Execute the real add-reference; this is NOT a claim that the
            # sensor allocated or ultimately returned a pixel resource.
            assert run(0x36bd50,(at,))['address']==STOP and get(at+4)==2
            put(at+0x5aa0,0x36000000)
            # The late stage consumes parameters from this ORIGINAL earlier
            # phase. Run the actual whole49A970, including its conditional
            # inputs to4A9AE0/4A8E48. Do not choose a RAW format key, force the
            # first/next branch, or fill Frame938 directly to continue.
            prepared=run(0x49a970-BASE,(holder,),tuple(x-BASE for x in service))
            if prepared['address']!=STOP:
                frontier.update(kind='native_pre_retention_parameter_dependency',
                    VA=hex(prepared['address']),arguments=[hex(x)for x in prepared['args']],
                    history=history.copy())
            assert prepared['address']==STOP,frontier
            events.append(dict(event='original_pre_retention_parameter_phase_returned',
                frame=hex(at),Frame938=hex(get(at+0x938))))
            if full:assert run(0x36cfac,(index,tick))['address']==STOP
            got=n.run(0x392a3a,(0x69f488,),((R.UC_ARM_REG_R4,at),
                (R.UC_ARM_REG_SP,STACK+0x1f00),(R.UC_ARM_REG_LR,STOP|1)))
            assert got['address']==BASE+0x69f488
            # Explicit original clock's post-call input; not a hardware clock.
            n.run(0x392a48,(0x392a88,),((R.UC_ARM_REG_R0,tick),))
            n.run(0x36d3b8,(0x36d3c6,),((R.UC_ARM_REG_R6,at),(R.UC_ARM_REG_SP,STACK+0x1f00)))
            frames.append((at,holder));return holder
        def worker(owner,task,stack,stops):
            put(CONTEXT,CONTEXT+0x2000+(task-1)*88);put(CONTEXT+0xc,1)
            return n.run(0x408020,stops,((R.UC_ARM_REG_R0,owner),
                (R.UC_ARM_REG_SP,stack),(R.UC_ARM_REG_LR,STOP|1)),instruction_budget=100000)
        for index,tick in enumerate((10000000,10100000,10200000)):
            holder=frame(index,tick,full=index==2)
            assert run(0xa09b34,(holder,))['address']==STOP
            got=worker(0x1a3aae0,136,STACK+0x1f00,(0x408096,0x4ed710,0x4dd528,0x4ed150))
            assert got['address']==BASE+0x408096
            events.append(dict(event='native_retention_delivery',counter=index,queued=get(QUEUE+12),
                selected=selected.copy()))
        assert [x['counter']for x in selected if x['save']]==[0,1,2],selected
        box57=0x1b2f8cc+56*40;box58=box57+40
        events.append(dict(event='selected_jobs_pending',MBF57=get(box57+0x24),MBF58=get(box58+0x24)))
        got=worker(0x1a3f45c,137,0x2c19f00,(0x408096,0x4ed710,0x4dd528,0x4ed150))
        assert got['address']==BASE+0x408096
        events.append(dict(event='first_processing_handoff',MBF57=get(box57+0x24),MBF58=get(box58+0x24)))
        first_holder=frames[0][1];backend=get(get(first_holder+4)+4)
        # Continue the actual selected-job worker; stop on its first native
        # resource/property/ISP service rather than returning fake success.
        stops=tuple(x-BASE for x in service)+(0x366dd8,0x408096,0x4ed710,0x4dd528,0x4ed150)
        got=worker(backend,138,0x2c1df00,stops)
        if got['address']==BASE+0x366dd8:
            events.append(dict(event='original_input_holder_release',
                same_frame_reference_count=get(frames[0][0]+4),
                MBF57=get(box57+0x24),MBF58=get(box58+0x24)))
            # This is recycling the input holder AFTER native admission of
            # the processing job. Continue with its original stack/LR intact.
            got=n.run(0x366dd8,tuple(x for x in stops if x!=0x366dd8),instruction_budget=100000)
        owners={137:(0x1a3f45c,box57,0x2c19f00),138:(backend,box58,0x2c1df00)}
        for step in range(12):
            if got['address']!=BASE+0x408096:break
            pending=[task for task,(owner,box,sp)in owners.items()if get(box+0x24)]
            if not pending:break
            task=pending[0];owner,box,sp=owners[task]
            events.append(dict(event='native_processing_job',step=step,task=task,
                MBF57=get(box57+0x24),MBF58=get(box58+0x24),
                first_frame_references=get(frames[0][0]+4)))
            got=worker(owner,task,sp,stops)
            if got['address']==BASE+0x366dd8:
                got=n.run(0x366dd8,tuple(x for x in stops if x!=0x366dd8),instruction_budget=100000)
        frontier.update(kind='native_worker_idle_with_internal_stage_pending'if got['address']==BASE+0x408096 else 'native_service_boundary',VA=hex(got['address']),
            FILE=hex(got['address']-BASE),arguments=[hex(x)for x in got['args']],
            processing_entries=entered,history=history.copy(),
            stage6_pending=get(0x1a442b4+12),stage6_active=get(0x1a442b4+28),
            stage6_running=u.mem_read(0x1a442b4+45,1)[0],stage_selection=stage_selection)
        return dict(camera_IO=False,complete_precapture=False,installed=False,
            current_fixed_component=str(bundle),events=events,selected=selected,frontier=frontier,
            original_stage_delegate_initializer_executed=True,
            original_input_holder_factory_executed=True,
            original_SDK_parameter_cache_initialized=True,
            pre_retention_phase_invoked_explicitly_not_complete_sensor_factory=True,
            retained_Frame_and_RAW_keys_preserved=True,Frames_S2_ticks_and_task_switches_are_fixtures=True,
            RAW_handle_values_are_synthetic_not_allocated_pixels=True,
            active_controller_is_fixture=True,actual_sensor_pixels_or_saved_photo=False,
            explicit_external_Frame_owner_retained_for_frontier_trace=True,
            external_service_success_injected=False)
    try:
        result=audit(cp,scenario=scenario)
        (out/'report.json').write_text(json.dumps(result,indent=2)+'\n')
        return{k:v for k,v in result.items()if k!='source_spans'}
    except Exception:
        (out/'failure.json').write_text(json.dumps(dict(events=events,frontier=frontier,
            traceback=traceback.format_exc(),saved_photo=False),indent=2)+'\n')
        raise


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--bundle',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();print(json.dumps(trace(a.bundle,a.output),indent=2))
