"""Original500ms retention/flush/cancel scenarios on explicit frame inputs.

Runs real native pool/queue/reference/parameter/MBF instructions. No sensor,
image-allocation or physical S2/exposure result is supplied. Queued processing
jobs are not completed writes or released RAW resources.
"""
import argparse,hashlib,json,struct
from pathlib import Path
from unicorn import UC_HOOK_CODE
from unicorn import arm_const as R
from support.native_handoff import audit,QUEUE,POOL,CONTEXT,LOCK,LOCK_TABLE,STACK
from support.capture_native import BASE,OWNER,STOP
from support.reference import SPECS
from support.build import compile_shared
from support.elf import image_loader


def scenario(n,u,reset,run,get,put,extend,lease_image):
    extend(((0x35000000,0x40000),(0x36000000,0x7000),(0x1a31000,0xa000),
            (0x1720000,4096)))
    _,symbols=image_loader(lease_image,'thumb',('precapture_retention_owner_apply',),emulator=u)
    lease=OWNER+0x800
    def configure(generation,duration):
        got=run((symbols['precapture_retention_owner_apply']&~1)-BASE,
            (lease,QUEUE,generation,duration))
        assert got['address']==STOP
        value=u.reg_read(R.UC_ARM_REG_R0)&0xffffffff
        return value if value<0x80000000 else value-(1<<32)
    forwarded=[]
    def observe(cpu,at,size,_):
        if at==BASE+0x37dd28:
            holder=cpu.reg_read(R.UC_ARM_REG_R0);frame=get(holder)
            forwarded.append(dict(holder=holder,frame=frame,counter=get(frame+0x208),
                RAW_handle=get(frame+0x5adc),save=bytes(u.mem_read(frame+0x6710,1))[0],
                reference_sequence=get(frame+0x6714),first_saved_frame=get(frame+0x6718)))
    u.hook_add(UC_HOOK_CODE,observe)
    delivered=0
    def deliver(holder):
        nonlocal delivered
        # Original callback construction and MBF56 copy, followed by an
        # explicit CAM_CAP_MGR actor receiving and dispatching that SAME job.
        # No scheduler wake or physical task execution is asserted.
        box=0x1b2f8cc+55*40
        assert get(box+0x24)==0
        assert run(0xa09b34,(holder,))['address']==STOP
        assert u.reg_read(R.UC_ARM_REG_R0)==1 and get(box+0x24)==1
        put(CONTEXT+0xc,1)
        got=n.run(0x408020,(0x408096,0x4ed710,0x4dd528,0x4ed150),
            ((R.UC_ARM_REG_R0,0x1a3aae0),(R.UC_ARM_REG_SP,STACK+0x1f00),
             (R.UC_ARM_REG_LR,STOP|1)),instruction_budget=50000)
        assert got['address']==BASE+0x408096 and get(box+0x24)==0
        assert not u.reg_read(R.UC_ARM_REG_CPSR)&0x80
        # Restore the caller fixture's dispatch-disabled context. These actors
        # are explicit model inputs, not one uninterrupted RTOS schedule.
        put(CONTEXT+0xc,0)
        delivered+=1
    def frame(i,tick,*,full=False,terminal=False,formal_index=None):
        at=0x35000000+i*0x7000
        got=run(0xa01858,(0x1a31f40,OWNER+0x200))
        assert got['address']==STOP and get(OWNER+0x200)==0
        holder=u.reg_read(R.UC_ARM_REG_R0);assert 0x1a31f40<=holder<0x1a3b000
        data=bytearray(b'\xa5'*0x6800)
        fields=((0,0xe75694),(4,1),(8,0),(12,0),(16,0),(20,0),
            (0x208,i),(0x20c,0),(0xb98,tick),(0x5adc,0x8400+i),(0x5c04,0),
            (0x66e8,3 if terminal else 2),(0x66ec,0),(0x66f0,0),(0x66f4,0),
            (0x66f8,0),(0x66fc,0),
            (0x6700,0),(0x6704,0),(0x6708,0),(0x670c,0),
            (0x6710,0),(0x6714,0),(0x6718,0),(0x5c10,0),(0x210,0x13),(0x5aa0,0),(0x5a30,0))
        for off,value in fields:struct.pack_into('<I',data,off,value)
        if terminal:
            for index in range(35):struct.pack_into('<I',data,0x5ad8+4*index,0xffffffff)
            struct.pack_into('<I',data,0x5aa8,0)
        u.mem_write(at,bytes(data));u.mem_write(holder,struct.pack('<I',at)+bytes(64))
        if not terminal:
            # Original S2 callback updates the reference under its real native
            # CPU lock. The physical S2 edge/timestamp remain explicit inputs.
            if full:
                assert run(0x36cfac,(i,tick))['address']==STOP
            put(at+0x5aa0,0x36000000)
            # Actual reference getter, then its separate post-clock consumer.
            # No clock return is synthesized as a native clock execution.
            got=n.run(0x392a3a,(0x69f488,),(
                (R.UC_ARM_REG_R4,at),(R.UC_ARM_REG_SP,STACK+0x1f00),
                (R.UC_ARM_REG_LR,STOP|1)))
            assert got['address']==BASE+0x69f488
            got=n.run(0x392a48,(0x392a88,),((R.UC_ARM_REG_R0,tick),))
            assert got['address']==BASE+0x392a88
            assert get(at+0x66ec)==(0 if full else 0xffffffff)
            assert get(at+0x66f0)==(tick if full else 0)
            # Original frame producer copies the actual three-entry reference
            # history and then clears it. Keep both operations in one slice.
            got=n.run(0x36d3b8,(0x36d3c6,),((R.UC_ARM_REG_R6,at),
                (R.UC_ARM_REG_SP,STACK+0x1f00)))
            assert got['address']==BASE+0x36d3c6 and get(0x1a45ca8)==0
            assert get(at+0x66f8)==int(full)
            if formal_index is not None:put(at+0x66ec,formal_index)
        if terminal:
            got=n.run(0xa05914,(0xa05922,),((R.UC_ARM_REG_R4,at),
                (R.UC_ARM_REG_SP,STACK+0x1f00)))
            assert got['address']==BASE+0xa05922 and get(0x1a45ca8)==0
            # The fixture's external Frame owner retains its actual reference
            # while the real input holder is returned. This does NOT certify
            # final Frame/RAW release or an empty processing pipeline.
            got=run(0x36bd50,(at,))
            assert got['address']==STOP and get(at+4)==2
        return at,holder
    cases=[]
    for kind in ('full','cancel','wrong_full_context'):
        reset(0);put(LOCK_TABLE+54*4,LOCK+0x80)
        assert run(0xa09cce)['address']==STOP
        assert run(0xa0195a)['address']==STOP
        assert run(0xa05d8e)['address']==STOP
        assert run(0xa09a8e,(0x1a3aae0,))['address']==STOP
        assert get(0x1a31f40+8)==500
        original_policy=(get(QUEUE+0x14),get(QUEUE+0x18))
        u.mem_write(lease,bytes(16));assert configure(1,500)==1
        assert (get(QUEUE+0x14),get(QUEUE+0x18))==(0,500)
        forwarded.clear();states=[]
        for i,tick in enumerate((10000000,10600000,11200000)):
            at,holder=frame(i,tick)
            deliver(holder)
            states.append(dict(stage='half_press_frame',counter=i,tick=tick,
                queued=get(QUEUE+12),state=get(QUEUE+0x1c),forwarded=list(forwarded)))
        assert get(QUEUE+12)==2 and len(forwarded)==1 and forwarded[0]['counter']==0 and not forwarded[0]['save']
        before=(bytes(u.mem_read(lease,16)),bytes(u.mem_read(QUEUE,0x34)))
        assert configure(2,0)==-16
        assert before==(bytes(u.mem_read(lease,16)),bytes(u.mem_read(QUEUE,0x34)))
        if kind!='cancel':
            # Explicit next captured-frame packet contains the ORIGINAL
            # S2 reference record format1/tick. Physical edge/timer omitted.
            at,holder=frame(3,11400000,full=True,
                formal_index=0xffffffff if kind=='wrong_full_context' else 0)
            deliver(holder)
            assert [f['counter'] for f in forwarded if f['save']]==([1,2] if kind=='wrong_full_context' else [1,2,3])
            assert (get(QUEUE+12),get(QUEUE+0x1c))==((1,1) if kind=='wrong_full_context' else (0,2))
            assert configure(2,0)==-16,'Empty queue is not an idle terminal state'
        # Separate native terminal-marker input. Upstream sensor stop,
        # marker allocation and physical final completion are not run.
        assert run(0x36d014,(3,))['address']==STOP
        at,holder=frame(4,11600000,terminal=True)
        deliver(holder)
        assert not get(QUEUE+12) and not get(QUEUE+0x1c)
        if kind=='cancel':
            assert [f['counter'] for f in forwarded]==[0,1,2]
            assert not any(f['save'] for f in forwarded)
        assert get(at+4)==1 and get(POOL+8)==500
        assert configure(2,0)==1
        assert (get(QUEUE+0x14),get(QUEUE+0x18))==original_policy
        # New generation follows genuine terminal empty/idle state. Reenter
        # retention,then cancel it with another original terminal dispatch.
        assert configure(3,500)==1
        at,holder=frame(5,20000000)
        deliver(holder)
        assert (get(QUEUE+12),get(QUEUE+0x1c))==(1,1)
        assert configure(4,0)==-16
        at,holder=frame(6,20200000,terminal=True)
        deliver(holder)
        assert not get(QUEUE+12) and not get(QUEUE+0x1c) and get(POOL+8)==500
        assert configure(4,0)==1 and (get(QUEUE+0x14),get(QUEUE+0x18))==original_policy
        cases.append(dict(case=kind,rolling_states=states,forwarded=list(forwarded),
            captured_frame_and_S2_inputs_are_fixtures=True,physical_exposure_end_unproven=True,
            original_S2_reference_callback_getter_and_frame_stores_executed=True,
            native_reference_history_copied_to_frame=True,clock_sample_is_explicit_input=True,
            native_queue_prune_reference_and_handoff_executed=True,native_sensor_or_writer_not_executed=True,
            holder_allocations_executed=True,terminal_holder_return_executed=True,
            terminal_Frame_external_fixture_owner_retains_one=True,processing_jobs_not_drained=True,
            native_policy_lease_config_restore_rearm_executed=True,empty_but_nonidle_restore_refused=True,
            second_cycle_retains_then_cancels=True,final_queue_empty_and_idle=True,
            original_policy_restored=original_policy,terminal_boundary_FILE=None))
    return dict(cases=cases,native_MBF56_callback_jobs_delivered=delivered,
        original_owner_constructor_binding_sender_receiver_dispatch_executed=True,
        receiver_actor_is_explicit_fixture=True,physical_precapture=False,camera_IO=False)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('cp','current-cp','zig','output'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();cp=a.cp.read_bytes();current=a.current_cp.read_bytes()
    assert hashlib.sha256(cp).hexdigest()==SPECS['a7c2-2.01']['sha256']
    elf=a.output.with_suffix('.lease.elf')
    compile_shared(a.zig,'thumb',elf,[Path(__file__).with_name('cp_retention_lease.c')])
    result=audit(cp,scenario=lambda *args:scenario(*args,lease_image=elf))
    for row in result['source_spans']:
        at=int(row['offset'],16);assert current[at:at+row['bytes']]==cp[at:at+row['bytes']]
    result.update(schema='OFFLINE_ORIGINAL_NATIVE_PRECAPTURE_QUEUE/1',current_native_spans_match=True)
    with a.output.open('x',encoding='utf-8') as f:json.dump(result,f,indent=2)
    print(len(result['cases']),'native rolling/full/cancel scenarios;no camera or physical timing claim')


if __name__=='__main__':main()
