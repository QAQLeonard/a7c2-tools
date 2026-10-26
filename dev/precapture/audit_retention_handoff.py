"""Original retention dequeue to full-frame pipeline handoff, offline only.

Executes original pool get/return,locks,conditional logging,parameter generation,
MBF send/receive and worker dispatch into the processing queue. Frame/holder,
task/queue inputs and logger mask are explicit synthetic state. The original virtual Frame drop executes after the develop worker receives
the holder,after the original add-reference leaf retained the Frame in the same state. Stop before holder-pool
return or executing the queued processing callback. Neither
enqueue nor dispatch is a successful writer,RAW lease or SD-card operation.
"""
import argparse
import hashlib
import json
import struct
from pathlib import Path

from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_WRITE
from unicorn import arm_const as R

from support.capture_native import NativeCapture,BASE,OWNER,STOP,words
from support.reference import SPECS

QUEUE,POOL=0x1a45c70,0x1a444f4
CONTEXT,LOCK=0x33000000,0x33001000
CPU_TABLE,LOCK_TABLE=0x1b30708,0x1b29194
FRAME,HOLDER=OWNER+0x1000,OWNER+0x9000
STACK=0x2c16000


def audit(cp):
    spec=SPECS['a7c2-2.01'];count=spec['task_count']
    descriptors=spec['task_names']-count*4-4-count*40
    stacks={136:(STACK,8192),137:(0x2c18000,8192),138:(0x2c1a000,16384)}
    for task,(base,size) in stacks.items():
        row=struct.unpack_from('<10I',cp,descriptors+(task-1)*40)
        assert row[4:6]==(size,base),'Original Task stack descriptor differs'
    n=NativeCapture(cp,cpu_model=R.UC_CPU_ARM_CORTEX_A9);u=n.u
    regions=((0x1a44000,0x2000),(0x1a4f000,0x4000),(0x1ac5000,0x1000),
             (0x1b1d000,8192),(0x1b2f000,4096),(0x1b85000,4096),
             (0x1a90000,4096),(0x2653000,4096),(0x1a69000,4096),
             (0x1a3f000,0x5000),(CONTEXT,0x5000),
             (CPU_TABLE&~4095,4096),(LOCK_TABLE&~4095,4096),(STACK,8192),
             (0x2c18000,8192),(0x2c1a000,16384))
    for at,size in regions:u.mem_map(at,size)
    # Original90 MBF descriptors name static RAM buffers. Map only their
    # declared pages;these are message storage,not an arbitrary RAM/pixel bank.
    pages=set()
    for i in range(90):
        _,maximum,size,address=struct.unpack_from('<4I',cp,0xeb12b8-BASE+i*16)
        assert address and 0<maximum<=size<=0x100000
        pages.update(range(address&~4095,(address+size+4095)&~4095,4096))
    added=[]
    for at in sorted(pages):
        if not any(a<=at and at+4095<=b for a,b,_ in u.mem_regions()):
            u.mem_map(at,4096);added.append((at,4096))
    regions=(*regions,*added)
    get=lambda at:int.from_bytes(u.mem_read(at,4),'little')
    put=lambda at,v:u.mem_write(at,words(v))
    spans=set();calls=[]
    def code(cpu,at,size,user):
        if BASE<=at<at+size<=BASE+len(cp):spans.add((at-BASE,size))
        if at in (BASE+0xa01c46,BASE+0xa01bb6,BASE+0xa3b61c):calls.append(hex(at-BASE))
    def access(cpu,kind,at,size,value,user):
        if BASE<=at<at+size<=BASE+len(cp):
            assert kind!=UC_MEM_WRITE,'No original image write in handoff audit'
            spans.add((at-BASE,size));return
        assert any(a<=at<at+size<=a+s for a,s in (
            *regions,(OWNER,0x10000),(0x40000000,0x10000),(0x1a53000,4096))),hex(at)
    u.hook_add(UC_HOOK_CODE,code)
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access)
    # Execute the original logger's filter branch,not a supplied logger return.
    n.external.remove(BASE+0xa3b61c)
    def run(at,args=(),stops=(),*,thumb=True):
        values=[*zip((R.UC_ARM_REG_R0,R.UC_ARM_REG_R1,R.UC_ARM_REG_R2,R.UC_ARM_REG_R3),args),
                (R.UC_ARM_REG_SP,STACK+0x1f00),(R.UC_ARM_REG_LR,STOP|1)]
        return n.run(at,stops,values,instruction_budget=50000,thumb=thumb)
    def reset(count=1,logger_mask=1):
        for at,size in regions:u.mem_write(at,bytes(size))
        u.mem_write(OWNER,bytes(0x10000));u.mem_write(0x1a533a4,bytes(0x100))
        put(CPU_TABLE,CONTEXT);put(0x1b30d30,CONTEXT+0x2000)
        put(CONTEXT,CONTEXT+0x2000+135*88);put(LOCK_TABLE+53*4,LOCK)
        u.reg_write(R.UC_ARM_REG_CPSR,0x13)
        assert run(0xa09cce)['address']==STOP
        assert run(0xa0c46a)['address']==STOP
        # Whole original constructor binds both Tasks and their static node/
        # pipeline pools. It contains no native calls or task creation.
        assert run(0xa08e2c)['address']==STOP
        # Original metadata/Task constructor prefix. The first atexit/service
        # registration call remains a boundary;no return from it is invented.
        assert run(0xa2160a,stops=(0xa219ba,))['address']==BASE+0xa219ba
        assert get(0x1a3f45c+0x14)==137 and get(0x1a3f45c+0x18)==57
        # Whole original initializer uses all90 original static MBF descriptors.
        # No heap allocator or scheduler return is supplied.
        assert run(0x4e4280,thumb=False)['address']==STOP
        assert get(POOL+8)==500
        nodes=[]
        for i in range(count):
            assert run(0xa01c46,(POOL,OWNER+0x100))['address']==STOP
            assert get(OWNER+0x100)==0
            nodes.append(u.reg_read(R.UC_ARM_REG_R0))
        assert len(set(nodes))==count and get(POOL+8)==500-count
        head=QUEUE+4
        put(QUEUE+4,nodes[0] if nodes else head);put(QUEUE+8,nodes[-1] if nodes else head)
        put(QUEUE+12,count);put(QUEUE+0x1c,2)
        put(QUEUE+0x24,201);u.mem_write(QUEUE+0x2c,b'\1\0')
        for i,node in enumerate(nodes):
            put(node,nodes[i+1] if i+1<count else head)
            put(node+4,nodes[i-1] if i else head)
            put(node+8,HOLDER+i*68);put(HOLDER+i*68,FRAME+i*0x7000)
        # Only the first frame is inspected/forwarded. A second frame's bytes
        # are not required when it remains queued,so never invent its metadata.
        frame=bytearray(b'\xa5'*0x6800)
        for at,v in ((0x208,100),(0x5adc,0xce2a),(0x5c04,3),(0x6710,0),(0x6714,0),(0x6718,0)):
            struct.pack_into('<I',frame,at,v)
        u.mem_write(FRAME,bytes(frame))
        u.mem_write(0x1ac5e6e,struct.pack('<H',logger_mask))
        calls.clear()
        return nodes,bytes(frame)
    cases=[];pipeline=[]
    for count in (1,2):
        for discard in (0,1):
            nodes,before=reset(count)
            # Start from an explicit one-reference full Frame and execute the
            # ORIGINAL add-reference leaf before handing this holder onward.
            put(FRAME,0xe75694);put(FRAME+4,1)
            for offset in (8,12,16,20):put(FRAME+offset,0)
            put(LOCK_TABLE+54*4,LOCK+0x80)
            reference=n.run(0x36bd50,(),((R.UC_ARM_REG_R0,FRAME),
                (R.UC_ARM_REG_SP,STACK+0x1f00),(R.UC_ARM_REG_LR,STOP|1)),
                instruction_budget=50000)
            assert reference['address']==STOP and get(FRAME+4)==2
            assert get(LOCK+0x80)==get(CONTEXT+0x10)==0
            assert not u.reg_read(R.UC_ARM_REG_CPSR)&0x80
            before=bytes(u.mem_read(FRAME,0x6800))
            got=run(0x372418,(QUEUE,discard),(0x37dd28,0xa3aed0))
            assert got['address']==BASE+0x37dd28 and got['args'][0]==HOLDER
            assert get(QUEUE+12)==count-1 and get(POOL)==nodes[0]
            assert get(POOL+8)==501-count and get(LOCK)==get(CONTEXT+0x10)==0
            assert not u.reg_read(R.UC_ARM_REG_CPSR)&0x80
            expected=bytearray(before);expected[0x6710]=int(not discard)
            if not discard:
                struct.pack_into('<I',expected,0x6714,201)
                struct.pack_into('<I',expected,0x6718,100)
            assert bytes(u.mem_read(FRAME,0x6800))==bytes(expected)
            assert get(HOLDER)==FRAME and get(FRAME+0x5adc)==0xce2a
            assert calls==['0xa01bb6']+['0xa3b61c']*(1 if discard else 2)
            cases.append(dict(initial_count=count,discard=bool(discard),
                native_node_return_and_locks_executed=True,
                original_conditional_logger_executed=True,logger_mask_input=1,
                same_holder_and_frame_forwarded=True,RAW_ID_preserved=True,
                save_flag=int(not discard),queued_remaining=count-1,
                stopped_before_parameter_generation=True,durable_save=False))
            # Separate explicit frame-mode/optional-metadata inputs. Execute
            # the whole original parameter generator and phase6 constructor;
            # missing optional metadata is handled by the real NULL guard.
            for at,v in ((0x5c10,0),(0x210,0x13),(0x5aa0,0),(0x5a30,0)):
                put(FRAME+at,v)
            holder_before=get(HOLDER)
            got=n.run(0x37dd28,(0x407f1c,0xa3aed0),instruction_budget=50000)
            assert got['address']==BASE+0x407f1c
            assert get(HOLDER)==holder_before==FRAME and get(FRAME+0x5adc)==0xce2a
            assert got['args'][0]==0x1a3f45c and got['args'][2:]==[HOLDER,0]
            assert get(HOLDER+0x20)==6 and bytes(u.mem_read(HOLDER+0x27,1))==b'\0'
            index=get(FRAME+0x5a98);table=get(FRAME+0x5a9c)
            assert table==get(0x110f2ec+index*4) and table
            job=list(struct.unpack('<5I',u.mem_read(got['args'][1],20)))
            assert job==[0xb10e09,0,0xb10265,0,0]
            pipeline.append(dict(discard=bool(discard),initial_count=count,
                original_parameter_generator_executed=True,
                derived_table_index=index,derived_table_pointer=hex(table),
                original_optional_metadata_NULL_guard_executed=True,
                same_holder_and_RAW_ID_preserved=True,phase=6,
                enqueue_recipient=hex(got['args'][0]),frozen_job=job,
                stopped_before_OS_enqueue=True,durably_saved=False))
            # Continue the SAME pending enqueue with its actual stack payload.
            # The original nonblocking MBF sender copies the28-byte job into
            # buffer57. No receiver/wakeup/scheduler is simulated here.
            mbf=0x1b2f8cc+56*40
            assert get(mbf+0x24)==0 and get(mbf+8)==0xeb12b8+56*16
            assert get(mbf+0x14)==0x26533dc
            got=n.run(0x407f1c,(0x4ed710,0x4dd528),instruction_budget=50000)
            assert got['address']==STOP and u.reg_read(R.UC_ARM_REG_R0)==1
            assert get(mbf+0x24)==1 and get(mbf+0x18)==224
            assert get(0x26533dc)==28
            payload=bytes(u.mem_read(0x26533e0,28))
            assert struct.unpack('<7I',payload)==(*job,HOLDER,0)
            assert get(HOLDER)==FRAME and get(FRAME+0x5adc)==0xce2a
            assert get(0x1b859dc)==0 and not u.reg_read(R.UC_ARM_REG_CPSR)&0x80
            pipeline[-1].update(stopped_before_OS_enqueue=False,
                original_nonblocking_MBF_send_executed=True,enqueue_accepted=True,
                destination_task=137,destination_MBF=57,
                queued_payload_bytes=28,native_writer_executed=False)
            callback=(get(HOLDER+0x14)&~1)-BASE
            assert 0<=callback<len(cp)
            # Explicit receiver actor: source-defined task137,not a claimed
            # RTOS task switch. Run the actual worker,receive and dispatch;
            # the already queued buffer requires no invented scheduler wake.
            put(CONTEXT,CONTEXT+0x2000+136*88)
            before_mbf=bytes(u.mem_read(mbf,40))
            u.mem_write(OWNER+0x200,b'\xa5'*28)
            refused=run(0x4e5998,(57,OWNER+0x200,0),thumb=False)
            assert refused['address']==STOP and u.reg_read(R.UC_ARM_REG_R0)==0xffffffe7
            assert bytes(u.mem_read(mbf,40))==before_mbf
            assert bytes(u.mem_read(OWNER+0x200,28))==b'\xa5'*28
            put(CONTEXT+0xc,1)  # Explicit dispatch-enabled receiver-task input.
            backend=get(get(HOLDER+4)+4)
            backend_task=get(backend+0x14);backend_mbf=get(backend+0x18)
            assert 1<=backend_mbf<=90
            backend_box=0x1b2f8cc+(backend_mbf-1)*40
            assert get(backend_box+0x24)==0
            got=n.run(0x408020,(0x408096,0x4ed710,0x4dd528,0x4ed150),
                ((R.UC_ARM_REG_R0,0x1a3f45c),(R.UC_ARM_REG_SP,0x2c19f00),
                 (R.UC_ARM_REG_LR,STOP|1)),instruction_budget=50000)
            assert got['address']==BASE+0x408096, (hex(got['address']),hex(callback))
            assert get(HOLDER)==FRAME
            assert get(mbf+0x24)==0 and get(mbf+0x18)==256
            assert get(0x1b859dc)==0 and not u.reg_read(R.UC_ARM_REG_CPSR)&0x80
            assert get(0x1a442b4+0x1c)==1
            assert bytes(u.mem_read(0x1a442b4+0x2d,1))==b'\1'
            assert get(backend_box+0x24)==1
            task_names=SPECS['a7c2-2.01']['task_names']
            name_at=struct.unpack_from('<I',cp,task_names+(backend_task-1)*4)[0]-BASE
            name=cp[name_at:cp.index(0,name_at)].decode('ascii')
            pipeline[-1].update(original_worker_receive_and_dispatch_executed=True,
                callback_FILE=hex(callback),callback_executed=False,
                queued_remaining_after_receive=0,same_holder_received=True,
                receiver_actor_is_explicit_fixture=True,
                processing_jobs_queued=1,processing_active=1,
                native_receiver_executed=True,disabled_dispatch_refused_without_consumption=True,
                original_holder_delegate_executed=True,
                delegated_processing_task=backend_task,delegated_processing_name=name,
                delegated_processing_MBF=backend_mbf,delegated_jobs_queued=1,
                actual_backend_or_writer_execution=False)
            assert (backend_task,backend_mbf,name)==(138,58,'CAM_DEVELOP1')
            put(CONTEXT,CONTEXT+0x2000+137*88)
            got=n.run(0x408020,(0x366dd8,0x4ed710,0x4dd528,0x4ed150),
                ((R.UC_ARM_REG_R0,backend),(R.UC_ARM_REG_SP,0x2c1df00),
                 (R.UC_ARM_REG_LR,STOP|1)),instruction_budget=50000)
            assert got['address']==BASE+0x366dd8
            assert u.reg_read(R.UC_ARM_REG_R4)==HOLDER and get(HOLDER)==FRAME
            assert get(backend_box+0x24)==0 and get(FRAME+0x5adc)==0xce2a
            assert get(0x1b859dc)==0 and not u.reg_read(R.UC_ARM_REG_CPSR)&0x80
            # Explicit extra retained FULL Frame reference survives recycling
            # of the original pipeline's input holder. Execute real virtual
            # drop and lock/query helpers; stop before holder-pool return.
            # The actual native add-reference ran earlier in this same model;
            # no reference is acquired on hardware by this offline audit.
            frame_before=bytes(u.mem_read(FRAME,0x6800))
            put(LOCK_TABLE+54*4,LOCK+0x80)
            got=n.run(0x366dd8,(0xa018fe,0x4ed710,0x4dd528,0x4ed150),
                instruction_budget=50000)
            assert got['address']==BASE+0xa018fe
            assert got['args'][:2]==[0x1a31f40,HOLDER]
            expected=bytearray(frame_before);struct.pack_into('<I',expected,4,1)
            assert bytes(u.mem_read(FRAME,0x6800))==bytes(expected)
            assert get(HOLDER)==FRAME and get(FRAME+0x5adc)==0xce2a
            assert get(LOCK+0x80)==get(CONTEXT+0x10)==0
            assert not u.reg_read(R.UC_ARM_REG_CPSR)&0x80
            pipeline[-1].update(original_virtual_Frame_drop_executed=True,
                original_Frame_add_reference_executed_before_handoff=True,
                extra_retained_Frame_reference_survives=True,
                Frame_refs_before=2,Frame_refs_after=1,
                original_RAW_handle_preserved_after_input_holder_drop=True,
                original_Frame_destructor_not_entered=True,
                stopped_before_holder_pool_return=True)
            pipeline[-1].update(develop_worker_receive_and_dispatch_executed=True,
                delegated_holder_release_uses_same_holder=True,
                delegated_jobs_remaining=0,stopped_before_deferred_frame_drop=True,
                deferred_holder_release_is_not_writer_completion=True)
    nodes,before=reset(1,logger_mask=16)
    got=run(0x372418,(QUEUE,0),(0x37dd28,0xa3aed0))
    assert got['address']==BASE+0xa3aed0 and get(QUEUE+12)==0
    assert get(POOL+8)==500 and get(HOLDER)==FRAME
    cases.append(dict(case='enabled_logger_is_real_boundary',
        node_already_returned=True,holder_still_owned=True,pipeline_not_entered=True,
        native_logger_output_not_stubbed=True))
    reset(0)
    before=bytes(u.mem_read(QUEUE,0x34))
    got=run(0x372418,(QUEUE,0),(0x37dd28,0xa3aed0,0xa3c57a))
    assert got['address']==BASE+0xa3c57a and bytes(u.mem_read(QUEUE,0x34))==before
    cases.append(dict(case='empty_queue_assertion_not_handoff',queue_unchanged=True))
    return dict(cases=cases,pipeline_handoffs=pipeline,source_Task_stacks=stacks,
        source_spans=[dict(offset=hex(a),bytes=s) for a,s in sorted(spans)],
        findings=['The original queue forwards the SAME full holder/frame after returning its queue node',
            'Discard also reenters processing with save flag clear;it is not a direct frame destructor',
            'Parameter generation37dd28 precedes phase6 pipeline reentrya086ca',
            'RAW handle preservation is not RAW ownership,processing completion or durable saving'],
        logger_filter_and_frame_inputs_are_synthetic=True,
        OS_enqueue_executed=True,native_receive_executed=True,
        actual_RTOS_scheduling_executed=False,native_writer_executed=False,
        full_frame_and_task_context_are_synthetic=True,physical_precapture=False,
        limits=['Logger categories2/4 are excluded by an explicit fixture mask;active logging is a separate stop',
            'Frame mode13/optional NULL metadata and task contexts are explicit inputs,not camera observations',
            'Receiver dispatch starts a separate137 actor;no physical RTOS task switch is claimed',
            'The native worker queues a processing job BEFORE recycling its input holder',
            'Original Frame add/drop/locks execute;initial one-reference Frame and task actors are explicit fixtures',
            'Holder-pool return,queued processing callback,RAW ownership,SD writer and durability remain unexecuted'])


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('cp','current-cp','output'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();cp=a.cp.read_bytes();current=a.current_cp.read_bytes()
    assert hashlib.sha256(cp).hexdigest()==SPECS['a7c2-2.01']['sha256']
    d=audit(cp)
    for s in d['source_spans']:
        at=int(s['offset'],16);assert current[at:at+s['bytes']]==cp[at:at+s['bytes']]
    d.update(schema='OFFLINE_NATIVE_RETENTION_HANDOFF/1',camera_io=False,current_FILE_spans_match=True)
    with a.output.open('x',encoding='utf-8') as f:json.dump(d,f,indent=2)
    print(len(d['cases']),'original handoff cases passed;no native writer or camera IO')


if __name__=='__main__':main()
