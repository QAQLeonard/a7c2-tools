"""Original Frame final delegate, RAW return and object-pool reuse.

Frame-pool backing/TCBs are explicit offline fixtures. Native 36 critical
sections and 0e semaphore bookkeeping execute. Heap, diagnostics, same-task
scheduler and IPC transport are actors; IPC calls the ORIGINAL DMM release
and uses its actual result. Neither Frame cleanup nor pool return is an actor.
"""
import argparse,json,struct
from pathlib import Path
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_HOOK_MEM_INVALID
from unicorn import arm_const as R
from support.backing_config import audit,REGIONS
from support.build import compile_shared
from support.elf import image_loader,MEM,STACK,STOP
from verify_cp_native_hook_pipeline import layout

BASE,POOL,MANAGER=0x108000,0x110ec44,0x110ec34
ARENA,CONTEXT,TASK=0x38000000,0x31000000,0x31002000
LOCK36,LOCK6C=0x31001000,0x31001100
SEM=0x1b29a48+13*20


def verify(zig,cp_path,config,out):
    out.mkdir(exist_ok=False);root=Path(__file__).parent
    raw=cp_path.read_bytes();saved={}
    def allocated(n,handle):
        saved['handle']=handle
        saved['regions']=[(a,bytes(n.u.mem_read(a,s)))for a,s in REGIONS]
        saved['diagnostic']=bytes(n.u.mem_read(0x120614c,2))
        return dict(handle=handle)
    seed=out.parent/'frame-allocator-seed'
    if (seed/'complete.json').exists():
        cached=json.loads((seed/'complete.json').read_text(encoding='utf-8-sig'))
        saved['handle']=cached['handle'];saved['diagnostic']=bytes.fromhex(cached['diagnostic'])
        saved['regions']=[(a,(seed/(hex(a)+'.bin')).read_bytes())for a,size in REGIONS]
        allocation=cached['allocation']
    else:
        allocation=audit(raw,config.read_bytes(),allocation_probe=allocated)
        seed.mkdir(exist_ok=False)
        for a,data in saved['regions']:(seed/(hex(a)+'.bin')).write_bytes(data)
        (seed/'complete.json').write_text(json.dumps(dict(handle=saved['handle'],
            diagnostic=saved['diagnostic'].hex(),allocation=allocation)),encoding='utf-8')
    elf=out/'current-parameter-bindings.elf'
    compile_shared(zig,'arm',elf,[root/'cp_parameter_bindings.c',root/'cp_native_parameter_sync.c'])
    names=('pc_parameter_bind_header','pc_parameter_bind_auxiliary','pc_parameter_native_enter','pc_parameter_native_leave')
    u,syms=image_loader(elf,'arm',names,cpu_model=R.UC_CPU_ARM_CORTEX_A15)
    _,fields=layout(elf,'pc_parameter_bindings')
    def map_write(a,data):
        for page in range(a&~4095,(a+len(data)+4095)&~4095,4096):
            if not any(lo<=page<=hi for lo,hi,_ in u.mem_regions()):u.mem_map(page,4096)
        u.mem_write(a,data)
    map_write(BASE,raw)
    for a,data in saved['regions']:map_write(a,data)
    map_write(0x120614c,saved['diagnostic'])
    for a,s in((ARENA,0x67b8*12+4096),(CONTEXT,0x4000),(0x1b29000,8192),
               (0x1b30000,8192),(0x1b85000,4096),(0x1a53000,4096),(MEM+0x1000,4096),
               (STACK+0x4000,0x6000)):
        if not any(lo<=a and a+s-1<=hi for lo,hi,_ in u.mem_regions()):map_write(a,bytes(s))
    def put(a,*v):u.mem_write(a,struct.pack('<'+'I'*len(v),*(x&0xffffffff for x in v)))
    def word(a):return struct.unpack('<I',u.mem_read(a,4))[0]
    def registers():return [u.reg_read(r)for r in(R.UC_ARM_REG_R0,R.UC_ARM_REG_R1,R.UC_ARM_REG_R2,R.UC_ARM_REG_R3)]
    # Explicit single running task; no contention or other runnable task.
    put(0x1b30708,CONTEXT);put(CONTEXT,TASK,TASK);put(CONTEXT+0xc,1)
    put(0x1b29194+53*4,LOCK36);put(0x1b29194+107*4,LOCK6C)
    put(SEM,SEM,SEM,CONTEXT+0x3000,0,0);put(CONTEXT+0x3000,0)
    u.reg_write(R.UC_ARM_REG_CPSR,0x13)
    u.cpr_write(15,0,1,0,2,0,False,0xf00000)
    u.reg_write(R.UC_ARM_REG_FPEXC,0x40000000)
    events=[];pending={};heap={};next_heap=MEM+0x1000
    returned=set();active=set();seen=[];scheduler_calls=0
    def actor(cpu,a,size,_):
        nonlocal next_heap,scheduler_calls
        args=registers();value=0
        if a in(0x473f24,0x473fd8,0xb0f356,0xb0f988,0x5e6d8c,0x5e7814,0xc1ebd6,0xc1f46c):
            events.append(dict(site=hex(a),args=[hex(v)for v in args],pool_free=word(POOL+8),RAW_free=word(0x22b4730)))
            seen.append(a)
        if a in(0x510fdc,0x511660):
            pending.update(site=a,args=args,context=cpu.context_save());cpu.emu_stop();return
        if a==0xb4457a:pass # Original diagnostic only, never an operation result.
        elif a==0xb4361c:pass # Original trace-only endpoint.
        elif a==0x5f5710:
            assert word(CONTEXT)==word(CONTEXT+4)==TASK
            assert word(TASK+0x54)==0 and word(SEM+0xc)==0
            scheduler_calls+=1
        elif a==0x618aec:
            assert word(LOCK36)==word(CONTEXT+0x10)==0
            value=next_heap;next_heap+=0x100;heap[value]=args[0]
            events.append(dict(actor='metadata_allocate',address=hex(value),bytes=args[0]))
        elif a==0x618b8c:
            assert word(LOCK36)==word(CONTEXT+0x10)==0 and args[0]in heap
            del heap[args[0]];events.append(dict(actor='metadata_free',address=hex(args[0])))
        else:return
        cpu.reg_write(R.UC_ARM_REG_R0,value);cpu.reg_write(R.UC_ARM_REG_PC,cpu.reg_read(R.UC_ARM_REG_LR))
    def access(cpu,kind,a,size,value,_):
        frame=next((f for f in active if f<=a<f+0x67b8),None)
        if frame is None:return
        pc=cpu.reg_read(R.UC_ARM_REG_PC)
        if kind==17 and a==frame and pc==0xb0f9b0:returned.add(frame)
        elif frame in returned:raise AssertionError('Frame access after native pool return '+hex(pc)+' '+hex(a))
    def fault(cpu,kind,a,size,value,_):
        (out/'fault.json').write_text(json.dumps(dict(PC=hex(cpu.reg_read(R.UC_ARM_REG_PC)),
            LR=hex(cpu.reg_read(R.UC_ARM_REG_LR)),address=hex(a),size=size),indent=2),encoding='utf-8');return False
    u.hook_add(UC_HOOK_CODE,actor);u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access);u.hook_add(UC_HOOK_MEM_INVALID,fault)
    def execute(at,*args,sp=STACK+0x8000,stop=STOP):
        pending.clear()
        for r,v in zip((R.UC_ARM_REG_R0,R.UC_ARM_REG_R1,R.UC_ARM_REG_R2,R.UC_ARM_REG_R3),args):u.reg_write(r,v)
        u.reg_write(R.UC_ARM_REG_SP,sp);u.reg_write(R.UC_ARM_REG_LR,STOP)
        try:u.emu_start(at,stop,count=250000)
        except Exception:
            (out/'execution-state.json').write_text(json.dumps(dict(entry=hex(at),PC=hex(u.reg_read(R.UC_ARM_REG_PC)),
                LR=hex(u.reg_read(R.UC_ARM_REG_LR)),registers=[hex(v)for v in registers()],events=events[-15:]),indent=2),encoding='utf-8');raise
        if pending:return dict(pending)
        assert u.reg_read(R.UC_ARM_REG_PC)==stop,hex(u.reg_read(R.UC_ARM_REG_PC))
        return u.reg_read(R.UC_ARM_REG_R0)
    # Original post-mapping pool initialization. Backing address/size and handle
    # are declared fixtures; the resource-query IPC that normally supplies them
    # has not executed. The native stride and free-list construction do execute.
    put(POOL+0xc,0x1234);put(MANAGER,2)
    put(STACK+0x8000+0x28,12*0x67b8)
    u.reg_write(R.UC_ARM_REG_R9,POOL);u.reg_write(R.UC_ARM_REG_R8,12)
    execute(0x479601,ARENA,stop=0x479652)
    assert word(POOL+4)==word(POOL+8)==12 and word(POOL+0x10)==ARENA
    anchor=execute(0xb0f905,POOL,MEM+0x300)
    assert anchor==ARENA and word(POOL+8)==11
    put(MEM+fields['memory'],0x618aec,0x618b8c)
    put(MEM+fields['sync'],syms['pc_parameter_native_enter'],syms['pc_parameter_native_leave'])
    handle=saved['handle'];cycles=[]
    for cycle,has_parent in enumerate((False,True)):
        if cycle:
            put(MEM+0x300,-1)
            assert execute(0x5ee6f0,0x6c)==0
            assert execute(0xc1e45b,0x5056e,0x31,MEM+0x300)==0
            assert execute(0x5ee8a8,0x6c)==0
            handle=word(MEM+0x300)
        frame=execute(0xb0f905,POOL,MEM+0x300)
        assert frame and frame!=anchor
        active.add(frame);returned.discard(frame);u.mem_write(frame,bytes(0x67b8))
        for j in range(35):put(frame+0x5ad8+j*4,-1)
        put(frame,0xe75694);put(frame+4,1);put(frame+0x5adc,handle)
        # Original production delegate constructor from b0d8da..b0d8f4,
        # followed by the original Frame constructor's 20-byte delegate copy.
        u.reg_write(R.UC_ARM_REG_R5,0)
        execute(0xb0d8db,stop=0xb0d8f4)
        source=STACK+0x8000+0x54
        u.reg_write(R.UC_ARM_REG_R11,frame);u.reg_write(R.UC_ARM_REG_R9,source)
        execute(0x473b7b,stop=0x473b8a)
        delegate=bytes(u.mem_read(frame+8,16))
        assert struct.unpack('<4I',delegate)==(0xb0dd61,0,0x473f25,0)
        parent=0
        if has_parent:
            parent=execute(0xb0f905,POOL,MEM+0x300)
            active.add(parent);returned.discard(parent);u.mem_write(parent,bytes(0x67b8))
            put(parent,0xe756b8);put(parent+4,1)
            put(parent+8,0xb0dd85,0,0x473fd9,0)
            for j in range(9):put(parent+0x52e8+j*4,-1)
            put(frame+0x5aa0,parent)
            assert execute(syms['pc_parameter_bind_auxiliary'],MEM,parent,17)==0
        assert execute(syms['pc_parameter_bind_header'],MEM,frame,1)==0
        assert word(MEM+fields['headers'])==1+has_parent
        execute(0x473d51,frame);assert word(frame+4)==2
        before=word(POOL+8);mark=len(events)
        execute(0x473df5,frame)
        assert word(frame+4)==1 and word(POOL+8)==before and word(0x22b4730)==1022
        assert not any(x.get('site')in('0x473f24','0xb0f356')for x in events[mark:])
        response=execute(0x473df5,frame)
        transfers=0
        while isinstance(response,dict):
            assert response['site']==0x510fdc,'Unexpected pool-backing release'
            requested=response['args'];assert requested[:3]==[handle,0,5]
            caller=response['context']
            # Explicit IPC scheduling actor. DMM executes in its own task
            # continuation and stack, with native 6c acquisition/release.
            assert execute(0x5ee6f0,0x6c,sp=STACK+0x5000)==0
            result=execute(0xc1ebd7,handle,sp=STACK+0x5000)
            assert result==0 and word(0x22b4730)==1023
            assert execute(0x5ee8a8,0x6c,sp=STACK+0x5000)==0
            u.context_restore(caller);u.reg_write(R.UC_ARM_REG_R0,result)
            continuation=u.reg_read(R.UC_ARM_REG_LR)
            pending.clear();u.reg_write(R.UC_ARM_REG_PC,continuation)
            u.emu_start(continuation,STOP,count=250000)
            response=dict(pending)if pending else u.reg_read(R.UC_ARM_REG_R0)
            transfers+=1
        assert u.reg_read(R.UC_ARM_REG_PC)==STOP
        assert transfers==1 and word(POOL+8)==11 and word(0x22b4730)==1023
        assert frame in returned and (not parent or parent in returned)
        assert not heap and word(MEM+fields['headers'])==word(MEM+fields['first'])==0
        assert word(LOCK36)==word(LOCK6C)==word(CONTEXT+0x10)==word(SEM+0xc)==word(TASK+0x54)==0
        for key in(0x473f24,0xb0f356,0xb0f988):assert key in seen
        cycles.append(dict(cycle=cycle,frame=hex(frame),parent=hex(parent),RAW_handle=handle,
            native_final_delegate=hex(0x473f24),parent_delegate=hex(0x473fd8)if parent else None,
            RAW_free=word(0x22b4730),Frame_pool_free=word(POOL+8),one_RAW_drop=True,
            original_pool_return_and_reuse=True,metadata_outstanding=len(heap)))
        # Returned memory can be reused only after all native cleanup returned.
        active.discard(frame);active.discard(parent)
    report=dict(schema='ORIGINAL_FRAME_FINAL_CLEANUP/1',camera_IO=False,cycles=cycles,
        actual_current_binding_code_executed=True,original_final_delegates_executed=True,
        original_DMM_backing_return_executed=True,original_Frame_pool_push_pop_executed=True,
        original_context_locks_and_semaphore_bookkeeping_executed=True,no_Frame_access_after_return=True,
        original_native_pool_initialization_postmapping_slice=True,Frame_pool_backing_and_TCB_are_fixtures=True,
        pool_backing_remains_owned_by_explicit_anchor=True,scheduler_same_task_actor_calls=scheduler_calls,
        actors=['metadata heap','diagnostic/trace output','same-task OS reschedule','IPC request transport'],
        original_frame_constructor_only_delegate_copy_slice=True,sensor_pixels_or_valid_photo_saved=False,
        complete_native_precapture=False,allocation=allocation,events=events)
    (out/'report.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    return dict(cycles=cycles,complete_native_precapture=False)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in('zig','cp','config','output'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();print(json.dumps(verify(a.zig,a.cp,a.config,a.output),indent=2))
