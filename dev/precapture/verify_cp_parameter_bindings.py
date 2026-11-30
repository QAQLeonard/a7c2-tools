"""Run the compiled enable-field binding through original C2 DropReference.

Native counter/delegate code executes. Heap, context locks and final pool
return are explicit actors. No camera, pixels or extra image refs exist.
"""
import argparse,itertools,json,struct
from pathlib import Path
from unicorn import UC_HOOK_CODE
from unicorn import arm_const as R
from support.build import compile_shared
from support.elf import image_loader,MEM,STACK,STOP
from verify_cp_native_hook_pipeline import layout

FRAME,CALLBACK,CHILD=0x38000000,0x39000000,0x3a000000

def verify(zig,cp,out):
    out.mkdir(exist_ok=False);root=Path(__file__).parent
    elf=out/'parameter-bindings.elf';compile_shared(zig,'arm',elf,
        [root/'cp_parameter_bindings.c',root/'cp_native_parameter_sync.c',root/'cp_native_timeshift_auxiliary.c'])
    names=('pc_parameter_capture','pc_parameter_snapshot','pc_parameter_bind_header',
        'pc_parameter_header_enabled','pc_parameter_native_enter','pc_parameter_native_leave',
        'pc_parameter_bind_auxiliary','pc_parameter_read_auxiliary',
        'pc_parameter_store_pressure','pc_parameter_read_pressure',
        'pc_parameter_store_allocated_count','pc_parameter_allocated_count',
        'pc_parameter_prepared_count_store','pc_parameter_prepared_count_take',
        'pc_timeshift_store_auxiliary','pc_timeshift_construct_auxiliary')
    u,symbols=image_loader(elf,'arm',names);_,fields=layout(elf,'pc_parameter_bindings')
    raw=cp.read_bytes();u.mem_map(0x108000,(len(raw)+4095)&~4095);u.mem_write(0x108000,raw)
    u.mem_map(0x1a53000,4096);u.mem_map(CALLBACK,4096);u.mem_map(CHILD,0x7000)
    for page in (MEM+0x1000,MEM+0x5000):
        if not any(lo<=page<=hi for lo,hi,_ in u.mem_regions()):u.mem_map(page,4096)
    s=dict(selector=0,depth=0,allocations={},allocated=0,freed=0,callbacks=0,pool=0,
        next_heap=MEM+0x1000,original=(),receiver=0,fail_allocate=False)
    def put(at,value):u.mem_write(at,struct.pack('<I',value))
    def word(at):return struct.unpack('<I',u.mem_read(at,4))[0]
    def actor(cpu,address,size,_):
        a=[cpu.reg_read(x) for x in (R.UC_ARM_REG_R0,R.UC_ARM_REG_R1)]
        if address==0x5f267c:value=s['selector']
        elif address in (0x5ee5a0,0x5ee450):
            assert a[0]==0x36 and s['depth']==0
            assert address==(0x5ee5a0 if s['selector']==1 else 0x5ee450)
            s['depth']=1;value=0
        elif address in (0x5ee988,0x5ee8a8):
            assert a[0]==0x36 and s['depth']==1
            assert address==(0x5ee988 if s['selector']==1 else 0x5ee8a8)
            s['depth']=0;value=0
        elif address==0x618aec:
            assert not s['depth']
            if s['fail_allocate']:value=0
            else:
                value=s['next_heap'];s['next_heap']+=0x100
                s['allocations'][value]=a[0];s['allocated']+=1
        elif address==0x618b8c:
            assert not s['depth'] and a[0] in s['allocations']
            del s['allocations'][a[0]];s['freed']+=1;value=0
        elif address==CALLBACK:
            assert not s['depth'] and a==[s['receiver'],FRAME]
            assert tuple(struct.unpack('<4I',cpu.mem_read(FRAME+8,16)))==s['original']
            assert word(FRAME+4)==0 and word(MEM+fields['headers'])==0
            s['callbacks']+=1;value=0x12345678
        elif address==0xb0f356:
            assert not s['depth'] and a[0]==FRAME and word(FRAME+4)==0
            assert tuple(struct.unpack('<4I',cpu.mem_read(FRAME+8,16)))==s['original']
            s['pool']+=1;cpu.mem_unmap(FRAME,0x7000);value=0
        else:return
        cpu.reg_write(R.UC_ARM_REG_R0,value);cpu.reg_write(R.UC_ARM_REG_PC,cpu.reg_read(R.UC_ARM_REG_LR))
    u.hook_add(UC_HOOK_CODE,actor)
    def run(entry,*args):
        for reg,value in zip((R.UC_ARM_REG_R0,R.UC_ARM_REG_R1,R.UC_ARM_REG_R2,R.UC_ARM_REG_R3),args):u.reg_write(reg,value)
        u.reg_write(R.UC_ARM_REG_SP,STACK+0x3000);u.reg_write(R.UC_ARM_REG_LR,STOP)
        u.emu_start(entry,STOP,count=10000);assert u.reg_read(R.UC_ARM_REG_PC)==STOP
        assert s['depth']==0
        return u.reg_read(R.UC_ARM_REG_R0)
    def fn(name,*args):return run(symbols[name],*args)
    cases=[]
    for selector,delegate,enabled,replace,metadata in itertools.product((0,1,2),('direct','virtual','empty'),(0,1),(False,True),('header','auxiliary','both')):
        s.update(selector=selector,depth=0,allocations={},allocated=0,freed=0,callbacks=0,pool=0,next_heap=MEM+0x1000,fail_allocate=False)
        u.mem_write(MEM,bytes(0x400));u.mem_write(0x1a53000,bytes(4096));u.mem_map(FRAME,0x7000)
        put(MEM+fields['memory'],0x618aec);put(MEM+fields['memory']+4,0x618b8c)
        put(MEM+fields['sync'],symbols['pc_parameter_native_enter']);put(MEM+fields['sync']+4,symbols['pc_parameter_native_leave'])
        put(FRAME,0xe756b8 if metadata=='auxiliary' else 0xe75694);put(FRAME+4,2)
        original=(CALLBACK|1,0,1,0);s['receiver']=FRAME+8
        if delegate=='virtual':
            original=(4,(0x200<<1)|1,0,1);s['receiver']=FRAME+0x208
            put(FRAME+0x208,MEM+0x5000);put(MEM+0x5004,CALLBACK|1)
        elif delegate=='empty':original=(0,0,0,0)
        s['original']=original;u.mem_write(FRAME+8,struct.pack('<4I',*original))
        before=bytes(u.mem_read(FRAME,0x7000))
        fn('pc_parameter_capture',MEM,7,enabled)
        assert fn('pc_parameter_snapshot',MEM,7)==enabled and fn('pc_parameter_snapshot',MEM,8)==0
        value=fn('pc_parameter_snapshot',MEM,7)
        auxiliary=metadata!='header'
        put(MEM+0x300,0xdeadbeef)
        assert fn('pc_parameter_read_auxiliary',MEM,FRAME,MEM+0x300)==0
        assert word(MEM+0x300)==0xdeadbeef
        if auxiliary:
            # A valid zero is distinguishable from an absent parent binding.
            assert fn('pc_parameter_bind_auxiliary',MEM,FRAME,0)==0
            assert fn('pc_parameter_read_auxiliary',MEM,FRAME,MEM+0x300)==1
            assert word(MEM+0x300)==0
            assert fn('pc_parameter_bind_auxiliary',MEM,FRAME,17)==0
            assert fn('pc_parameter_read_auxiliary',MEM,FRAME,MEM+0x300)==1
            assert word(MEM+0x300)==17
            # Producer and constructor share this real parent binding.
            u.mem_write(CHILD,bytes(0x7000));put(CHILD+0x66e8,2)
            put(CHILD+0x5aa0,FRAME);put(CHILD+0x208,0xffffffff)
            u.mem_write(CHILD+0xbca,b'\1')
            assert fn('pc_timeshift_construct_auxiliary',MEM,CHILD,MEM+0x304)==0
            assert word(MEM+0x304)==0 and word(CHILD+0x208)==0xffffffff
            assert fn('pc_timeshift_store_auxiliary',MEM,CHILD,23)==0
            assert word(CHILD+0x9c0)==23
            assert fn('pc_parameter_read_auxiliary',MEM,FRAME,MEM+0x300)==1
            assert word(MEM+0x300)==23
            # Counter zero alone cannot turn a subsequent frame into first.
            u.mem_write(CHILD+0xbca,b'\0');put(CHILD+0x208,0);put(CHILD+0x9c0,0)
            assert fn('pc_timeshift_construct_auxiliary',MEM,CHILD,MEM+0x304)==0
            assert word(MEM+0x304)==1 and word(CHILD+0x208)==0
            assert word(CHILD+0x9c0)==23
            assert fn('pc_timeshift_store_auxiliary',MEM,CHILD,99)==0
            assert word(CHILD+0x9c0)==23
            assert fn('pc_timeshift_store_auxiliary',MEM,CHILD,16)==1
            assert fn('pc_timeshift_store_auxiliary',MEM,CHILD,17)==0
            assert word(CHILD+0x9c0)==23
            # Restore the per-case auxiliary value for final Drop assertions.
            assert fn('pc_parameter_bind_auxiliary',MEM,FRAME,17)==0
            # Ordinary frames retain C2 counter and unconditional store.
            put(CHILD+0x66e8,0);put(CHILD+0x208,7)
            assert fn('pc_timeshift_construct_auxiliary',MEM,CHILD,MEM+0x304)==0
            assert word(MEM+0x304)==7 and word(CHILD+0x208)==7
            assert fn('pc_timeshift_store_auxiliary',MEM,CHILD,99)==0
            assert word(CHILD+0x9c0)==99
        assert fn('pc_parameter_bind_header',MEM,FRAME,value)==0
        fn('pc_parameter_capture',MEM,8,0)
        assert fn('pc_parameter_snapshot',MEM,8)==0
        assert fn('pc_parameter_header_enabled',MEM,FRAME+0x20)==enabled
        assert word(FRAME+4)==2
        after=bytes(u.mem_read(FRAME,0x7000));assert after[:8]==before[:8] and after[24:]==before[24:]
        if not enabled and not auxiliary:assert after==before
        if replace:
            assert fn('pc_parameter_bind_header',MEM,FRAME,0)==0
            assert fn('pc_parameter_header_enabled',MEM,FRAME+0x20)==0
        if auxiliary:
            assert fn('pc_parameter_read_auxiliary',MEM,FRAME,MEM+0x300)==1
            assert word(MEM+0x300)==17
        allocated=int(bool(enabled or auxiliary))
        pressure=MEM+0x320
        assert fn('pc_parameter_allocated_count',MEM,FRAME)==0xffff
        fn('pc_parameter_store_allocated_count',MEM,FRAME,23)
        assert fn('pc_parameter_allocated_count',MEM,FRAME)==(23 if allocated else 0xffff)
        for slot in range(16):
            fn('pc_parameter_prepared_count_store',MEM,slot,slot+1)
            assert fn('pc_parameter_prepared_count_take',MEM,slot)==slot+1
            assert fn('pc_parameter_prepared_count_take',MEM,slot)==0xffff
        fn('pc_parameter_read_pressure',MEM,FRAME,pressure)
        assert (word(pressure),word(pressure+4))==(0xffffffff,0xffffffff)
        for cap,raw_count in ((0,0),(5,9),(0xffffffff,7),(1,0xffffffff)):
            fn('pc_parameter_store_pressure',MEM,FRAME,0,cap)
            fn('pc_parameter_store_pressure',MEM,FRAME,1,raw_count)
            fn('pc_parameter_read_pressure',MEM,FRAME,pressure)
            assert (word(pressure),word(pressure+4))==((cap,raw_count)if allocated else (0xffffffff,0xffffffff))
            assert s['allocated']==allocated and not s['freed']
        run(0x473df5,FRAME)
        assert word(FRAME+4)==1 and s['pool']==s['callbacks']==0
        assert s['allocated']==allocated and s['freed']==0
        assert fn('pc_parameter_allocated_count',MEM,FRAME)==(23 if allocated else 0xffff)
        if auxiliary:
            assert fn('pc_parameter_read_auxiliary',MEM,FRAME,MEM+0x300)==1
            assert word(MEM+0x300)==17
        run(0x473df5,FRAME)
        assert s['pool']==1 and s['callbacks']==(delegate!='empty')
        assert s['allocated']==s['freed']==allocated and not s['allocations']
        fn('pc_parameter_read_pressure',MEM,FRAME,pressure)
        assert (word(pressure),word(pressure+4))==(0xffffffff,0xffffffff)
        assert fn('pc_parameter_allocated_count',MEM,FRAME)==0xffff
        fn('pc_parameter_store_pressure',MEM,FRAME,0,1)
        assert s['allocated']==allocated and not s['allocations']
        put(MEM+0x300,0xdeadbeef)
        assert fn('pc_parameter_read_auxiliary',MEM,FRAME,MEM+0x300)==0
        assert word(MEM+0x300)==0xdeadbeef
        assert word(MEM+fields['headers'])==0
        cases.append(dict(context=selector,delegate=delegate,enabled=enabled,recopy_OFF=replace,metadata=metadata,
            image_reference_counts=[2,1,0],original_callback_calls=s['callbacks'],pool_returns=s['pool']))
    # Allocation failure preserves the complete original delegate and refcount.
    u.mem_map(FRAME,0x7000);u.mem_write(FRAME,bytes(0x7000));u.mem_write(FRAME+8,struct.pack('<4I',CALLBACK|1,0,1,0));put(FRAME+4,1)
    before=bytes(u.mem_read(FRAME,0x7000));s['fail_allocate']=True
    assert fn('pc_parameter_bind_header',MEM,FRAME,1)==0xfffffff4
    assert bytes(u.mem_read(FRAME,0x7000))==before and word(MEM+fields['headers'])==0
    assert fn('pc_parameter_bind_auxiliary',MEM,FRAME,0)==0xfffffff4
    assert bytes(u.mem_read(FRAME,0x7000))==before and word(MEM+fields['headers'])==0
    u.mem_write(CHILD,bytes(0x7000));put(CHILD+0x66e8,2);put(CHILD+0x5aa0,FRAME)
    put(CHILD+0x208,0x2468ace0);put(CHILD+0x9c0,123)
    # An owned parent with no auxiliary must not silently supply a fake zero.
    assert fn('pc_timeshift_construct_auxiliary',MEM,CHILD,MEM+0x304)==0xffffffed
    assert word(CHILD+0x208)==0x2468ace0 and word(CHILD+0x9c0)==123
    u.mem_write(CHILD+0xbca,b'\1')
    assert fn('pc_timeshift_store_auxiliary',MEM,CHILD,16)==0xfffffff4
    assert word(CHILD+0x9c0)==16 and word(CHILD+0x208)==0x2468ace0
    assert bytes(u.mem_read(FRAME,0x7000))==before and word(MEM+fields['headers'])==0
    report=dict(camera_IO=False,original_DropReference_lifecycle_cases=len(cases),
        direct_virtual_and_empty_delegates_forwarded=True,native_context_lock_paths_preserved=True,
        old_header_value_survives_new_cache_OFF=True,no_extra_image_reference=True,
        heap_callbacks_and_pool_are_actors=True,original_counter_and_delegate_code_executed=True,
        final_pool_actor_unmaps_Frame_before_return=True,allocation_failure_preserves_Frame=True,
        bindings_not_yet_published_to_camera=True,cases=cases)
    report.update(pressure_samples_reuse_existing_metadata=True,
        allocated_kind_count_uses_same_Frame_lifetime=True,
        all16_prepared_counts_consumed_once_without_allocating=True,
        pressure_stores_never_allocate_or_change_image_references=True,
        missing_pressure_is_unknown_not_zero=True,
        pressure_metadata_removed_by_original_final_Drop=True,
        parent_auxiliary_zero_update_and_header_coexistence=True,
        auxiliary_survives_nonfinal_drop_and_is_removed_on_final_drop=True,
        occupied_native_parent_members_unchanged=True,
        first_producer_to_parent_to_subsequent_constructor=True,
        subsequent_calculation_does_not_overwrite_inheritance=True,
        actual_Frame_counter_never_rewritten=True,
        C2_native_category_boundary_16_used_for_transition=True,
        allocation_and_missing_owner_errors_returned_without_fake_completion=True,
        transition_request_delivery_not_yet_attached=True,
        constructor_and_producer_gateways_not_yet_attached=True)
    (out/'report.private.json').write_text(json.dumps(report,indent=2))
    return {k:v for k,v in report.items() if k!='cases'}

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('zig','cp','output'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();print(json.dumps(verify(a.zig,a.cp,a.output),indent=2))
