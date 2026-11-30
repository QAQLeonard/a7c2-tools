"""Module upload and core RPC with original heap/MMU/cache instructions.

SMP queue dispatch and TLB rendezvous use explicit non-ROM modeled ports;
their callbacks execute original instructions. No real peer CPU, IRQ delivery
or physical cache coherence is claimed. IPC reply/forward remain boundaries.
"""
import argparse,json,struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn import arm_const as R
from support.raw_lease_model import Fixture
from support.memory import MEM,STOP
from build_cp_module_bootstrap import build

BASE,HEAP,HEAP_BYTES,STATE=0x108000,0x34000000,0x200000,0x1209fa0
MESSAGE,PGD,COARSE,PEER_PGD=MEM+0x400,0x37000000,0x37010000,0x37100000
MMU,CACHE,ROOT,MUTEX=0x1a93d44,0x1a93c8c,0x1a9ddb0,0x1b85a14
def verify(zig,cp,module,out,feature=None,s1_feature=None,frame_feature=None,*,optimization='-O2',native_dispatch=False):
    out.mkdir(exist_ok=False);elf,bootstrap=build(zig,out/'model',model_ports=True,optimization=optimization,native_dispatch=native_dispatch)
    image=bytearray(cp.read_bytes());payload=(module/'cp-data-resources.code.bin').read_bytes();m=json.loads((module/'module.private.json').read_text())
    code=(out/'model/bootstrap.code.bin').read_bytes();image[0x10c6b84-BASE:0x10c6b84-BASE+len(code)]=code
    spans=((0x50b528,16),(0x50b9b8,0x1e4),(0x50e558,0x2594),(0x510aec,0x110),(0x516d00,0x100),(0x514ce4,10),
        (0xfbeb84,1148),(0xae402a,6),(0xae428e,18),
        (0x611b00-BASE,0x24),(0x611ddc-BASE,0x24),(0x61b040-BASE,0x1dc),
        (0x61a518-BASE,0x1cc),(0x61b21c-BASE,0x380),(0x6108e0-BASE,0x58),
        (0x61c410-BASE,0x15c),(0x61ca7c-BASE,0xdc),(0x61c6dc-BASE,0xdc),(0x61c2cc-BASE,0x5c),
        (0x61202c-BASE,0x14),(0x61207c-BASE,0x14),(0x611fa4-BASE,0x40),(0x61c13c-BASE,4))
    f=Fixture(elf,bytes(image),component_names=('cp_module_bootstrap',),component_overlay=True,guard_only_violations=True,
        extra_regions=((HEAP,HEAP_BYTES),(ROOT&~4095,4096),(MUTEX&~4095,4096),(0x2c16000,16384),
            (MMU&~4095,4096),(PGD,16384),(COARSE,32768),(PEER_PGD,65536),(0x32000000,4096),(0x1a52000,4096),(0x1a4f000,4096)),image_state=((STATE,96),),
        extra_spans=(*spans,(0x3abe50,16)),extra_entries=(0x50e558,0x50b528,0x510aec,0x510b8c),extra_stops=(0x7d2a14,0x3abe90,0x50ba58))
    f.component_stops.update((0x32000000,0x32000010));events=[];wire=[];requests=0;fail_smp=False
    if feature or s1_feature or frame_feature:f.component_stops.update((0x614348,0x611f8c))
    def reset():
        f.stack_top=0x2c17f00;f.reset();f.u.mem_write(STATE,bytes(96))
        root,end=f.call(0x50e558,HEAP,HEAP_BYTES,native=True,thumb=False);assert end==STOP;f.put(ROOT,root)
        assert f.call(0x50b528,MUTEX,native=True,thumb=False)==(0,STOP)
        for i in range(4096):f.put(PGD+i*4,(i<<20)|0x10c12)
        f.put(MMU,PGD);f.put(MMU+4,COARSE);f.put(MMU+8,32);f.put(MMU+0x20c,PGD);f.put(MMU+0x210,COARSE)
        f.byte(MMU+0x214,1)
        for peer in range(4):
            f.put(MMU+0x218+4*peer,PEER_PGD+16384*peer)
            f.u.mem_write(PEER_PGD+16384*peer,bytes(f.u.mem_read(PGD,16384)))
        f.put(CACHE+0x14,65536);f.put(CACHE+0x18,65536);f.put(CACHE+0x24,32);f.put(CACHE+0x28,32)
        f.u.cpr_write(15,0,3,0,0,0,False,0x55555555) # explicit Client-domain CPU fixture
    def request(op,args=(0,0,0,0),data=None):
        nonlocal requests
        requests+=1;context=100+requests
        packet=struct.pack('<8I',0x41720005,context,0x31444c4d,op,*args)
        if data is not None:packet=packet[:24]+data.ljust(8,b'\0')
        f.u.mem_write(MESSAGE-12,struct.pack('<3I',0x80020002,len(packet),0)+packet)
        _,end=f.call('cp_module_bootstrap',0x1a52b38,MESSAGE)
        while end in (0x32000000,0x32000010,0x614348,0x611f8c):
            regs=[f.u.reg_read(getattr(R,'UC_ARM_REG_R'+str(i))) for i in range(4)]
            callback,a,b,mask=regs if end in (0x32000000,0x614348) else (0x611fa4,regs[0],regs[1],regs[2])
            assert mask==15 and callback in (0x61c13c,0x61202c,0x611fa4)
            events.append(dict(modeled_port=hex(end),callback=hex(callback),args=[a,b],mask=mask))
            outer=f.u.context_save();link=f.u.reg_read(R.UC_ARM_REG_LR)
            if not fail_smp:
                for peer in range(4):
                    f.stack_top=0x2c19f00
                    _,boundary=f.call(callback-BASE,a,b,native=True,thumb=False);assert boundary==STOP
            f.u.context_restore(outer);f.stack_top=0x2c17f00
            f.u.reg_write(R.UC_ARM_REG_R0,(-1012 if fail_smp else 0)&0xffffffff);f.u.reg_write(R.UC_ARM_REG_PC,link&~1)
            cpsr=f.u.reg_read(R.UC_ARM_REG_CPSR);f.u.reg_write(R.UC_ARM_REG_CPSR,(cpsr|32) if link&1 else (cpsr&~32))
            f.seen.clear();f.u.emu_start(link,0xffffffff,count=500000);assert len(f.seen)==1;end=f.seen[0]
        assert end==0x8daa14
        ptr=f.u.reg_read(R.UC_ARM_REG_R0);reply=struct.unpack('<16I',f.u.mem_read(ptr,64))
        assert reply[:4]==(0x41720001,context,0x32444c4d,2)
        wire.append(dict(request=list(struct.unpack('<8I',packet)),reply=list(reply),modeled_failure=fail_smp))
        return reply,reply[4] if reply[4]<0x80000000 else reply[4]-0x100000000
    cases=[];reset()
    assert request(0)[0][5]==0
    assert request(1,(7,len(payload),m['exports']['cp_runtime_initialize'],m['exports']['cp_runtime_request']))[1]==-22
    assert not f.calls
    assert request(4)[1]==0
    r,status=request(1,(7,len(payload),m['exports']['cp_runtime_initialize'],m['exports']['cp_runtime_request']));assert status==0
    base=r[7]
    for offset in range(0,len(payload),8):
        r,status=request(2,(7,offset,0,0),payload[offset:offset+8]);assert status==0
        assert struct.pack('<2I',*r[12:14])[:min(8,len(payload)-offset)]==payload[offset:offset+8]
    assert bytes(f.u.mem_read(base,len(payload)))==payload
    r,status=request(3,(7,0,0,0));assert status==0 and r[5]==4
    index=base>>20;master=f.get(PGD+index*4)
    assert all(f.get(PEER_PGD+peer*16384+index*4)==master for peer in range(4))
    coarse=master&~1023
    for page in range(256):
        va=(base&~0xfffff)+page*4096;pte=f.get(coarse+page*4)
        assert pte&0xfffff000==va
        if base<=va<base+r[11]:assert (pte&0x231)==0x230
        else:assert (pte&0x231)==0x31
    cases.append('original_heap_upload_native_map_and_callback_instructions_then_exact_core_init')
    r,status=request(16,(11,71,1,65536));assert status==0;token=r[6:10]
    r,status=request(16,(22,72,2,16384));assert status==0;second=r[6:10]
    assert request(17,token)[1]==0 and request(19,token)[1]==0
    assert request(20,token)[1]==-16
    assert request(18,token)[1]==0 and request(20,token)[1]==0
    assert request(21,second)[1]==0
    assert request(19,second)[1]==0 and request(20,second)[1]==0
    r,status=request(16,(11,73,1,65536));assert status==0;last=r[6:10]
    assert request(21,last)[1]==0 and request(0)[0][5]==4
    cases.append('core_RPC_independent_leases_references_drain_and_real_native_free')
    if feature:
        r,status=request(22);assert status==0 and r[6]==2 and r[7]<=4096 and r[8:10]==(16,4)
        with feature.open('rb') as stream:
            fe=ELFFile(stream);text=fe.get_section_by_name('.text');child=text.data()
            exports={s.name:s['st_value']-text['sh_addr'] for s in fe.get_section_by_name('.symtab').iter_symbols() if s.name.startswith('test_')}
        r,status=request(32,(31,81,len(child),64));assert status==0 and r[8]==2
        child_code,child_state=r[9],r[12];assert bytes(f.u.mem_read(child_state,64))==bytes(64)
        for offset in range(0,len(child),8):
            r,status=request(33,(31,offset,0,0),child[offset:offset+8]);assert status==0
            assert struct.pack('<2I',*r[12:14])[:len(child[offset:offset+8])]==child[offset:offset+8]
        assert request(34,(31,81,exports['test_initialize'],exports['test_request']))[1]==0
        r,status=request(36,(31,81,12,34));assert status==0 and r[6:10]==(0x41424344,1,1,46)
        r,status=request(35,(31,81,0,0));assert status==0 and r[8]==4 and not r[14]
        assert r[9]==child_code and r[12]==child_state
        assert request(21,last)[1]==0
        cases.append('same_fixed_bootstrap_new_core_native_feature_upload_init_dispatch_preserves_data_lease')
    if s1_feature:
        fm=json.loads((s1_feature/'feature.private.json').read_text());child=(s1_feature/'s1-passive.code.bin').read_bytes()
        # Explicit startup object inputs from the original constructors. The
        # whole camera constructor/scheduler has not run in this model.
        f.put(0x1a52b3c,0x1a52bd0);f.put(0x1a52b40,0x1a52b44)
        f.put(0x1a52bd0,0xe77a94);f.put(0x1a52b44,0xe77ba0)
        r,status=request(22);assert status==0 and r[6]==2 and r[7]<=4096
        assert request(32,(31,81,len(child),fm['state_bytes']))[1]==0
        for offset in range(0,len(child),8):
            r,status=request(33,(31,offset,0,0),child[offset:offset+8]);assert status==0
            assert struct.pack('<2I',*r[12:14])[:len(child[offset:offset+8])]==child[offset:offset+8]
        assert request(34,(31,81,fm['exports']['cp_s1_initialize'],fm['exports']['cp_s1_request']))[1]==0
        r,status=request(36,(31,81,1,0));assert status==0 and r[6:8]==(1,2) and r[9]==3
        r,status=request(36,(31,81,3,0));assert status==0 and r[7]==2 and r[9]==3
        assert request(0)[1]==0
        # AP loading batch ends here. Restore is a separate explicit test,
        # not part of the install wire fixture used by the retained client.
        wire.append(dict(modeled_failure=True,request=[],reply=[]))
        r,status=request(36,(31,81,2,0));assert status==0 and r[7]==3 and r[9]==0
        assert (f.get(0x1a52b3c),f.get(0x1a52b40))==(0x1a52bd0,0x1a52b44)
        cases.append('production_S1_feature_uploaded_initialized_native_registered_and_restored')
    if frame_feature:
        import re
        fm=json.loads((frame_feature/'feature.private.json').read_text());child=bytearray((frame_feature/fm['code_file']).read_bytes())
        header=(frame_feature/'frame_watch_profile.h').read_text()
        table=[int(v.rstrip('u'),0) for v in re.search(r'stage_table\[\]=\{([^}]+)\}',header)[1].split(',')]
        # Original pure-constructor table and registered service object are
        # explicit boot inputs; no camera scheduler is simulated.
        f.u.mem_write(0x1a4fe38,struct.pack('<50I',*table));node=MEM+0x900
        f.put(0x1a8c554,node);f.put(node+20,0xc1e20b);f.put(node+24,0)
        r,status=request(22);assert status==0 and r[6]==2
        r,status=request(32,(31,81,len(child),fm['state_bytes']));assert status==0
        struct.pack_into('<I',child,fm['state_binding']['offset'],r[12])
        for offset in range(0,len(child),8):
            r,status=request(33,(31,offset,0,0),child[offset:offset+8]);assert status==0
            assert struct.pack('<2I',*r[12:14])[:len(child[offset:offset+8])]==child[offset:offset+8]
        assert request(34,(31,81,fm['exports']['cp_frame_watch_initialize'],fm['exports']['cp_frame_watch_request']))[1]==0
        r,status=request(36,(31,81,1,0));assert status==0 and r[6:8]==(1,2) and r[9]==fm['callback_mask']
        r,status=request(36,(31,81,3,0));assert status==0 and r[7]==2 and r[9]==fm['callback_mask']
        assert request(0)[1]==0
        wire.append(dict(modeled_failure=True,request=[],reply=[]))
        r,status=request(36,(31,81,2,0));assert status==0 and r[7]==3 and not r[9]
        assert bytes(f.u.mem_read(0x1a4fe38,200))==struct.pack('<50I',*table) and f.get(node+20)==0xc1e20b
        cases.append('production_Frame_feature_bound_to_owned_state_atomic_callbacks_published_and_restored')
    reset();fail_smp=True
    r,status=request(4);assert status==-1012 and r[5]==5 and not f.calls
    cases.append('modeled_SMP_failure_does_not_allocate_or_execute_core')
    reset();fail_smp=False
    assert request(4)[1]==0
    assert request(1,(7,len(payload),m['exports']['cp_runtime_initialize'],m['exports']['cp_runtime_request']))[1]==0
    for offset in range(0,len(payload),8):assert request(2,(7,offset,0,0),payload[offset:offset+8])[1]==0
    f.u.cpr_write(15,0,3,0,0,0,False,0xffffffff) # explicitly invalid Manager-domain fixture
    r,status=request(3,(7,0,0,0));assert status==-95 and r[5]==5
    cases.append('manager_domain_rejected_before_core_entry')
    assert not f.pixel_reads
    result=dict(camera_IO=False,optimization=optimization,native_dispatch=native_dispatch,bootstrap_code_bytes=bootstrap['code_bytes'],requests=requests,cases=cases,original_heap_and_MMU_map_executed=True,
        original_cache_callback_instructions_executed=True,kernel_SMP_queue_and_peer_completion='modeled ports, not original dispatch',
        physical_cache_coherence=False,IPC_reply_executed=False,modeled_events=events,
        original_four_table_mirroring_executed=True,unrelated_leaf_permissions_and_physical_pages_preserved=True,
        access_allowlist_unchanged=True,valid_access_callbacks_omitted_to_avoid_Unicorn_IT_bug=True)
    (out/'report.private.json').write_text(json.dumps(result,indent=2))
    # Preserve the first successful batch for a separate real-libc AP client
    # model. Later reset/failure controls are deliberately excluded.
    main=[]
    for row in wire:
        if row['modeled_failure']:break
        if row['request'][3]==1 and row['reply'][4]==0xffffffea:continue
        main.append(row)
    (out/'AP-client-wire-fixture.private.json').write_text(json.dumps(main))
    return result
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('zig','cp','module','output'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--feature',type=Path)
    p.add_argument('--s1-feature',type=Path)
    p.add_argument('--frame-feature',type=Path)
    p.add_argument('--optimization',choices=('O2','Oz'),default='O2')
    p.add_argument('--native-dispatch',action='store_true')
    a=p.parse_args();r=verify(a.zig,a.cp,a.module,a.output,a.feature,a.s1_feature,a.frame_feature,optimization='-'+a.optimization,native_dispatch=a.native_dispatch);print(len(r['cases']),'bootstrap/core integration cases;',r['requests'],'requests; no camera I/O')
