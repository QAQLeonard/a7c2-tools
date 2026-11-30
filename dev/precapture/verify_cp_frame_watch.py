"""Passive callback logic with compiled Frame/resource actors, not hardware.

Native completion is an explicit actor in these tests. The actual observer,
CAS, identity checks and lifetime handling execute as compiled ARM code.
"""
import argparse,json,struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_READ
from unicorn import arm_const as R
from support.build import compile_shared
from support.raw_lease_model import Fixture,POOL
from support.memory import MEM,STOP
from build_cp_frame_watch import profile

STATE,MODEL,NODE,HOLDER,FRAME,REQUEST,OUTPUT=(MEM+0x2000,MEM+0x7000,MEM+0x8000,MEM+0x9000,MEM+0x10000,MEM+0x500,MEM+0x600)
HANDLE=1863


def verify(zig,cp,out,stage_phase=5):
    out.mkdir(exist_ok=False);arrays,addresses=profile(cp,out,stage_phase);root=Path(__file__).parent
    record=POOL+(HANDLE&1023)*64
    actors=out/'actors.c';actors.write_text('''typedef unsigned int U;typedef __UINTPTR_TYPE__ P;
__attribute__((visibility("hidden"),noinline)) void fixture_frame_dead(void){__asm__ volatile("nop");}
int actor_stage(U holder,U b,U c,U d){U*s=(void*)(P)MODEL;s[0]++;s[1]=holder;s[2]=b;s[3]=c;s[4]=d;return 17;}
int actor_drop(U frame,U b,U c,U d){(void)b;(void)c;(void)d;U*s=(void*)(P)MODEL;U*f=(void*)(P)frame;U*r=(void*)(P)RECORD;
 s[5]++;f[1]--;if(!f[1]){if(s[8]!=1){((unsigned short*)r)[4]=0;((unsigned short*)r)[6]=0;}else ((unsigned short*)r)[4]=257;
 if(s[8]==2)r[1]++;fixture_frame_dead();}return 77;}
int actor_release(U message,U b,U c,U d){(void)b;(void)c;(void)d;U*s=(void*)(P)MODEL;U*m=(void*)(P)message;U key=m[2];U echo=((unsigned short*)m)[10];
 U*r=(void*)(P)(0x22a4760u+(key&1023u)*64u);
 s[6]++;s[7]=message;((unsigned short*)r)[4]=0;((unsigned short*)r)[6]=0;if(s[8]==2)r[1]++;
 m[0]=s[8]==3?0xffff8023u:0x8023u;m[1]=(s[8]==4?echo^1u:echo)<<16;m[2]=0;m[3]=key;return 88;}
''')
    elf=out/'frame-watch-fixture.elf';names=('cp_frame_watch_initialize','cp_frame_watch_request','actor_stage','actor_drop','actor_release','fixture_frame_dead')
    compile_shared(zig,'arm',elf,[root/'cp_frame_watch_feature.c',actors],optimization='-O2',
        extra_flags=['-I'+str(out),'-DMODEL='+str(MODEL),'-DRECORD='+str(record),'-Wl,-z,max-page-size=4096'])
    with elf.open('rb') as stream:
        e=ELFFile(stream);literal=next(s['st_value'] for s in e.get_section_by_name('.symtab').iter_symbols() if s.name=='frame_watch_state_word')
    callbacks=struct.unpack('<'+str(5*addresses['STAGE_COUNT'])+'I',arrays['stage_table'])[2::5]
    ports={at&~1:'actor_stage' for at in callbacks}
    ports.update({addresses['FRAME_DROP']&~1:'actor_drop',addresses['RESOURCE_CALLBACK']&~1:'actor_release'})
    f=Fixture(elf,cp.read_bytes(),component_names=names,component_arch='arm',guard_only_violations=True,
        extra_regions=((MEM+0x1000,0x20000),(0x1a4f000,0x4000)),
        extra_spans=tuple((at-0x108000,4) for at in ports)+((0xae428e,18),))
    dead=False
    def port(cpu,at,size,_):
        nonlocal dead
        if at==f.symbols['fixture_frame_dead']:dead=True
        if at in ports:
            cpu.reg_write(R.UC_ARM_REG_CPSR,cpu.reg_read(R.UC_ARM_REG_CPSR)&~32)
            cpu.reg_write(R.UC_ARM_REG_PC,f.symbols[ports[at]])
    def no_dead_reads(cpu,access,at,size,value,_):
        if dead:raise AssertionError('Frame read after original destruction returned')
    f.u.hook_add(UC_HOOK_CODE,port)
    f.u.hook_add(UC_HOOK_MEM_READ,no_dead_reads,begin=FRAME,end=FRAME+0x67ff)
    def call(name,*args):
        status,end=f.call(name,*args);assert end==STOP;return status
    def reset(count=1):
        nonlocal dead
        dead=False;f.reset();f.u.mem_write(literal,struct.pack('<I',STATE))
        f.u.mem_write(addresses['STAGE_TABLE'],arrays['stage_table'])
        f.put(addresses['RESOURCE_ROOT'],NODE);f.put(NODE+20,addresses['RESOURCE_CALLBACK']);f.put(NODE+24,0)
        f.u.mem_write(record,bytes(64));f.put(record,0x5056e);f.put(record+4,77)
        f.u.mem_write(record+8,bytes([1,0,0,(HANDLE>>10)&31]));f.u.mem_write(record+12,struct.pack('<2H',1,1))
        f.put(FRAME,addresses['FRAME_VTABLE']);f.put(FRAME+4,count);f.put(FRAME+0x208,99);f.put(FRAME+0x5adc,HANDLE);f.put(HOLDER,FRAME)
        assert call('cp_frame_watch_initialize',STATE)==0
    def command(operation,index=0):
        f.u.mem_write(REQUEST,struct.pack('<8I',0,0,0,36,815,816,operation,index));f.u.mem_write(OUTPUT,bytes(64))
        status=call('cp_frame_watch_request',STATE,REQUEST,OUTPUT)
        return status,struct.unpack('<16I',f.u.mem_read(OUTPUT,64))
    def admit():
        assert command(1)[0]==0
        f.symbols['stage_call']=f.get(addresses['STAGE_TABLE']+8)
        assert call('stage_call',HOLDER,2,3,4)==17
        assert tuple(f.get(MODEL+4*i) for i in range(5))==(1,HOLDER,2,3,4)
        assert bytes(f.u.mem_read(f.get(FRAME)-8,8))==arrays['frame_type_header']
        f.symbols['drop_call']=f.get(f.get(FRAME)+12)
    def row(index=0):return command(4,2*index)[1][8:16]+command(4,2*index+1)[1][8:16]
    def release(handle=HANDLE,echo=0):
        # Real native length accessor executes on explicit transport metadata.
        message=MEM+0x900;data=bytearray(40);struct.pack_into('<H',data,0,0x23);struct.pack_into('<I',data,8,handle);struct.pack_into('<H',data,22,2)
        struct.pack_into('<H',data,20,echo)
        f.u.mem_write(message-12,struct.pack('<3I',0x80020002,40,0)+data)
        f.symbols['release_call']=f.get(NODE+20);return call('release_call',message,4,5,6)
    cases=[]
    reset();admit();assert call('drop_call',FRAME,2,3,4)==77
    r=row();assert r[3]==HANDLE and r[5]==77 and r[6]==1 and r[11]==1 and r[12]==77 and r[13]==0 and not r[14]
    assert dead and command(3)[1][12:14]==(0,1)
    cases.append('Frame_drop_and_metadata_zero_do_not_replace_real_release_ack_no_Frame_reread')
    reset(2);admit();assert call('drop_call',FRAME,2,3,4)==77
    assert not dead and row()[13]==0 and command(3)[1][12:14]==(0,1)
    cases.append('nonfinal_Frame_drop_does_not_claim_resource_return')
    reset();admit();f.put(MODEL+32,1);assert call('drop_call',FRAME,2,3,4)==77
    assert dead and row()[13]==0;assert release()==88
    r=row();assert r[7]&65535==1 and r[13]==2 and r[9]==0 and r[10]==0 and not r[14]
    assert r[8]>>16==0x8023 and r[7]>>16==HANDLE and r[15]&256
    assert command(3)[1][12:14]==(1,0)
    cases.append('Frame_destroyed_resource_stays_pinned_until_later_native_service_return')
    reset();admit();f.put(MODEL+32,1);assert call('drop_call',FRAME,2,3,4)==77
    assert release(echo=85)==88
    r=row();assert r[14]>>16==85 and not(r[14]&65535) and r[15]&1
    assert command(3)[1][12:14]==(1,0)
    cases.append('nonzero_native_request_echo_matches_without_becoming_an_error')
    reset();admit();f.put(MODEL+32,1);assert call('drop_call',FRAME,2,3,4)==77
    f.put(MODEL+32,4);assert release(echo=85)==88
    r=row();assert r[14]&65535==5 and not(r[15]&1) and command(3)[1][12:14]==(0,1)
    cases.append('mismatched_native_request_echo_never_acknowledged')
    reset();admit();f.put(MODEL+32,2);assert call('drop_call',FRAME,2,3,4)==77
    assert row()[14]==116 and row()[13]==0
    cases.append('recycled_resource_sequence_never_accepted_as_final_return')
    reset();admit();f.put(MODEL+32,1);assert call('drop_call',FRAME,2,3,4)==77
    f.put(MODEL+32,3);assert release()==88 and row()[14]==5 and row()[13]==0
    assert command(3)[1][12:14]==(0,1)
    cases.append('zero_metadata_with_failed_native_reply_never_completes')
    reset();admit();other=record+64
    f.u.mem_write(other,bytes(f.u.mem_read(record,64)));f.put(other+4,78)
    f.put(FRAME+0x5adc,HANDLE+1);assert call('stage_call',HOLDER,2,3,4)==17
    f.put(MODEL+32,1);assert call('drop_call',FRAME,2,3,4)==77
    assert row(0)[11]==row(1)[11]==1 and row(0)[15]&2 and row(1)[15]&2
    assert release()==88 and release(HANDLE+1)==88
    assert command(3)[1][12:14]==(2,0)
    cases.append('multiple_processing_resources_for_one_Frame_wait_for_each_native_release_ack')
    reset();admit()
    assert command(5,0)[1][9]==0 and command(5,0)[1][11]==1
    page=command(5,3)[1][6:16]
    assert page[3]==HANDLE and page[4]==99 and page[5]==1
    cases.append('accepted_Frame_and_RAW_identity_are_visible_in_combined_diagnostics')
    reset();assert command(1)[0]==0
    f.symbols['rejected_stage']=f.get(addresses['STAGE_TABLE']+8)
    f.u.mem_write(record+11,bytes([7]))
    assert call('rejected_stage',HOLDER,2,3,4)==17
    assert command(3)[1][8]==0 and command(5,0)[1][9]==1
    assert command(5,0)[1][14]==1 and command(5,1)[1][14]==1
    cases.append('rejected_resource_generation_keeps_reason_and_original_stage_entry_return')
    reset(2);admit();retained_stage=f.symbols['stage_call'];retained_drop=f.symbols['drop_call']
    assert command(2)[0]==0 and f.get(NODE+20)==addresses['RESOURCE_CALLBACK']
    assert bytes(f.u.mem_read(addresses['STAGE_TABLE'],len(arrays['stage_table'])))==arrays['stage_table']
    f.symbols['late_stage']=retained_stage;f.symbols['late_drop']=retained_drop
    assert call('late_stage',HOLDER,2,3,4)==17 and call('late_drop',FRAME,2,3,4)==77
    assert command(3)[1][8]==1
    cases.append('restored_global_callbacks_keep_fetched_stage_and_Frame_callbacks_valid')
    reset();f.put(NODE+20,0x1234);assert command(1)[0]==-116 and f.get(NODE+20)==0x1234
    assert bytes(f.u.mem_read(addresses['STAGE_TABLE'],len(arrays['stage_table'])))==arrays['stage_table']
    cases.append('foreign_resource_handler_refused_before_any_publication')
    reset();f.put(literal,0);assert call('cp_frame_watch_initialize',STATE)==-116
    cases.append('missing_owned_state_fixup_refused_before_callbacks')
    result=dict(camera_IO=False,observer_ARM_code_executed=True,native_length_accessor_executed=True,
        Frame_drop_and_resource_completion='explicit compiled actors, not native release proof',
        low_bit15_clear_RAW_handle_tested=HANDLE,no_Frame_reads_after_actor_destruction=True,cases=cases)
    (out/'report.private.json').write_text(json.dumps(result,indent=2));return result


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('zig','cp','output'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--stage-phase',type=int,default=5)
    a=p.parse_args();print(json.dumps(verify(a.zig,a.cp,a.output,a.stage_phase),indent=2))
