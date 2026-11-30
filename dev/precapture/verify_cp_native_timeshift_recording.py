"""Run native request/enqueue/invoke/recording paths against the donor.

Both original queue wrappers copy the real28-byte frozen job. OS queue,
locks, transport and diagnostic sinks are actors. Delivery is deliberately
delayed until after the request returns, then original invoke instructions
call the original or compiled callback. No sensor or card action is modeled.
"""
import argparse,itertools,json,struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_HOOK_CODE
from unicorn import arm_const as R
from support.build import compile_shared
from support.elf import image_loader,STACK,STOP
from verify_cp_native_hook_pipeline import layout

CONTEXT,JOB,OUT=0x33000000,0x33001000,0x33002000

def verify(zig,cp,donor,out,module=None):
    out.mkdir(exist_ok=False);root=Path(__file__).parent;elf=out/'native-recording.elf'
    names=('precapture_native_main_record_start','precapture_native_main_record_stop',
        'precapture_native_record_request_start','precapture_native_record_request_stop')
    feature_fields=None;module_state=0x33010000;module_code=0x36000000
    if module:
        fm=json.loads((module/'feature.private.json').read_text());generated=Uc(UC_ARCH_ARM,UC_MODE_THUMB)
        payload=bytearray((module/fm['code_file']).read_bytes());struct.pack_into('<I',payload,fm['state_binding']['offset'],module_state)
        generated.mem_map(module_code,(len(payload)+4095)&~4095);generated.mem_write(module_code,bytes(payload))
        generated.mem_map(module_state,0x10000);generated.mem_map(0x1a52000,4096)
        with (module/'precapture-control.elf').open('rb') as stream:
            e=ELFFile(stream);symbols={s.name:module_code+s['st_value']-fm['ELF_code_origin'] for s in e.get_section_by_name('.symtab').iter_symbols()}
        _,feature_fields=layout(module/'precapture-control.elf','precapture_feature')
    else:
        compile_shared(zig,'arm',elf,[root/'cp_native_timeshift_recording.c',root/'cp_native_timeshift_sequence.c'],
            optimization='-O2',extra_flags=['-ffunction-sections','-Wl,--gc-sections'])
        generated,symbols=image_loader(elf,'arm',names)
    models=[]
    for name,path,cpu,a1 in (
        ('original_C2',cp,Uc(UC_ARCH_ARM,UC_MODE_THUMB),False),
        ('original_A1II',donor,Uc(UC_ARCH_ARM,UC_MODE_THUMB),True),
        ('candidate_C2',cp,generated,False)):
        raw=path.read_bytes();cpu.mem_map(0x108000,(len(raw)+4095)&~4095);cpu.mem_write(0x108000,raw)
        state=dict(name=name,flag=0x192af4c if a1 else 0x1a45cac,
            clock=0x192af50 if a1 else 0x1a45cb0,counter=0x192af48 if a1 else 0x1a45ca8,
            history=0x16010f8 if a1 else 0x17208f0,debug=0x193879c if a1 else 0x1a53494,
            owner=0x1923e58 if a1 else 0x1a3aae0,sem=0x16 if a1 else 0x10,
            queue_os=0x63e830 if a1 else 0x5ecb84,
            lock=0x638a38 if a1 else 0x5e6d8c,unlock=0x6394c0 if a1 else 0x5e7814,
            sender=0x4fd820 if a1 else 0x4b3c48,log=0xbd9e8c if a1 else 0xb4457a,
            request_history=0xbb569a if a1 else 0xb20dc4,
            trace=(0xbd885c,0xbd88ac) if a1 else (0xb4361c,),
            start=0xbb6b4f if a1 else 0xb22393,stop=0xbb6bab if a1 else 0xb223ef,
            getter=0xba5c1f if a1 else 0xb11c63,depth=0,queue=[],notices=[],events=[],traces=[],logs=[],send_result=0)
        if name=='candidate_C2':state.update(start=symbols[names[2]],stop=symbols[names[3]])
        regions=((CONTEXT,0x3000),(STACK,0x4000),(STOP,4096),
            (state['flag']&~4095,4096),(state['history']&~4095,0x2000),
            (state['debug']&~4095,4096),(state['owner']&~4095,4096))
        for at,n in regions:
            for page in range(at,at+n,4096):
                if not any(lo<=page<=hi for lo,hi,_ in cpu.mem_regions()):cpu.mem_map(page,4096)
        def actor(cpu,at,size,s):
            a=[cpu.reg_read(x) for x in (R.UC_ARM_REG_R0,R.UC_ARM_REG_R1,R.UC_ARM_REG_R2,R.UC_ARM_REG_R3)]
            if at==s['queue_os']:
                assert s['depth']==0 and a[0]==0x38 and a[2]==28
                job=tuple(struct.unpack('<7I',cpu.mem_read(a[1],28)))
                assert job[1]==job[3]==job[4]==0
                s['queue'].append(job);value=0
            elif at==s['lock']:
                assert a[0]==s['sem'] and not s['depth'];s['depth']=1;value=0
            elif at==s['unlock']:
                assert a[0]==s['sem'] and s['depth']==1;s['depth']=0;value=0
            elif at==s['sender']:
                assert not s['depth'] and a[1:3]==[8,0x80020002]
                packet=bytes(cpu.mem_read(a[0],8));kind=struct.unpack_from('<H',packet,2)[0];seq=struct.unpack_from('<I',packet,4)[0]
                assert packet[0]==4 and kind in (0x1021,0x1022)
                assert cpu.mem_read(s['flag'],1)[0]==(kind==0x1021)
                s['notices'].append((kind,seq));value=s['send_result']&0xffffffff
            elif at==s['request_history']:
                assert not s['depth'];s['events'].append(tuple(a));value=0
            elif at in s['trace']:
                if a[1] in (0x8000,0x8001):s['traces'].append((a[1],a[2],a[3] if a[1]==0x8000 else 0))
                value=0
            elif at==s['log']:s['logs'].append(at);value=0
            else:return
            cpu.reg_write(R.UC_ARM_REG_R0,value);cpu.reg_write(R.UC_ARM_REG_PC,cpu.reg_read(R.UC_ARM_REG_LR))
        cpu.hook_add(UC_HOOK_CODE,actor,user_data=state);models.append((cpu,state))
    def put(cpu,at,*values):cpu.mem_write(at,struct.pack('<'+'I'*len(values),*values))
    def words(cpu,at,n):return tuple(struct.unpack('<'+'I'*n,cpu.mem_read(at,4*n)))
    def run(cpu,s,entry,*args):
        for reg,value in zip((R.UC_ARM_REG_R0,R.UC_ARM_REG_R1,R.UC_ARM_REG_R2,R.UC_ARM_REG_R3),args):cpu.reg_write(reg,value)
        cpu.reg_write(R.UC_ARM_REG_SP,STACK+0x3000);cpu.reg_write(R.UC_ARM_REG_LR,STOP|1)
        cpu.emu_start(entry,STOP,count=10000)
        assert cpu.reg_read(R.UC_ARM_REG_PC)==STOP and cpu.reg_read(R.UC_ARM_REG_SP)==STACK+0x3000
        assert not s['depth'];return cpu.reg_read(R.UC_ARM_REG_R0)
    def snapshot(cpu,s):
        active=run(cpu,s,s['getter'],OUT)
        return (active,words(cpu,OUT,1)[0],cpu.mem_read(CONTEXT+0x2d,1)[0],
            words(cpu,s['clock'],1)[0],words(cpu,s['counter'],1)[0],words(cpu,s['history'],6))
    cases=deliveries=0
    for sequence,timestamp,debug,send_result in itertools.product((0,1,16,0xffffffff),(0,37,0xffffffff),(0,1),(0,-1)):
        results=[]
        for cpu,s in models:
            for at,n in ((CONTEXT,0x3000),(s['flag']&~4095,4096),(s['history']&~4095,0x2000)):
                cpu.mem_write(at,bytes(n))
            put(cpu,s['owner']+0x14,0x88,0x38);cpu.mem_write(s['debug'],bytes([debug]))
            s.update(depth=0,queue=[],notices=[],events=[],traces=[],logs=[],send_result=send_result)
            if module and s['name']=='candidate_C2':
                cpu.mem_write(module_state,bytes(fm['state_bytes']))
                assert run(cpu,s,module_code+fm['exports']['cp_precapture_initialize'],module_state)==0
                put(cpu,module_state+feature_fields['flight_armed'],1)
            snaps=[]
            for cycle in range(2):
                seq=(sequence+cycle)&0xffffffff;stamp=(timestamp+cycle)&0xffffffff
                queued=len(s['queue']);notices=len(s['notices'])
                assert run(cpu,s,s['start'],CONTEXT,seq,stamp)==0
                assert run(cpu,s,s['start'],CONTEXT,seq,stamp)==0
                assert len(s['queue'])==queued+1 and len(s['notices'])==notices
                assert snapshot(cpu,s)[0]==0,'Enqueue must not start recording or notify'
                start_job=s['queue'][-1];put(cpu,JOB,*start_job)
                assert start_job[5:]==(seq,stamp)
                run(cpu,s,start_job[0],JOB,*start_job[5:]);snaps.append(snapshot(cpu,s));deliveries+=1
                assert snaps[-1][0:2]==(1,stamp)
                notice_count=len(s['notices']);run(cpu,s,start_job[0],JOB,*start_job[5:])
                assert len(s['notices'])==notice_count,'Duplicate delivered callback must not notify twice'
                queued=len(s['queue']);notices=len(s['notices'])
                assert run(cpu,s,s['stop'],CONTEXT,seq)==0
                assert run(cpu,s,s['stop'],CONTEXT,seq)==0
                assert len(s['queue'])==queued+1 and len(s['notices'])==notices
                assert snapshot(cpu,s)[0]==1,'Stop enqueue must not change the native record flag'
                stop_job=s['queue'][-1];put(cpu,JOB,*stop_job)
                assert stop_job[5:]==(seq,0)
                run(cpu,s,stop_job[0],JOB,*stop_job[5:]);snaps.append(snapshot(cpu,s));deliveries+=1
                assert snaps[-1][0:2]==(0,0)
                notice_count=len(s['notices']);run(cpu,s,stop_job[0],JOB,*stop_job[5:])
                assert len(s['notices'])==notice_count
            results.append(dict(snapshots=snaps,events=list(s['events']),traces=list(s['traces']),notices=list(s['notices'])))
            if module and s['name']=='candidate_C2':
                assert words(cpu,module_state+feature_fields['flight_reserved'],1)==(8,)
                rows=[words(cpu,module_state+feature_fields['flight']+40*i,10) for i in range(8)]
                assert [r[1] for r in rows]==[31,32]*4
                for i,(kind,seq) in enumerate(s['notices']):
                    assert rows[2*i][2:6]==(0,seq,kind,0)
                    assert rows[2*i+1][2:6]==(0,seq,kind,send_result&0xffffffff)
        assert results[0]['notices']==[]
        assert results[1]==results[2],(sequence,timestamp,debug,send_result,results)
        for key in ('snapshots','events','traces'):assert results[0][key]==results[2][key]
        cases+=1
    report=dict(camera_IO=False,installed=False,native_lifecycle_cases=cases,
        original_queue_copy_and_invoke_deliveries=deliveries,matched_donor_maincap_notifications=cases*4,
        original_C2_recording_flags_timestamps_history_and_traces_preserved=True,
        notifications_only_after_original_recording_transition=True,duplicate_requests_and_callbacks_preserved=True,
        native_28_byte_queue_copy_and_ARM_callback_interworking_executed=True,
        actual_composed_controller_and_paired_MainCap_flight_events=bool(module),
        OS_queues_locks_transport_and_diagnostics_are_actors=True,physical_capture_and_card_write_unverified=True)
    (out/'report.private.json').write_text(json.dumps(report,indent=2));return report

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('zig','cp','donor','output'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--module',type=Path)
    a=p.parse_args();print(json.dumps(verify(a.zig,a.cp,a.donor,a.output,a.module),indent=2))
