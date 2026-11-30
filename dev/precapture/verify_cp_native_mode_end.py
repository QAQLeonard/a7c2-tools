"""Execute C2's full native mode completion plus donor notification slices.

Shared cleanup, diagnostics and transport delivery are actors. Both native
cache getters and native sender wrappers execute; all remaining C2 cleanup
instructions and callee-saved/stack ABI execute.1007 is count metadata only.
"""
import argparse,itertools,json,struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_INVALID
from unicorn import arm_const as R
from verify_cp_native_hook_pipeline import layout

CODE,STATE,DIRECTORY,STACK,STOP=0x36000000,0x33000000,0x3a000000,0x34000000,0x35000000

def verify(cp,donor,controller,gateways,out):
    out.mkdir(exist_ok=False);fm=json.loads((controller/'feature.private.json').read_text())
    gm=json.loads((gateways/'gateways.private.json').read_text());payload=bytearray((controller/fm['code_file']).read_bytes())
    struct.pack_into('<I',payload,fm['state_binding']['offset'],STATE)
    _,feature_fields=layout(controller/'precapture-control.elf','precapture_feature')
    models=[]
    for name,path,patched in (('baseline_C2',cp,False),('candidate_C2',cp,True),('A1II',donor,False)):
        a1=name=='A1II';raw=path.read_bytes();u=Uc(UC_ARCH_ARM,UC_MODE_ARM)
        u.mem_map(0x108000,(len(raw)+4095)&~4095);u.mem_write(0x108000,raw)
        cache=0x15ff170 if a1 else 0x171f4d8
        s=dict(name=name,cache=cache,gate=cache+(0xf47 if a1 else 0xd97),
            debug=0x193879c if a1 else 0x1a53494,sender=0x4fd820 if a1 else 0x4b3c48,
            log=0xbd9e8c if a1 else 0xb4457a,notices=[],traces=[],logs=[],cleanup=[],late=0,send_result=0,stop=STOP)
        regions=((CODE,(len(payload)+4095)&~4095),(STATE,0x10000),(DIRECTORY,4096),
            (STACK,0x10000),(STOP,4096),(cache&~4095,8192),(s['debug']&~4095,4096),
            (0x1a3a000,4096),(0x1a45000,4096),(0x1a52000,4096),(0x1ad4000,4096),(0x1209000,4096))
        for at,n in regions:
            for page in range(at,at+n,4096):
                if not any(lo<=page<=hi for lo,hi,_ in u.mem_regions()):u.mem_map(page,4096)
        u.mem_write(CODE,bytes(payload))
        if name=='baseline_C2':
            # The declared baseline already has its typed frame/reference
            # gateways; a raw older ROM debug helper is a different baseline.
            for w in gm['windows']:
                if w['name'] in ('frame_parameter_dispatch','reference_parameter_dispatch'):
                    u.mem_write(w['address'],bytes.fromhex(w['after']))
        if patched:
            for w in gm['windows']:u.mem_write(w['address'],bytes.fromhex(w['after']))
        def actor(cpu,at,size,s):
            if at==s['stop']:cpu.emu_stop();return
            a=[cpu.reg_read(x) for x in (R.UC_ARM_REG_R0,R.UC_ARM_REG_R1,R.UC_ARM_REG_R2,R.UC_ARM_REG_R3)]
            if at==s['sender']:
                assert a[2]==0x80020002 and a[1] in (8,16)
                packet=bytes(cpu.mem_read(a[0],a[1]));assert packet[0]==4
                # Byte1 is native reserved padding, not an identity field.
                s['notices'].append((struct.unpack_from('<H',packet,2)[0],tuple(struct.unpack('<'+str((len(packet)-4)//4)+'I',packet[4:]))))
                value=s['send_result']&0xffffffff
            elif at in (0xb4361c,0xbd88ac):
                if a[1]==0x22:s['traces'].append(tuple(a))
                value=0
            elif at==0xbd885c:value=0
            elif at==s['log']:s['logs'].append(at);value=0
            elif s['name']!='A1II' and at in (0x477ec0,0xb0e20e,0x477454,0x870d52):
                s['cleanup'].append(at)
                if at==0x870d52:
                    # Adversarial cache mutation at the boundary, followed
                    # by the ACTUAL four native instructions and BX LR.
                    cpu.mem_write(s['gate'],bytes([s['late']]))
                    return
                value=0
            else:return
            cpu.reg_write(R.UC_ARM_REG_R0,value);cpu.reg_write(R.UC_ARM_REG_PC,cpu.reg_read(R.UC_ARM_REG_LR))
        def invalid(cpu,access,address,size,value,s):
            fault=dict(model=s['name'],PC=hex(cpu.reg_read(R.UC_ARM_REG_PC)),LR=hex(cpu.reg_read(R.UC_ARM_REG_LR)),address=hex(address),bytes=size)
            (out/'fault.private.json').write_text(json.dumps(fault,indent=2));print(fault);return False
        u.hook_add(UC_HOOK_MEM_INVALID,invalid,user_data=s)
        u.hook_add(UC_HOOK_CODE,actor,user_data=s);models.append((u,s))
    def put(u,at,*values):u.mem_write(at,struct.pack('<'+'I'*len(values),*values))
    def run(u,s,entry,args=(),end=STOP,extra=()):
        s['stop']=end
        for i in range(13):u.reg_write(getattr(R,'UC_ARM_REG_R'+str(i)),0xabc00000+i)
        for r,v in zip((R.UC_ARM_REG_R0,R.UC_ARM_REG_R1,R.UC_ARM_REG_R2,R.UC_ARM_REG_R3),args):u.reg_write(r,v)
        for r,v in extra:u.reg_write(r,v)
        u.reg_write(R.UC_ARM_REG_SP,STACK+0x8000);u.reg_write(R.UC_ARM_REG_LR,STOP|1)
        u.emu_start(entry,end,count=20000)
        assert u.reg_read(R.UC_ARM_REG_PC)==end,hex(u.reg_read(R.UC_ARM_REG_PC))
        assert u.reg_read(R.UC_ARM_REG_SP)==STACK+0x8000
        return u.reg_read(R.UC_ARM_REG_R0)
    current,cs=models[1]
    assert run(current,cs,CODE+fm['exports']['cp_precapture_initialize'],(STATE,))==0
    def reset(index,kind,early,late,sequence,context,debug,send_result):
        u,s=models[index];u.mem_write(s['cache'],bytes(0x1000))
        put(u,s['cache'],sequence);put(u,s['cache']+16,kind);u.mem_write(s['gate'],bytes([early]));u.mem_write(s['debug'],bytes([debug]))
        s.update(notices=[],traces=[],logs=[],cleanup=[],late=late,send_result=send_result)
        if index!=2:
            u.mem_write(0x1a3a000,bytes(4096))
            for off,val in ((0x38,1),(0x10,context),(4,sequence)):put(u,0x1a3ab00+off,val)
    cases=fallback=0
    for kind,early,late,sequence,enabled,debug,send_result in itertools.product(
            (0,8,10),(0,1),(0,1),(0,16,0xffffffff),(0,1),(0,1,0x90),(0,-1)):
        context=0 if sequence==0 else 0x12345678;phase=0xffffffff if sequence==0xffffffff else 3
        reset(2,kind,early,late,sequence,context,debug,send_result)
        a,as_=models[2];cache_view=as_['cache']+8
        # Actual donor eligibility prefix, then its actual late notification
        # branches after the explicit shared-cleanup mutation point.
        run(a,as_,0x4bd2b9,end=0x4bd2c8,extra=((R.UC_ARM_REG_R4,cache_view),))
        allowed=a.reg_read(R.UC_ARM_REG_R6)
        a.mem_write(as_['gate'],bytes([late]))
        run(a,as_,0x4bd331,end=0x4bd34a,extra=((R.UC_ARM_REG_R4,cache_view),
            (R.UC_ARM_REG_R6,allowed),(R.UC_ARM_REG_R8,phase),(R.UC_ARM_REG_R9,context),(R.UC_ARM_REG_R10,sequence)))
        expected=(list(as_['notices']),list(as_['traces']),len(as_['logs']))
        reset(1,kind,early,late,sequence,context,debug,send_result)
        put(current,0x1209fdc,DIRECTORY);put(current,DIRECTORY+8,STATE);put(current,STATE+16,enabled)
        put(current,STATE+feature_fields['flight_armed'],1);put(current,STATE+feature_fields['flight_reserved'],0)
        result=run(current,cs,0x476a0d,(phase,))
        assert result==0 and (cs['notices'],cs['traces'],len(cs['logs']))==expected,(kind,early,late,sequence,enabled,debug,send_result,expected,cs)
        assert cs['cleanup']==[0x477ec0,0xb0e20e,0x477454,0x870d52]
        assert current.mem_read(0x1ad402d,1)==b'\0'
        count=struct.unpack('<I',current.mem_read(STATE+feature_fields['flight_reserved'],4))[0]
        assert count==len(cs['notices'])*2
        for i,(kind,payload) in enumerate(cs['notices']):
            row=struct.unpack('<10I',current.mem_read(STATE+feature_fields['flight']+80*i,40))
            returned=struct.unpack('<10I',current.mem_read(STATE+feature_fields['flight']+80*i+40,40))
            assert row[1]==(33 if kind==0x1007 else 29) and returned[1]==row[1]+1
            assert row[2:6]==(0,sequence,kind,context if kind==0x1007 else 0)
            assert returned[2:6]==(0,sequence,kind,send_result&0xffffffff)
        assert [current.reg_read(getattr(R,'UC_ARM_REG_R'+str(i))) for i in range(4,12)]==[0xabc00000+i for i in range(4,12)]
        cases+=1
    # Root-absent fallback is the installed baseline (existing native frame
    # gateway OFF), not an invented successful module activation.
    for kind,early,late,debug in itertools.product((0,8,10),(0,1),(0,1),(0,1,0x90)):
        observations=[]
        for index in (0,1):
            reset(index,kind,early,late,16,0x12345678,debug,0)
            u,s=models[index];put(u,0x1209fdc,0)
            result=run(u,s,0x476a0d,(3,))
            observations.append((result,s['notices'],s['traces'],s['cleanup']))
        assert observations[0]==observations[1];fallback+=1
    report=dict(camera_IO=False,installed=False,original_donor_end_notification_cases=cases,
        native_C2_full_mode_completion_fallback_cases=fallback,
        early_late_flag_changes_and_normal_before_pre_end_preserved=True,
        native_cleanup_order_and_callee_saved_stack_ABI_preserved=True,
        composed_count_and_PreCap_end_flight_entries_and_returns_verified=True,
        control_enable_not_used_as_end_notification_gate=True,
        normal_1007_is_cont_count_metadata_not_card_write_receipt=True,
        absent_root_baseline_executes_explicit_existing_typed_frame_reference_gateways=True,
        native_cache_getter_and_sender_wrappers_executed=True,
        preceding_native_flag_setter_and_LR_preservation_executed=True,
        shared_cleanup_OS_transport_and_diagnostics_are_actors=True,physical_corruption_cause_unconfirmed=True)
    (out/'report.private.json').write_text(json.dumps(report,indent=2));return report

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('cp','donor','controller','gateways','output'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();print(json.dumps(verify(a.cp,a.donor,a.controller,a.gateways,a.output),indent=2))
