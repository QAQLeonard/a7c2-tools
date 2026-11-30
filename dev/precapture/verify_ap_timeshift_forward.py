"""Compare compiled C2 forwarding to original A1 notification branches.

C2 registration and both native guard implementations execute. Allocation,
pthread services, infrastructure post and the virtual listener are actors.
End-main SDK state/condition bookkeeping executes; receive hook is separate.
"""
import argparse,itertools,json,struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_INVALID
from unicorn import arm64_const as R
from support.elf import image_loader,STACK,STOP
from verify_cp_native_hook_pipeline import layout

API,MESSAGE,CALLBACK,VTABLE,PAYLOAD,NOTIFY=0x43000000,0x43001000,0x43002000,0x43003000,0x43004000,0x44000000

def verify(component,c2,donor,out):
    out.mkdir(exist_ok=False);profile=json.loads((component/'profile.private.json').read_text())
    generated,symbols=image_loader(component/'ap-timeshift-forward.elf','aarch64',('pc_ap_timeshift_forward_listener',))
    _,fields=layout(component/'ap-timeshift-forward.elf','pc_ap_timeshift_forward');models=[]
    _,end_fields=layout(component/'ap-timeshift-forward.elf','pc_ap_timeshift_end_main')
    def put(cpu,at,*values):cpu.mem_write(at,struct.pack('<'+'Q'*len(values),*values))
    for a1,path,cpu in ((False,c2,generated),(True,donor,Uc(UC_ARCH_ARM64,UC_MODE_ARM))):
        raw=path.read_bytes()
        with path.open('rb') as f:
            e=ELFFile(f);plt=e.get_section_by_name('.plt');rp=e.get_section_by_name('.rela.plt');sy=e.get_section(rp['sh_link'])
            imports={sy.get_symbol(x['r_info_sym']).name:plt['sh_addr']+32+16*i for i,x in enumerate(rp.iter_relocations())}
        s=dict(a1=a1,allocate=0x2b6ab10 if a1 else profile['native_listener_operations']['allocate'],
            release=0x2b6ab20 if a1 else profile['native_listener_operations']['release'],
            enter=0x31c1c70 if a1 else profile['native_listener_operations']['enter'],
            leave=0x31d8e34 if a1 else profile['native_listener_operations']['leave'],
            weak=0x56b9f08 if a1 else 0x5ba42f0,
            locks=imports['pthread_mutex_lock'],unlocks=imports['pthread_mutex_unlock'],
            slots=(0x8b9b998,0x8b9b870,0x8b9b9b0,0x8b9b890) if a1 else tuple(x['slot'] for x in profile['listeners']),
            guards=(0x59f3470,0x59f33b0,0x59f34d0,0x59f3410) if a1 else tuple(x['guard'] for x in profile['listeners']),
            capture=({ 'guard':0x8b9b9d0,'pending':0x8b9b730,'condition':0x8b9b700,
                'enter':0x167ebd4,'leave':0x167ec28,'notify_waiters':imports['_ZNSt18condition_variable10notify_allEv'],
                'post_infra':0x2b6b24c,'infra_code':0x20e} if a1 else profile['end_main_operations']),
            events=[],depth=0,active=0,current=0,owned=False,infra_owned=False,guard_kind=None,stop=STOP)
        pages=set()
        for at in (s['allocate'],s['release'],s['enter'],s['leave'],s['locks'],s['unlocks']):pages.add(at&~4095)
        for key in ('enter','leave','notify_waiters','post_infra'):pages.add(s['capture'][key]&~4095)
        # The original C2 guard's RET is across the next page boundary.
        for at in (s['enter'],s['leave'],s['capture']['enter'],s['capture']['leave']):
            pages.update(range(at&~4095,(at+128+4095)&~4095,4096))
        if a1:
            for page in range(0x31dc000,0x31e1000,4096):pages.add(page)
        else:
            for x in profile['listeners']:pages.add(x['registration']&~4095)
        for page in pages:
            if not any(lo<=page<=hi for lo,hi,_ in cpu.mem_regions()):cpu.mem_map(page,4096)
            cpu.mem_write(page,raw[page:page+4096])
        for at,n in ((API,0x5000),(NOTIFY,4096),(STACK,0x10000),(STOP,4096),
                (s['weak']&~4095,4096),(s['slots'][0]&~4095,4096),(s['guards'][0]&~4095,4096)):
            for page in range(at,at+n,4096):
                if not any(lo<=page<=hi for lo,hi,_ in cpu.mem_regions()):cpu.mem_map(page,4096)
        # Source guards span two nearby pages in some builds.
        for at in s['guards']:
            page=at&~4095
            if not any(lo<=page<=hi for lo,hi,_ in cpu.mem_regions()):cpu.mem_map(page,4096)
        put(cpu,CALLBACK,VTABLE);put(cpu,VTABLE,NOTIFY)
        def actor(cpu,at,size,s):
            if at==s['stop']:cpu.emu_stop();return
            a=[cpu.reg_read(getattr(R,'UC_ARM64_REG_X'+str(i))) for i in range(3)]
            if at==s['allocate']:
                assert not s['depth']
                if a[0]==4:
                    assert not s['infra_owned'];s['infra_owned']=True
                    s['events'].append('allocate_native_infra');value=PAYLOAD+0x100
                else:
                    assert a[0]==1 and not s['owned'];s['owned']=True
                    s['events'].append('allocate_empty_payload');value=PAYLOAD
            elif at==s['release']:
                assert a[0]==PAYLOAD and s['owned'] and s['depth']==s['active']
                s['owned']=False;s['events'].append('release_unsubscribed_payload');value=0
            elif at==s['locks']:
                assert not s['depth']
                if a[0]==s['capture']['guard']:s['guard_kind']='capture'
                else:assert a[0]==s['guards'][s['current']];s['guard_kind']='listener'
                s['depth']=1;s['events'].append('native_'+s['guard_kind']+'_lock');value=0
            elif at==s['unlocks']:
                expected=s['capture']['guard'] if s['guard_kind']=='capture' else s['guards'][s['current']]
                assert a[0]==expected and s['depth']==1
                s['events'].append('native_'+s['guard_kind']+'_unlock');s['depth']=0;s['guard_kind']=None;value=0
            elif at==s['capture']['notify_waiters']:
                assert a[0]==s['capture']['condition'] and s['depth']==s['active']
                assert bytes(cpu.mem_read(s['capture']['pending'],1))==b'\0'
                s['events'].append('notify_capture_waiters');value=0
            elif at==s['capture']['post_infra']:
                assert a[0]==PAYLOAD+0x100 and s['infra_owned'] and not s['depth']
                assert struct.unpack('<I',cpu.mem_read(a[0],4))[0]==s['capture']['infra_code']
                s['infra_owned']=False;s['events'].append('native_infra_end_main');value=0
            elif at==NOTIFY:
                assert a[:2]==[CALLBACK,PAYLOAD] and s['owned'] and s['depth']==s['active']
                s['owned']=False;s['events'].append('ownership_transferred_to_original_listener');value=0
            else:return
            cpu.reg_write(R.UC_ARM64_REG_X0,value);cpu.reg_write(R.UC_ARM64_REG_PC,cpu.reg_read(R.UC_ARM64_REG_X30))
        def invalid(cpu,access,address,size,value,s):
            fault=dict(model='A1II' if s['a1'] else 'C2',PC=hex(cpu.reg_read(R.UC_ARM64_REG_PC)),address=hex(address),bytes=size)
            (out/'fault.private.json').write_text(json.dumps(fault,indent=2));print(fault);return False
        cpu.hook_add(UC_HOOK_MEM_INVALID,invalid,user_data=s)
        cpu.hook_add(UC_HOOK_CODE,actor,user_data=s);models.append((cpu,s))
    def run(cpu,s,entry,args=(),stop=STOP):
        s['stop']=stop
        for reg,value in zip((R.UC_ARM64_REG_X0,R.UC_ARM64_REG_X1,R.UC_ARM64_REG_X2),args):cpu.reg_write(reg,value)
        cpu.reg_write(R.UC_ARM64_REG_SP,STACK+0x8000);cpu.reg_write(R.UC_ARM64_REG_X29,STACK+0x8000)
        cpu.reg_write(R.UC_ARM64_REG_X30,STOP)
        if s['a1']:cpu.reg_write(R.UC_ARM64_REG_X21,0x8b9b000)
        cpu.emu_start(entry,stop,count=10000)
        assert cpu.reg_read(R.UC_ARM64_REG_PC)==stop
        assert cpu.reg_read(R.UC_ARM64_REG_SP)==STACK+0x8000 and not s['depth']
        return cpu.reg_read(R.UC_ARM64_REG_X0)
    cases=0
    for index,present,active,sequence,pending in itertools.product(range(4),(False,True),(0,1),(0,16,0xffffffff),(0,1)):
        results=[]
        for cpu,s in models:
            s.update(events=[],depth=0,active=active,current=index,owned=False,infra_owned=False,guard_kind=None)
            put(cpu,s['weak'],active)
            cpu.mem_write(s['capture']['pending'],bytes([pending]))
            for slot in s['slots']:put(cpu,slot,0)
            cpu.mem_write(MESSAGE,struct.pack('<BBHI',4,0,0x101f+index,sequence));before=bytes(cpu.mem_read(MESSAGE,8))
            cpu.mem_write(PAYLOAD,b'\xa5')
            if not s['a1']:
                ops=profile['native_listener_operations']
                for k in ('allocate','release','enter','leave'):put(cpu,API+fields[k],ops[k])
                for i in range(4):put(cpu,API+fields['listeners']+16*i,s['guards'][i],s['slots'][i])
                for key,val in profile['end_main_operations'].items():
                    at=API+fields['end_main']+end_fields[key]
                    if key=='infra_code':cpu.mem_write(at,struct.pack('<I',val))
                    else:put(cpu,at,val)
                if present:
                    run(cpu,s,profile['listeners'][index]['registration'],(CALLBACK,))
                    assert struct.unpack('<Q',cpu.mem_read(s['slots'][index],8))[0]==CALLBACK
                    s['events']=[]
                assert run(cpu,s,symbols['pc_ap_timeshift_forward_listener'],(API,MESSAGE))==index+1
            else:
                put(cpu,s['slots'][index],CALLBACK if present else 0)
                run(cpu,s,(0x31e0864,0x31e08b4,0x31dcbac,0x31e0910)[index],stop=0x31dc740)
            assert not s['owned'] and not s['infra_owned'] and bytes(cpu.mem_read(MESSAGE,8))==before
            assert bytes(cpu.mem_read(s['capture']['pending'],1))==bytes([0 if index==3 else pending])
            results.append(s['events'])
        assert results[0]==results[1],(index,present,active,sequence,results)
        cases+=1
    cpu,s=models[0]
    for kind,nid in ((1,0x101f),(4,0x1007),(4,0x1023)):
        s.update(events=[],owned=False);cpu.mem_write(MESSAGE,struct.pack('<BBHI',kind,0,nid,0))
        assert run(cpu,s,symbols['pc_ap_timeshift_forward_listener'],(API,MESSAGE))==0 and not s['events']
    report=dict(camera_IO=False,native_notification_cases=cases,
        original_C2_registration_and_native_both_model_guards_executed=True,
        original_A1_notification_branches_including_full_end_main_executed=True,
        empty_payload_forward_or_release_and_raw_message_ownership_match=True,
        ordinary_notifications_not_forwarded_twice=True,
        native_capture_wait_state_condition_and_listener_order_match=True,
        C2_native_end_main_infra_code=profile['end_main_operations']['infra_code'],
        donor_end_main_infra_code=0x20e,
        allocation_pthread_infra_post_and_virtual_listener_are_actors=True,
        actual_receive_hook_not_covered=True,
        physical_RAW_card_and_reference_completion_not_verified=True)
    (out/'report.private.json').write_text(json.dumps(report,indent=2));return report

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('component','c2','donor','output'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();print(json.dumps(verify(a.component,a.c2,a.donor,a.output),indent=2))
