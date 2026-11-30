"""Run the actual merged AP DSO hook through native C2 dispatch/PLT/free.

DSO relocations are applied without running its constructors. Native inner
dispatch, PLT, binding CAS and guards execute. Import services, payload heap,
infra post and virtual listeners are actors. This is not camera validation.
"""
import argparse,itertools,json,struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_INVALID
from unicorn import arm64_const as R
from support.flight_receipt import decode_flight

CODE,STACK,STOP,DATA,ACTORS=0x40000000,0x41000000,0x42000000,0x43000000,0x44000000
MESSAGE,CALLBACK,VTABLE,PAYLOAD,INFRA,COUNT,COUNTCB,COUNTVT,OUTPUT=tuple(DATA+x for x in (0x1000,0x2000,0x3000,0x4000,0x4100,0x4200,0x2500,0x3500,0x5000))
ORIGINAL,NOTIFY,COUNT_NOTIFY,OTHER=ACTORS+0xe00,ACTORS+0xe04,ACTORS+0xe08,ACTORS+0x1000

def verify(module,ap,out,*,module_file='menu.debug.so'):
    out.mkdir(exist_ok=False);profile=json.loads((module/'native-notification-source/profile.private.json').read_text())
    raw=ap.read_bytes();results=[]
    for lazy in (False,True):
        u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);imports={};symbols={}
        with (module/module_file).open('rb') as f:
            e=ELFFile(f);assert any(t.entry.d_tag=='DT_FLAGS_1' and t.entry.d_val&8 for t in e.get_section_by_name('.dynamic').iter_tags())
            pages=set()
            for seg in e.iter_segments():
                if seg['p_type']!='PT_LOAD' or not seg['p_memsz']:continue
                for p in range((CODE+seg['p_vaddr'])&~4095,(CODE+seg['p_vaddr']+seg['p_memsz']+4095)&~4095,4096):
                    if p not in pages:u.mem_map(p,4096);pages.add(p)
                u.mem_write(CODE+seg['p_vaddr'],seg.data())
            for sym in e.get_section_by_name('.symtab').iter_symbols():
                if sym['st_value']:symbols[sym.name]=CODE+sym['st_value']
            for section in e.iter_sections():
                if section['sh_type']!='SHT_RELA':continue
                table=e.get_section(section['sh_link'])
                for rel in section.iter_relocations():
                    kind=rel['r_info_type'];at=CODE+rel['r_offset']
                    if kind==1027:value=CODE+rel['r_addend']
                    else:
                        assert kind in (257,1025,1026),kind
                        sym=table.get_symbol(rel['r_info_sym'])
                        if sym['st_shndx']!='SHN_UNDEF':value=CODE+sym['st_value']+rel['r_addend']
                        else:
                            name=sym.name
                            if name not in imports:imports[name]=ACTORS+4*len(imports)
                            value=imports[name]+rel['r_addend']
                    u.mem_write(at,struct.pack('<Q',value))
        # Original executable bytes plus explicit global receiver inputs.
        with ap.open('rb') as f:
            e=ELFFile(f)
            for seg in e.iter_segments():
                if seg['p_type']!='PT_LOAD':continue
                start=seg['p_vaddr']&~4095;size=(seg['p_vaddr']-start+seg['p_memsz']+4095)&~4095
                u.mem_map(start,size);u.mem_write(seg['p_vaddr'],seg.data())
        for at,n in ((STACK,0x10000),(STOP,4096),(DATA,0x10000),(ACTORS,0x2000)):u.mem_map(at,n)
        def put(at,*values):u.mem_write(at,struct.pack('<'+'Q'*len(values),*values))
        def word(at):return struct.unpack('<Q',u.mem_read(at,8))[0]
        put(CALLBACK,VTABLE);put(VTABLE,NOTIFY);put(COUNTCB,COUNTVT);put(COUNTVT,COUNT_NOTIFY)
        put(0x5ba42f0,1);put(0x5bc29b0,0x165cfd0 if lazy else ORIGINAL)
        u.mem_protect(0x5bc2000,4096,1)
        u.mem_write(OTHER,struct.pack('<II',0xd63f0200,0xd4200000)) # BLR X16; stop
        u.mem_write(DATA+0x8000,b'appFw.so\0')
        by_import={v:k for k,v in imports.items()}
        s=dict(stop=STOP,events=[],permissions=[],source=0x90040193,owned={},depth=0,
            returned=0,return_value=0,present=True,nid=0,unmapped=False,before=None,free_before=None)
        def finish(value):u.reg_write(R.UC_ARM64_REG_X0,value&0xffffffffffffffff);u.reg_write(R.UC_ARM64_REG_PC,u.reg_read(R.UC_ARM64_REG_X30))
        def actor(cpu,at,size,_):
            if at==s['stop']:cpu.emu_stop();return
            if at==0x35316d8:s['free_before']=[cpu.reg_read(getattr(R,'UC_ARM64_REG_X'+str(i))) for i in range(19,30)]
            a=[cpu.reg_read(getattr(R,'UC_ARM64_REG_X'+str(i))) for i in range(4)]
            if at==symbols['precapture_ap_page_permissions']:finish(1);return
            name=by_import.get(at)
            if name=='mprotect':
                assert a[0]==0x5bc2000 and a[1]==4096
                s['permissions'].append(a[2]);cpu.mem_protect(a[0],a[1],a[2]);finish(0);return
            if name=='memcmp':
                x=bytes(cpu.mem_read(a[0],a[2]));y=bytes(cpu.mem_read(a[1],a[2]));finish(0 if x==y else 1);return
            if name=='dladdr':put(a[1],DATA+0x8000,0,0,0);s['events'].append('resolve_scope');finish(1);return
            if name=='dlopen':s['events'].append('existing_module_scope');finish(0xabc0);return
            if name=='dlsym':
                assert a[0]==0xabc0 and bytes(cpu.mem_read(a[1],14))==b'osal_free_msg\0'
                s['events'].append('resolve_native_free');finish(ORIGINAL);return
            if name=='dlclose':finish(0);return
            if at==0x165f720:assert a[0]==MESSAGE;s['events'].append('origin');finish(s['source']);return
            if at==0x2dafe04:
                ptr={1:PAYLOAD,4:INFRA,16:COUNT}[a[0]];assert ptr not in s['owned'];s['owned'][ptr]=a[0]
                cpu.mem_write(ptr,b'\xa5'*a[0]);s['events'].append(('allocate',a[0]));finish(ptr);return
            if at==0x2dafe14:
                assert a[0] in s['owned'];del s['owned'][a[0]];s['events'].append('free_no_listener');finish(0);return
            if at in (0x1660140,0x165ff40):
                if at==0x1660140:assert s['depth']==0;s['depth']=1;s['events'].append('lock')
                else:assert s['depth']==1;s['depth']=0;s['events'].append('unlock')
                finish(0);return
            if at==0x165d990:
                assert a[0]==0x91165d0 and s['depth']==1 and cpu.mem_read(0x9116600,1)==b'\0'
                s['events'].append('wake');finish(0);return
            if at==0x2db0570:
                assert a[0]==INFRA and struct.unpack('<I',cpu.mem_read(INFRA,4))[0]==0x21c
                assert s['owned'].pop(INFRA)==4;s['events'].append('infra21C');finish(0);return
            if at==NOTIFY:
                assert a[:2]==[CALLBACK,PAYLOAD] and s['depth']==1
                assert s['owned'].pop(PAYLOAD)==1;s['events'].append('native_listener');finish(0);return
            if at==COUNT_NOTIFY:
                assert a[:2]==[COUNTCB,COUNT] and s['depth']==1
                assert s['owned'].pop(COUNT)==16;s['events'].append('ordinary_count_listener');finish(0);return
            if at==ORIGINAL:
                assert a[0]==0x80020002 and a[1]==MESSAGE
                assert bytes(cpu.mem_read(MESSAGE,16))==s['before'];s['returned']+=1
                cpu.mem_unmap(MESSAGE,4096);s['unmapped']=True;s['events'].append('original_free')
                finish(s['return_value']);return
            if name:raise AssertionError('Unmodeled import '+name)
        def invalid(cpu,access,address,size,value,_):
            fault=dict(lazy=lazy,PC=hex(cpu.reg_read(R.UC_ARM64_REG_PC)),address=hex(address),bytes=size,events=s['events'])
            (out/'fault.private.json').write_text(json.dumps(fault,indent=2));print(fault);return False
        u.hook_add(UC_HOOK_CODE,actor);u.hook_add(UC_HOOK_MEM_INVALID,invalid)
        def run(entry,args=(),stop=STOP):
            s['stop']=stop
            for i in range(29):u.reg_write(getattr(R,'UC_ARM64_REG_X'+str(i)),0x100000+i)
            for reg,value in zip((R.UC_ARM64_REG_X0,R.UC_ARM64_REG_X1,R.UC_ARM64_REG_X2),args):u.reg_write(reg,value)
            u.reg_write(R.UC_ARM64_REG_SP,STACK+0x8000);u.reg_write(R.UC_ARM64_REG_X29,STACK+0x8000)
            u.reg_write(R.UC_ARM64_REG_X19,MESSAGE);u.reg_write(R.UC_ARM64_REG_X30,STOP)
            if entry==OTHER:u.reg_write(R.UC_ARM64_REG_X16,0x1660350)
            u.emu_start(entry,stop,count=50000)
            assert u.reg_read(R.UC_ARM64_REG_PC)==stop and u.reg_read(R.UC_ARM64_REG_SP)==STACK+0x8000
            return u.reg_read(R.UC_ARM64_REG_X0)
        assert run(symbols['precapture_ap_timeshift_install'],(0,))==0
        assert word(0x5bc29b0)==symbols['free_message'] and s['permissions']==[3,1]
        if lazy:assert 'resolve_native_free' in s['events']
        assert run(symbols['precapture_ap_timeshift_install'],(0,))==0xfffffff0 # int -16
        cases=0
        for nid,present,retval in itertools.product(range(0x101f,0x1023),(False,True),(0,0x123456789abcdef0)):
            if s['unmapped']:u.mem_map(MESSAGE,4096);s['unmapped']=False
            before=struct.pack('<BBHIII',4,0,nid,16,0,0x12345678);u.mem_write(MESSAGE,before)
            s.update(events=[],source=0x90040193,owned={},depth=0,returned=0,return_value=retval,before=before,free_before=None)
            for listener in profile['listeners']:put(listener['slot'],CALLBACK if present else 0)
            u.mem_write(0x9116600,b'\1');put(STACK+0x80a0,MESSAGE)
            assert run(0x3531660,stop=0x35316dc)==retval
            assert s['returned']==1 and not s['owned'] and s['depth']==0
            assert s['events'].count('native_listener')==int(present)
            assert s['events'][-1]=='original_free'
            assert u.mem_read(0x9116600,1)==(b'\0' if nid==0x1022 else b'\1')
            assert [u.reg_read(getattr(R,'UC_ARM64_REG_X'+str(i))) for i in range(19,30)]==s['free_before']
            cases+=1
        # Accepted source variants, rejected source, ordinary and other-caller
        # paths all retain one original free and never duplicate old handlers.
        for source,nid,kind,other,expected in (
            (0x90030001,0x101f,4,False,True),(0x8102021f,0x101f,4,False,True),(0x90bf0274,0x101f,4,False,True),
            (0x12345678,0x101f,4,False,False),(0x90040193,0x101f,0x11,False,False),
            (0x90040193,0x1007,4,False,False),(0x90040193,0x101f,4,True,False)):
            u.mem_map(MESSAGE,4096);s['unmapped']=False
            before=struct.pack('<BBHIII',kind,0,nid,16,0,0x12345678);u.mem_write(MESSAGE,before)
            s.update(events=[],source=source,owned={},depth=0,returned=0,return_value=0,before=before,free_before=None)
            for listener in profile['listeners']:put(listener['slot'],CALLBACK)
            put(0x9116608,COUNTCB);put(STACK+0x80a0,MESSAGE)
            entry=OTHER if other else 0x3531660 if nid==0x1007 else 0x35316cc
            assert run(entry,(0x80020002,MESSAGE),stop=OTHER+4 if other else 0x35316dc)==0
            assert s['returned']==1 and not s['owned'] and s['depth']==0
            assert s['events'].count('native_listener')==int(expected)
            if nid==0x1007:assert s['events'].count('ordinary_count_listener')==1
            cases+=1
        run(symbols['precapture_ap_timeshift_snapshot'],(OUTPUT,))
        snapshot=struct.unpack('<5I',u.mem_read(OUTPUT,20));assert snapshot==(1,7,4,4,4),snapshot
        boot='00000000-0000-0000-0000-000000000000'
        log=struct.pack('<8sIIQq40s',b'PCLOG003',1,256,1356,123,boot.encode()+b'\n\0\0\0')
        log+=struct.pack('<IIQ16I',10,80,0,*snapshot,*([0]*11))
        decoded=decode_flight(log,nonce=1356,boot=boot)['records'][0]['AP_timeshift_receiver']
        assert decoded['installed']==1 and list(decoded['notification_counts'].values())==list(snapshot[1:])
        assert decoded['counts_are_not_card_or_pixel_reference_completions']
        (out/(('lazy' if lazy else 'resolved')+'-receiver.private.bin')).write_bytes(log)
        results.append(dict(lazy_import=lazy,cases=cases,installed_import_pointer=True,source_contract_and_original_PLT_executed=True,
            actual_merged_DSO_binding_and_forwarding_executed=True,first_notification_not_lost=True,
            original_native_dispatch_and_ordinary1007_preserved=True,message_unmapped_inside_original_free=True,
            original_full_register_return_value_and_callee_saved_preserved=True,permissions_restored=True,snapshot=list(snapshot)))
    report=dict(camera_IO=False,loaded_to_camera=False,cases=results,
        DSO_relocations_modeled_without_running_constructors=True,
        permissions_libdl_source_heap_pthread_infra_and_virtual_listener_are_actors=True,
        worker_startup_model_thread_card_and_pixel_lifecycle_not_verified=True)
    (out/'report.private.json').write_text(json.dumps(report,indent=2));return report

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('module','ap','output'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--module-file',default='menu.debug.so')
    a=p.parse_args();print(json.dumps(verify(a.module,a.ap,a.output,module_file=a.module_file),indent=2))
