"""Build the native AP companion with structural ABI and native call profiles."""
import argparse,json,struct,subprocess,io
from pathlib import Path
from elftools.elf.elffile import ELFFile


def build(zig,core,ap,out,*,test_ports=False,ap_layout=None,startup=False):
    out.mkdir(exist_ok=False);blob=core.read_bytes();raw=ap.read_bytes()
    root=Path(__file__).parent
    # Stable ABI identifier, not a source/content digest or admission list.
    profile_token=0x504342494e440004
    words=struct.unpack_from('<16I',raw,0x3573c2c)
    slot=ap_layout['owned_callback_RVA'] if ap_layout else 0
    call_word=int.from_bytes(bytes.fromhex(next(w['after'] for w in ap_layout['windows'] if w['offset']==0x2dfdb00)),'little') if ap_layout else 0
    extra=f'#define PC_AP_MENU_SLOT_RVA 0x{slot:x}u\n#define PC_AP_MENU_CALL_RVA 0x2dfdb00u\n#define PC_AP_MENU_CALL_WORD 0x{call_word:x}u\n'
    mr_slot=ap_layout.get('MR_callback_RVA',0) if ap_layout else 0
    extra+=f'#define PC_AP_MR_SLOT_RVA 0x{mr_slot:x}u\n'
    record_slot=ap_layout.get('record_callback_RVA',0) if ap_layout else 0
    record_word=int.from_bytes(bytes.fromhex(next(w['after'] for w in ap_layout['windows'] if w['offset']==0x357cbec)),'little') if record_slot else 0
    extra+=f'#define PC_AP_RECORD_SLOT_RVA 0x{record_slot:x}u\n#define PC_AP_RECORD_CALL_RVA 0x357cbecu\n#define PC_AP_RECORD_CALL_WORD 0x{record_word:x}u\n#define PC_AP_RECORD_ORIGINAL_RVA 0x165e280u\n'
    elf=ELFFile(io.BytesIO(raw));plt=elf.get_section_by_name('.plt')
    record_reloc=list(elf.get_section_by_name('.rela.plt').iter_relocations())[(0x165e280-plt['sh_addr']-32)//16]
    symbol=elf.get_section_by_name('.dynsym').get_symbol(record_reloc['r_info_sym'])
    assert symbol.name=='_ZN3mpr11RecordStillERKNS_18recordStillInParamEPNS_19recordStillOutParamE'
    assert record_reloc['r_info_type']==1026 and not record_reloc['r_addend']
    lazy=plt['sh_addr']
    got_segment=next(s for s in elf.iter_segments() if s['p_type']=='PT_LOAD' and
        s['p_vaddr']<=record_reloc['r_offset']<record_reloc['r_offset']+8<=s['p_vaddr']+s['p_filesz'])
    got_file=got_segment['p_offset']+record_reloc['r_offset']-got_segment['p_vaddr']
    assert struct.unpack_from('<Q',raw,got_file)[0]==lazy
    extra+=f'#define PC_AP_RECORD_GOT_RVA 0x{record_reloc["r_offset"]:x}u\n'
    extra+=f'#define PC_AP_RECORD_LAZY_RVA 0x{lazy:x}u\n'
    extra+='static const unsigned pc_ap_record_lazy_words[8]={'+','.join(hex(v)+'u' for v in struct.unpack_from('<8I',raw,lazy))+'};\n'
    for name,key in (('menu','trampoline_RVA'),('record','record_trampoline_RVA')):
        at=ap_layout.get(key,0) if ap_layout else 0
        stub_bytes=next((bytes.fromhex(w['after'])[:52] for w in ap_layout['windows'] if w['offset']==at),bytes(52)) if at else bytes(52)
        extra+=f'#define PC_AP_{name.upper()}_BRIDGE_RVA 0x{at:x}u\n'
        extra+='static const unsigned pc_ap_'+name+'_bridge_words[13]={'+','.join(hex(v)+'u' for v in struct.unpack('<13I',stub_bytes))+'};\n'
    for name,offset in (('record_plt',0x165e280),):
        values=struct.unpack_from('<4I',raw,offset)
        extra+='static const unsigned pc_ap_'+name+'_words[4]={'+','.join(hex(v)+'u' for v in values)+'};\n'
    for name,address in (('SENDER',0x35358b8),('GET_SWITCH',0x1bcfcc0),('SET_SWITCH',0x1bf8028)):
        extra+=f'#define PC_AP_{name}_RVA 0x{address:x}u\n'
        values=struct.unpack_from('<16I',raw,address)
        extra+='static const unsigned pc_ap_'+name.lower()+'_words[16]={'+','.join(hex(v)+'u' for v in values)+'};\n'
    for name,address in (('MYMENU_GET',0x2237204),('MYMENU_SET',0x25f32f0),('MYMENU_MAP',0x1b6dcb4),('GET_TIME',0x1bcfbe0),('GET_TRIGGER',0x1bcf710)):
        extra+=f'#define PC_AP_{name}_RVA 0x{address:x}u\n'
        count=44 if name=='MYMENU_SET' else 16
        values=struct.unpack_from('<'+str(count)+'I',raw,address)
        extra+='static const unsigned pc_ap_'+name.lower()+'_words['+str(count)+']={'+','.join(hex(v)+'u' for v in values)+'};\n'
    for name,descriptor,limit in (('switch',0x59e4108,2),('time',0x5a31160,20),('trigger',0x59fa790,3)):
        at=descriptor-0x10000;count=struct.unpack_from('<I',raw,at+0x54)[0];table=struct.unpack_from('<Q',raw,at+0x58)[0]-0x10000
        assert count==limit
        items=[None]*limit
        for i in range(count):
            row_value,rowid=struct.unpack_from('<I',raw,table+i*0xb8+0x60)[0],struct.unpack_from('<I',raw,table+i*0xb8+4)[0]
            assert row_value<limit and items[row_value] is None;items[row_value]=rowid
        extra+='static const unsigned pc_menu_'+name+'_items['+str(limit)+']={'+','.join(str(v)+'u' for v in items)+'};\n'
    notifications=bool(ap_layout)
    if notifications:
        from build_ap_timeshift_forward import build as forwarding,receive_profile
        source=forwarding(zig,ap,out/'native-notification-source')
        receive_profile(ap,source,out)
    extra+='#define PC_BIND_NATIVE_TIMESHIFT_RECEIVE '+str(int(notifications))+'\n'
    (out/'pc_binding_profile.private.h').write_text(
        '#define PC_AP_FINISH_RVA 0x3573c2cu\n'+
        f'#define PC_BIND_PROFILE_TOKEN 0x{profile_token:016x}ull\n'+
        f'#define PC_CORE_BYTES {len(blob)}u\n'+
        'static const unsigned pc_ap_finish_words[16]={'+','.join(hex(v)+'u' for v in words)+'};\n'+extra,encoding='utf-8')
    target=out/'a7c2-precapture-binding.so'
    cmd=[str(zig),'cc','-target','aarch64-linux-gnu.2.25','-O2','-g','-shared','-fPIC',
        '-fvisibility=hidden','-mno-outline-atomics','-Wl,-z,nodelete','-Wl,-soname,a7c2-precapture-binding.so',
        '-I',str(out),'-I',str(root),str(root/'native_ap_binding.c'),str(root/'native_trace.c'),str(root/'native_menu_entry.c'),
        str(root/'ap_mr_packet.c'),
        *([str(root/'native_ap_timeshift_receive.c'),str(root/'ap_timeshift_forward.c')]if notifications else []),
        *([str(root/'native_precapture_startup.c'),'-DPC_BIND_AUTOSTART=1']if startup else []),
        '-pthread','-ldl','-o',str(target)]
    if test_ports:cmd.insert(2,'-DPC_BIND_TEST_PORTS=1')
    result=subprocess.run(cmd,capture_output=True,text=True,timeout=120)
    (out/'compile.log').write_text(result.stdout+result.stderr,encoding='utf-8')
    if result.returncode:raise RuntimeError(result.stderr[-4000:])
    report=dict(schema='OFFLINE_NATIVE_AP_RESIDENT_BINDING/1',camera_IO=False,
        own_core_bytes=len(blob),binding_bytes=target.stat().st_size,
        test_ports=test_ports,source_AP_prefix_profile_only=True,actual_camera_attachment=False,
        profile_token=profile_token,CP_high_image_version=5,trace_ABI=4,
        menu_published=False,MR_packet_bridge_available=bool(mr_slot),MR_bridge_published=False,
        native_timeshift_notifications_linked=notifications,notification_receive_thread_added=False,
        startup_constructor=startup,startup_waits_in_constructor=False,
        complete_joint_candidate=False)
    (out/'binding.private.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    return target,report


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('zig','core','ap','output'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--test-ports',action='store_true')
    p.add_argument('--ap-layout',type=Path);a=p.parse_args()
    layout=json.loads(a.ap_layout.read_text(encoding='utf-8')) if a.ap_layout else None
    target,_=build(a.zig,a.core,a.ap,a.output,test_ports=a.test_ports,ap_layout=layout);print(target)


if __name__=='__main__':main()
