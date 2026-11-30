"""Build the native-menu companion against the installed AP bridge."""
import argparse,io,json,re,subprocess
from pathlib import Path
from elftools.elf.elffile import ELFFile
from support.elf import codegen_flags,check_integer_isa
from build_native_passive_capture import image_bytes,compact

def build(zig,ap,permissions,out,*,owner,nonce,boot,prefix,worker_nonce,flight_recorder=False,bulk_flight=False,passive_profile=None,native_notifications=False):
    if not re.fullmatch(r'pc-[0-9a-f]{16}',prefix):raise ValueError('Owned prefix required')
    out.mkdir(exist_ok=False);root=Path(__file__).parent
    image=ELFFile(io.BytesIO(ap.read_bytes()))
    fields=[int(a,16)+int(b) for a,b in re.findall(r'^\{(0x[0-9a-f]+),(\d+)u,',permissions.read_text(),re.M)]
    if len(fields)!=29:raise ValueError('Expected the established29 pre-capture permission fields')
    bridge=image_bytes(image,0x51a6d00,64)
    assert bridge[56:]==bytes(8)
    macros=dict(MENU_SENDER_RVA='0x35358b8u',MENU_GET_SWITCH_RVA='0x1bcfcc0u',
        MENU_BRIDGE_RVA='0x51a6d00u',MENU_CALLBACK_RVA='0x51a6d38u',MENU_PERMISSION_COUNT='29u',
        MENU_CP_OWNER=str(owner)+'u',MENU_CP_NONCE=str(nonce)+'u',MENU_CONTEXT_BASE='0x10000000u',
        MENU_WORKER_NONCE=str(worker_nonce)+'ull',MENU_EXPECT_BOOT=json.dumps(boot))
    macros['MENU_FLIGHT_RECORDER']=str(int(flight_recorder))
    if bulk_flight and not flight_recorder:raise ValueError('Bulk diagnostics require the flight recorder')
    macros['MENU_FLIGHT_BULK']=str(int(bulk_flight))
    macros['MENU_PASSIVE_EMBEDDED']=str(int(passive_profile is not None))
    macros['MENU_NATIVE_TIMESHIFT_RECEIVE']=str(int(native_notifications))
    if native_notifications:
        from build_ap_timeshift_forward import build as build_forward
        result=build_forward(zig,ap,out/'native-notification-source')
        native=result['native_listener_operations'];end=result['end_main_operations']
        plt=image.get_section_by_name('.plt');rp=image.get_section_by_name('.rela.plt');sy=image.get_section(rp['sh_link'])
        imports={sy.get_symbol(x['r_info_sym']).name:(plt['sh_addr']+32+16*i,x['r_offset'])
            for i,x in enumerate(rp.iter_relocations())}
        free_plt,free_slot=imports['osal_free_msg']
        if (free_plt,free_slot)!=(0x1660350,0x5bc29b0):raise ValueError('Native free import differs')
        values=dict(FREE_PLT=free_plt,FREE_SLOT=free_slot,FREE_CALL=0x35316cc,FREE_CALL_RETURN=0x35316dc,
            LAZY_PLT=plt['sh_addr'],MESSAGE_ORIGIN=0x165f720,
            ALLOCATE=native['allocate'],RELEASE=native['release'],ENTER=native['enter'],LEAVE=native['leave'],
            CAPTURE_GUARD=end['guard'],CAPTURE_PENDING=end['pending'],CAPTURE_CONDITION=end['condition'],
            CAPTURE_ENTER=end['enter'],CAPTURE_LEAVE=end['leave'],CAPTURE_NOTIFY=end['notify_waiters'],
            INFRA_POST=end['post_infra'],INFRA_END_MAIN=end['infra_code'])
        text=''.join('#define AP_TIMESHIFT_'+key+' '+hex(value)+'u\n' for key,value in values.items())
        for name,address,count in (('free_plt',free_plt,16),('free_call',0x35316cc,20)):
            text+='static const unsigned char ap_timeshift_'+name+'[]={'+','.join(map(str,image_bytes(image,address,count)))+'};\n'
        for key in ('guard','slot'):
            text+='static const uintptr_t ap_timeshift_'+key+'s[]={'+','.join(hex(x[key])+'u' for x in result['listeners'])+'};\n'
        (out/'ap_timeshift_receive_profile.h').write_text(text)
    if passive_profile is not None:
        if not bulk_flight:raise ValueError('Embedded capture report requires the bulk flight format')
        text=passive_profile.read_text()
        for name,address,count in [('finish_prefix',0x3573c2c,64),('record_bridge',0x51a6d40,52),
                ('record_plt',0x165e280,16),('record_lazy',0x165cfd0,32)]:
            values=re.search(r'passive_'+name+r'\[\]=\{([^}]+)',text)[1]
            if bytes(int(v) for v in values.rstrip(',').split(','))!=image_bytes(image,address,count):
                raise ValueError('Passive AP profile differs: '+name)
        text=re.sub(r'#define PASSIVE_NONCE .*','#define PASSIVE_NONCE '+str(worker_nonce)+'ull',text)
        text+='\n#define PASSIVE_EMBEDDED 1\n'
        if '#define PASSIVE_IN_MEMORY 1' not in text:raise ValueError('Passive profile must use in-memory reports')
        (out/'passive_capture_profile.h').write_text(text)
    if flight_recorder:macros['MENU_FLIGHT_LOG_PATH']=json.dumps('/tmp/jiritsu/'+prefix+'-f.bin')
    header=''.join('#define '+key+' '+value+'\n' for key,value in macros.items())
    for name,data in (('menu_sender_prefix',image_bytes(image,0x35358b8,64)),
        ('menu_switch_prefix',image_bytes(image,0x1bcfcc0,64)),('menu_bridge_prefix',bridge[:52])):
        header+='static const unsigned char '+name+'[]={'+','.join(map(str,data))+'};\n'
    for name,values in (('menu_permission_fields',fields),
        ('menu_callback_slots',(0x59e41b0,0x5a50f58,0x5a51010)),
        ('menu_original_callbacks',(0x1bcfc18,0x1bcfc88,0x1bcfc50))):
        header+='static const uintptr_t '+name+'[]={'+','.join(hex(v)+'u' for v in values)+'};\n'
    (out/'precapture_menu_worker_profile.h').write_text(header)
    def compile(sources,target,extra=()):
        cmd=[str(zig),'cc','-target','aarch64-linux-gnu.2.25',*codegen_flags('aarch64'),'-O2','-g','-shared','-fPIC',
            '-fvisibility=hidden','-mno-outline-atomics','-ffunction-sections','-fdata-sections','-Wl,--gc-sections',
            '-DPRECAPTURE_ASYNC_ONLY=1','-I',str(out),'-I',str(root),*[str(root/name) for name in sources],
            '-pthread','-ldl',*extra,'-o',str(target)]
        result=subprocess.run(cmd,capture_output=True,text=True,timeout=120)
        if result.returncode:raise RuntimeError(result.stderr)
        with target.open('rb') as stream:check_integer_isa(ELFFile(stream),'aarch64')
    module=out/(prefix+'-a.so')
    sources=['native_precapture_menu_worker.c','native_menu_callback.c','menu_event_queue.c']
    if native_notifications:sources+=['native_ap_timeshift_receive.c','ap_timeshift_forward.c']
    if passive_profile is not None:sources+=['native_passive_capture_binding.c','native_capture_ingress.c','native_trace.c','writer_receipt.c']
    compile(sources,out/'menu.debug.so',
        ['-Wl,-z,nodelete','-Wl,-soname,'+module.name])
    compact(zig,out/'menu.debug.so',module)
    (out/'passive_query_profile.h').write_text('#define PASSIVE_QUERY_AUX_PATH '+json.dumps('/tmp/jiritsu/'+module.name)+'\n'+
        '#define CAMERA_SNAPSHOT_BYTES 256\n#define CAMERA_SNAPSHOT_SYMBOL "camera_feature_snapshot_v1"\n')
    compile(['native_passive_capture_query.c'],out/'query.debug.so')
    query=out/'menu-query-job.so';compact(zig,out/'query.debug.so',query)
    for path,retained in ((module,True),(query,False)):
        with path.open('rb') as stream:
            e=ELFFile(stream)
            assert any(t.entry.d_tag=='DT_FLAGS_1' and t.entry.d_val&8 for t in e.get_section_by_name('.dynamic').iter_tags())==retained
            assert all(segment['p_flags']&3!=3 for segment in e.iter_segments() if segment['p_type']=='PT_LOAD')
    report=dict(camera_IO=False,prefix=prefix,nonce=worker_nonce,CP_owner=owner,CP_nonce=nonce,boot=boot,
        module_bytes=module.stat().st_size,query_bytes=query.stat().st_size,report_bytes=256,
        menu_position_changed=False,original_menu_sender_forwarded=True,ordered_existing_menu_queue=True,
        in_memory_report=True,loaded=False,flight_recorder=flight_recorder,bulk_flight=bulk_flight,
        embedded_RawInfo_and_MPR_Finished=passive_profile is not None,
        native_timeshift_receive_hook=native_notifications,
        flight_log='/tmp/jiritsu/'+prefix+'-f.bin' if flight_recorder else None)
    (out/'menu-worker.private.json').write_text(json.dumps(report,indent=2));return report

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('zig','ap','permissions','output'):p.add_argument('--'+name,type=Path,required=True)
    for name in ('owner','nonce','worker-nonce'):p.add_argument('--'+name,type=lambda value:int(value,0),required=True)
    p.add_argument('--boot',required=True);p.add_argument('--prefix',required=True)
    p.add_argument('--flight-recorder',action='store_true');p.add_argument('--native-notifications',action='store_true');a=p.parse_args()
    print(json.dumps(build(a.zig,a.ap,a.permissions,a.output,owner=a.owner,nonce=a.nonce,boot=a.boot,prefix=a.prefix,worker_nonce=a.worker_nonce,flight_recorder=a.flight_recorder,native_notifications=a.native_notifications),indent=2))
