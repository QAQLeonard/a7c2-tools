"""Build a retained one-batch AP client and unloadable fixed launcher."""
import argparse,json,re,subprocess
from pathlib import Path
from elftools.elf.elffile import ELFFile
from support.elf import codegen_flags,check_integer_isa
from support.joint_host import compact
def build(zig,profile,module,out,*,nonce,owner,old_boot,prefix,feature=None,read_feature=None,load_only=False,job_mode=False,publish_control=False,install_only=False):
    if not re.fullmatch('pc-[0-9a-f]{16}',prefix) or not 0<owner<0x3fffffff:raise ValueError('Owned prefix and bounded owner required')
    out.mkdir(exist_ok=False);root=Path(__file__).parent
    (out/'pc_binding_profile.private.h').write_bytes(profile.read_bytes())
    meta=json.loads((module/'module.private.json').read_text());payload=(module/'cp-data-resources.code.bin').read_bytes()
    macros={'MODULE_CLIENT_REPORT':json.dumps('/tmp/jiritsu/'+prefix+'-r.bin'),
        'MODULE_CLIENT_CLOSED':json.dumps('/tmp/jiritsu/'+prefix+'-c.bin'),
        'MODULE_CLIENT_NONCE':str(nonce)+'ull','MODULE_CLIENT_OWNER':str(owner)+'u','MODULE_CLIENT_OLD_BOOT':json.dumps(old_boot),
        'MODULE_CORE_BYTES':str(len(payload))+'u','MODULE_CORE_INIT':str(meta['exports']['cp_runtime_initialize'])+'u',
        'MODULE_CORE_REQUEST':str(meta['exports']['cp_runtime_request'])+'u'}
    if read_feature:
        if feature:raise ValueError('Load and read modes are separate transactions')
        macros.update(MODULE_READ_FEATURE='1',MODULE_CLIENT_EXPECT_BOOT=json.dumps(read_feature['boot']),
            MODULE_FEATURE_OWNER=str(read_feature['owner'])+'u',MODULE_FEATURE_NONCE=str(read_feature['nonce'])+'u',
            MODULE_FEATURE_ACTIVE_MASK=str(read_feature.get('active_mask',3))+'u')
        if read_feature.get('kind')=='frame':
            macros['MODULE_READ_FRAME_WATCH']='1'
            if read_feature.get('diagnostics'):macros['MODULE_FRAME_DIAGNOSTICS']='1'
    if load_only:
        if not feature or read_feature:raise ValueError('Existing-core load requires exactly one feature')
        macros.update(MODULE_LOAD_FEATURE_ONLY='1',MODULE_CLIENT_EXPECT_BOOT=json.dumps(old_boot))
    if job_mode:macros['MODULE_JOB_API']='1'
    if install_only:macros['MODULE_RUNTIME_INSTALL_ONLY']='1'
    (out/'module_client_profile.h').write_text(''.join('#define '+k+' '+v+'\n' for k,v in macros.items())+
        'static const unsigned char module_core_payload[]={'+','.join(map(str,payload))+'};\n')
    feature_bytes=0
    control_feature=False
    if feature:
        fm=json.loads((feature/'feature.private.json').read_text());fp=(feature/fm.get('code_file','s1-passive.code.bin')).read_bytes();feature_bytes=len(fp)
        control_feature=fm.get('initialize_export')=='cp_precapture_initialize'
        macros=dict(MODULE_FEATURE_OWNER=str(owner+1)+'u',MODULE_FEATURE_NONCE=str(owner+2)+'u',
                    MODULE_FEATURE_BYTES=str(len(fp))+'u',MODULE_FEATURE_STATE_BYTES=str(fm['state_bytes'])+'u',
                    MODULE_FEATURE_INIT=str(fm['exports'][fm.get('initialize_export','cp_s1_initialize')])+'u',
                    MODULE_FEATURE_REQUEST=str(fm['exports'][fm.get('request_export','cp_s1_request')])+'u',
                    MODULE_FEATURE_ACTIVE_MASK=str(fm.get('callback_mask',3))+'u')
        if 'state_binding' in fm:
            bind=fm['state_binding'];at=bind['offset']
            if bind['bytes']!=4 or at&3 or fp[at:at+4]!=bytes(4):raise ValueError('State fixup differs')
            macros['MODULE_FEATURE_STATE_BIND_OFFSET']=str(at)+'u'
        if control_feature:macros['MODULE_CONTROL_FEATURE']='1'
        if publish_control:
            if not control_feature or not meta.get('native_hook_directory'):raise ValueError('Control publication requires matching controller and hook-directory core')
            macros['MODULE_CONTROL_PUBLISH']='1'
            for name in ('REFERENCE','ARBITRATION','RELEASE'):
                macros['MODULE_CONTROL_'+name]=str(fm['exports']['cp_precapture_'+name.lower()+'_native'])+'u'
        with (out/'module_client_profile.h').open('a') as stream:
            stream.write(''.join('#define '+k+' '+v+'\n' for k,v in macros.items())+
                         'static const unsigned char module_feature_payload[]={'+','.join(map(str,fp))+'};\n')
    aux=out/(prefix+'-a.so');launcher=out/'module-launcher.so'
    def compile(source,target,extra):
        cmd=[str(zig),'cc','-target','aarch64-linux-gnu.2.25',*codegen_flags('aarch64'),'-O2','-g','-shared','-fPIC','-fvisibility=hidden','-mno-outline-atomics','-I',str(out),str(root/source),'-pthread','-ldl',*extra,'-o',str(target)]
        r=subprocess.run(cmd,capture_output=True,text=True,timeout=120)
        if r.returncode:raise RuntimeError(r.stderr)
    if job_mode:
        compile('native_module_client.c',out/'job.debug.so',['-Wl,-soname,'+aux.name])
        compact(zig,out/'job.debug.so',aux)
    else:
        compile('native_module_client.c',aux,['-Wl,-z,nodelete','-Wl,-soname,'+aux.name])
    if not job_mode:
        macros={'HEAP_AUX_PATH':json.dumps('/tmp/jiritsu/'+aux.name),'HEAP_LOAD_REPORT':json.dumps('/tmp/jiritsu/'+prefix+'-l.bin'),
            'HEAP_AUX_BYTES':str(aux.stat().st_size)+'u','HEAP_LAUNCH_NONCE':str(nonce)+'ull'}
        (out/'heap_launcher_profile.h').write_text(''.join('#define '+k+' '+v+'\n' for k,v in macros.items()))
        compile('native_heap_launcher.c',launcher,[])
    for target,nodelete in ((aux,not job_mode),(launcher,False)) if not job_mode else ((aux,False),):
        with target.open('rb') as stream:
            e=ELFFile(stream);check_integer_isa(e,'aarch64')
            actual=any(t.entry.d_tag=='DT_FLAGS_1' and t.entry.d_val&8 for t in e.get_section_by_name('.dynamic').iter_tags())
            assert actual==nodelete and all(s['p_flags']&3!=3 for s in e.iter_segments() if s['p_type']=='PT_LOAD')
    result=dict(camera_IO=False,nonce=nonce,owner=owner,installation_boot=old_boot,prefix=prefix,core_bytes=len(payload),
        report_bytes=(8168 if read_feature.get('diagnostics') else 7608) if read_feature else 3688 if publish_control else 3240 if control_feature else 2904 if feature else 2120,stages=(72 if read_feature.get('diagnostics') else 67) if read_feature else 32 if publish_control else 28 if control_feature else 25 if feature else 18,one_batch=True,upload_readback_in_each_reply=True,final_state_lease_bytes=0 if install_only else 65536,
        aux_bytes=aux.stat().st_size,launcher_bytes=launcher.stat().st_size if not job_mode else 0,job_mode=job_mode,loaded=False)
    if feature:result.update(feature_bytes=feature_bytes,feature_owner=owner+1,feature_nonce=owner+2,
        feature_callback_mask=fm.get('callback_mask',3),feature_state_binding=fm.get('state_binding'),feature_code_file=fm.get('code_file','s1-passive.code.bin'))
    if load_only:result.update(core_bytes=0,uses_existing_core=True,expected_boot=old_boot)
    if control_feature:result.update(control_feature=True,controller_default_OFF=True,native_registration_cycle=True,capture_controls_enabled=False)
    if publish_control:result.update(control_publication=True,native_registration_cycle=False,bridge_mask=127)
    if install_only:result['test_data_allocation_cycle']=False
    if read_feature:result.update(core_bytes=0,read_feature=read_feature,uploads_CP_code=False,restores_original_S1_objects=True)
    (out/'client.private.json').write_text(json.dumps(result,indent=2));return result
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('zig','profile','module','output'):p.add_argument('--'+n,type=Path,required=True)
    for n in ('nonce','owner'):p.add_argument('--'+n,type=lambda s:int(s,0),required=True)
    p.add_argument('--old-boot',required=True);p.add_argument('--prefix',required=True);p.add_argument('--feature',type=Path);p.add_argument('--load-only',action='store_true');p.add_argument('--job-mode',action='store_true');p.add_argument('--publish-control',action='store_true');p.add_argument('--install-only',action='store_true');a=p.parse_args()
    print(build(a.zig,a.profile,a.module,a.output,nonce=a.nonce,owner=a.owner,old_boot=a.old_boot,prefix=a.prefix,feature=a.feature,load_only=a.load_only,job_mode=a.job_mode,publish_control=a.publish_control,install_only=a.install_only))
