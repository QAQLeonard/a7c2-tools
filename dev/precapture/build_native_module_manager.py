"""Build the one-per-boot AP module manager and its fixed SDK launcher."""
import argparse,json,re,subprocess
from pathlib import Path
from elftools.elf.elffile import ELFFile
from support.elf import codegen_flags,check_integer_isa
from support.joint_host import compact

def build(zig,out,*,prefix,nonce):
    if not re.fullmatch(r'pc-[0-9a-f]{16}',prefix):raise ValueError('Owned prefix required')
    out.mkdir(exist_ok=False)
    root=Path(__file__).parent
    request='/tmp/jiritsu/'+prefix+'-q.bin'
    result='/tmp/jiritsu/'+prefix+'-r.bin'
    (out/'module_manager_profile.h').write_text(
        '#define MANAGER_REQUEST_PATH '+json.dumps(request)+'\n'+
        '#define MANAGER_RESULT_PATH '+json.dumps(result)+'\n'+
        '#define MANAGER_JOB_DIRECTORY "/tmp/jiritsu"\n')
    def compile(source,target,extra):
        command=[str(zig),'cc','-target','aarch64-linux-gnu.2.25',*codegen_flags('aarch64'),
            '-O2','-g','-shared','-fPIC','-fvisibility=hidden','-mno-outline-atomics',
            '-I',str(out),'-I',str(root),str(root/source),'-pthread','-ldl',*extra,'-o',str(target)]
        run=subprocess.run(command,capture_output=True,text=True,timeout=120)
        if run.returncode:raise RuntimeError(run.stderr)
    manager=out/(prefix+'-a.so')
    launcher=out/'module-launcher.so'
    compile('native_module_manager.c',out/'manager.debug.so',['-Wl,-z,nodelete','-Wl,-soname,'+manager.name])
    compact(zig,out/'manager.debug.so',manager)
    (out/'heap_launcher_profile.h').write_text(
        '#define HEAP_AUX_PATH '+json.dumps('/tmp/jiritsu/'+manager.name)+'\n'+
        '#define HEAP_LOAD_REPORT '+json.dumps('/tmp/jiritsu/'+prefix+'-l.bin')+'\n'+
        '#define HEAP_AUX_BYTES '+str(manager.stat().st_size)+'u\n'+
        '#define HEAP_AUX_READY_SYMBOL "camera_manager_start_status_v1"\n'+
        '#define HEAP_LAUNCH_NONCE '+str(nonce)+'ull\n')
    compile('native_heap_launcher.c',out/'launcher.debug.so',[])
    compact(zig,out/'launcher.debug.so',launcher)
    for target,nodelete in ((manager,True),(launcher,False)):
        with target.open('rb') as stream:
            elf=ELFFile(stream);check_integer_isa(elf,'aarch64')
            dynamic=elf.get_section_by_name('.dynamic')
            actual=any(t.entry.d_tag=='DT_FLAGS_1' and t.entry.d_val&8 for t in dynamic.iter_tags())
            assert actual==nodelete and all(s['p_flags']&3!=3 for s in elf.iter_segments() if s['p_type']=='PT_LOAD')
    meta=dict(camera_IO=False,prefix=prefix,nonce=nonce,request_path=request,result_path=result,
        request_bytes=112,result_header_bytes=112,result_capacity=8192,
        manager_bytes=manager.stat().st_size,launcher_bytes=launcher.stat().st_size)
    (out/'manager.private.json').write_text(json.dumps(meta,indent=2))
    return meta

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--zig',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--prefix',required=True)
    parser.add_argument('--nonce',type=lambda value:int(value,0),required=True)
    args=parser.parse_args()
    print(build(args.zig,args.output,prefix=args.prefix,nonce=args.nonce))
