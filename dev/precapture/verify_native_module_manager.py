"""Host loader integration for two sequential manager jobs."""
import argparse,json,re,subprocess
from pathlib import Path

def linux(path):
    resolved=path.resolve().as_posix()
    return '/mnt/'+resolved[0].lower()+resolved[2:]

def verify(client,wire,out,unknown=False):
    out.mkdir(exist_ok=False)
    root=Path(__file__).parent.resolve()
    profile=(client/'module_client_profile.h').read_text()
    profile=re.sub(r'#define MODULE_CLIENT_OLD_BOOT .*',
        '#define MODULE_CLIENT_OLD_BOOT "11111111-1111-4111-8111-111111111111"',profile)
    if '#define MODULE_CLIENT_EXPECT_BOOT ' in profile:
        boot=subprocess.run(['wsl','-d','Ubuntu-22.04','--','cat','/proc/sys/kernel/random/boot_id'],
            capture_output=True,text=True,encoding='utf-8',check=True).stdout.strip()
        profile=re.sub(r'#define MODULE_CLIENT_EXPECT_BOOT .*','#define MODULE_CLIENT_EXPECT_BOOT '+json.dumps(boot),profile)
    (out/'module_client_profile.h').write_text(profile)
    (out/'pc_binding_profile.private.h').write_bytes((client/'pc_binding_profile.private.h').read_bytes())
    rows=json.loads(wire.read_text())
    (out/'wire_fixture.h').write_text('static const unsigned wire_fixture[][24]={'+','.join(
        '{'+','.join(str(value)+'u' for value in row['request']+row['reply'])+'}' for row in rows)+
        '};\n#define WIRE_COUNT '+str(len(rows))+'u\n')
    manager_prefix='pc-000000000000035e'
    (out/'module_manager_profile.h').write_text(
        '#define MANAGER_REQUEST_PATH '+json.dumps(linux(out/(manager_prefix+'-q.bin')))+'\n'+
        '#define MANAGER_RESULT_PATH '+json.dumps(linux(out/(manager_prefix+'-r.bin')))+'\n'+
        '#define MANAGER_JOB_DIRECTORY '+json.dumps(linux(out))+'\n')
    def run(arguments):
        completed=subprocess.run(['wsl','-d','Ubuntu-22.04','--',*arguments],
            capture_output=True,text=True,encoding='utf-8',errors='replace',timeout=120)
        if completed.returncode:raise RuntimeError(completed.stdout+completed.stderr)
        return completed.stdout
    base=['gcc','-O2','-fPIC','-I',linux(out),'-I',linux(root)]
    manager=out/(manager_prefix+'-a.so')
    job=out/'pc-0000000000000360-a.so'
    second=out/'pc-0000000000000361-a.so'
    retained=out/'pc-0000000000000362-a.so'
    host=out/'host'
    run(base+['-shared','-fvisibility=hidden','-Wl,-z,nodelete',linux(root/'native_module_manager.c'),'-pthread','-ldl','-o',linux(manager)])
    run(base+['-shared','-fvisibility=hidden','-Wl,-soname,'+job.name,linux(root/'native_module_client.c'),'-pthread','-ldl','-o',linux(job)])
    run(base+['-shared','-fvisibility=hidden','-Wl,-soname,'+second.name,linux(root/'vm/module_manager_noop_job.c'),'-o',linux(second)])
    run(base+['-shared','-fvisibility=hidden','-Wl,-z,nodelete','-Wl,-soname,'+retained.name,linux(root/'vm/module_manager_retained_job.c'),'-o',linux(retained)])
    run(base+['-rdynamic',linux(root/'vm/module_manager_host_fixture.c'),'-pthread','-ldl','-o',linux(host)])
    result=run([linux(host),linux(manager),linux(job),linux(second),linux(retained),'unknown' if unknown else 'normal']).strip()
    report=dict(camera_IO=False,loader_is_real=True,wire_is_explicit_fixture=True,result=result,
        manager_result=(manager_prefix+'-r.bin'))
    (out/'report.private.json').write_text(json.dumps(report,indent=2))
    return report

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--client',type=Path,required=True)
    parser.add_argument('--wire',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--unknown',action='store_true')
    args=parser.parse_args()
    print(json.dumps(verify(args.client,args.wire,args.output,args.unknown),indent=2))
