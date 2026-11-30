"""Actual host loader/thread lifetime against explicit platform wire fixtures."""
import argparse,json,re,subprocess
from pathlib import Path


def linux(path):
    p=path.resolve().as_posix();return '/mnt/'+p[0].lower()+p[2:]


def verify(client,wire_path,out,scenarios=None):
    out.mkdir(exist_ok=False);root=Path(__file__).parent.resolve()
    meta=json.loads((client/'client.private.json').read_text());wire=json.loads(wire_path.read_text())
    (out/'pc_binding_profile.private.h').write_bytes((client/'pc_binding_profile.private.h').read_bytes())
    text=(client/'module_client_profile.h').read_text()
    for macro,name in [('MODULE_CLIENT_REPORT','current-report.bin'),('MODULE_CLIENT_CLOSED','current-closed.bin')]:
        text=re.sub('#define '+macro+' .*','#define '+macro+' '+json.dumps(linux(out/name)),text)
    text=re.sub('#define MODULE_CLIENT_OLD_BOOT .*','#define MODULE_CLIENT_OLD_BOOT "11111111-1111-4111-8111-111111111111"',text)
    if meta.get('read_feature') or meta.get('uses_existing_core'):
        actual=subprocess.run(['wsl','-d','Ubuntu-22.04','--','cat','/proc/sys/kernel/random/boot_id'],capture_output=True,text=True,check=True).stdout.strip()
        text=re.sub('#define MODULE_CLIENT_EXPECT_BOOT .*','#define MODULE_CLIENT_EXPECT_BOOT '+json.dumps(actual),text)
    (out/'module_client_profile.h').write_text(text)
    (out/'wire_fixture.h').write_text('static const unsigned wire_fixture[][24]={'+','.join(
        '{'+','.join(str(v)+'u' for v in row['request']+row['reply'])+'}' for row in wire)+'};\n#define WIRE_COUNT '+str(len(wire))+'u\n')
    def run(args):
        r=subprocess.run(['wsl','-d','Ubuntu-22.04','--',*args],capture_output=True,text=True,timeout=60)
        if r.returncode:raise RuntimeError(r.stdout+r.stderr)
        return r.stdout
    run(['mkdir','-p','/tmp/jiritsu'])
    aux=out/'fixture-module-aux.so';launcher=out/'launcher.so';host=out/'host'
    base=['gcc','-O2','-fPIC','-I',linux(out)]
    run(base+['-shared','-fvisibility=hidden','-Wl,-z,nodelete','-Wl,-soname,'+aux.name,linux(root/'native_module_client.c'),'-pthread','-ldl','-o',linux(aux)])
    (out/'heap_launcher_profile.h').write_text('#define HEAP_AUX_PATH '+json.dumps(linux(aux))+
        '\n#define HEAP_LOAD_REPORT '+json.dumps(linux(out/'current-loader.bin'))+
        '\n#define HEAP_AUX_BYTES '+str(aux.stat().st_size)+'u\n#define HEAP_LAUNCH_NONCE '+str(meta['nonce'])+'ull\n')
    run(base+['-shared','-fvisibility=hidden',linux(root/'native_heap_launcher.c'),'-ldl','-o',linux(launcher)])
    run(base+['-rdynamic',linux(root/'vm/module_client_host_fixture.c'),'-pthread','-ldl','-o',linux(host)])
    results=[]
    for scenario in (scenarios if scenarios is not None else (0,1,2,4) if meta.get('read_feature') else range(5)):
        result=run([linux(host),linux(launcher),aux.name,str(scenario)]).strip();results.append(result)
        case=out/str(scenario);case.mkdir()
        for name in ('report','closed','loader'):
            p=out/('current-'+name+'.bin')
            if p.exists():p.rename(case/(name+'.private.bin'))
    result=dict(camera_IO=False,real_host_libc_threads_loader=True,wire_is_explicit_fixture=True,cases=results)
    (out/'report.private.json').write_text(json.dumps(result,indent=2));return result


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('client','wire','output'):p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--scenarios',type=lambda s:[int(v) for v in s.split(',')])
    a=p.parse_args();print(json.dumps(verify(a.client,a.wire,a.output,a.scenarios),indent=2))
