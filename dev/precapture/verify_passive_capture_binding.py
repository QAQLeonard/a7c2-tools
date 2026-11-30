"""Run one host-libc batch with explicit AP/MPR fixtures, never camera I/O."""
import argparse,io,json,re,subprocess
from pathlib import Path
from elftools.elf.elffile import ELFFile
from build_native_passive_capture import image_bytes


def linux(path):
    p=path.resolve().as_posix();return '/mnt/'+p[0].lower()+p[2:]


def verify(profile,out):
    out.mkdir(exist_ok=False);root=Path(__file__).parent.resolve()
    def run(args):
        r=subprocess.run(['wsl','-d','Ubuntu-22.04','--',*args],capture_output=True,text=True,timeout=90)
        if r.returncode:raise RuntimeError(r.stdout+r.stderr)
        return r.stdout
    mpr=out/'libmpr.so'
    run(['gcc','-O2','-shared','-fPIC',linux(root/'vm/passive_binding_mpr_fixture.c'),'-Wl,-soname,libmpr.so','-o',linux(mpr)])
    me=ELFFile(io.BytesIO(mpr.read_bytes()))
    sy={s.name:s for s in me.get_section_by_name('.dynsym').iter_symbols()}
    prefix=image_bytes(me,sy['_ZN3mpr14SendIssueEventENS_5EVTIDEm']['st_value'],64)
    lines=[]
    for scenario in range(4):
        case=out/str(scenario);case.mkdir()
        path=linux(case/'report.bin')
        header=profile.read_text()
        header=re.sub(r'#define PASSIVE_REPORT .*', '#define PASSIVE_REPORT '+json.dumps(path),header)
        header=re.sub(r'static const unsigned char passive_mpr_dispatch\[\]=\{.*?\};',
                      'static const unsigned char passive_mpr_dispatch[]={'+','.join(map(str,prefix))+'};',header)
        (case/'passive_capture_profile.h').write_text(header)
        observer=case/'observer.so';host=case/'host'
        run(['gcc','-O2','-shared','-fPIC','-I',linux(case),'-I',linux(root),
             *[linux(root/n) for n in ('native_passive_capture_binding.c','native_capture_ingress.c','native_trace.c','writer_receipt.c')],
             '-pthread','-ldl','-Wl,-z,nodelete','-o',linux(observer)])
        run(['gcc','-O2','-rdynamic','-I',linux(case),linux(root/'vm/passive_binding_host_fixture.c'),
             '-I',linux(root),'-pthread','-ldl','-o',linux(host)])
        arguments=[linux(host),linux(mpr),linux(observer),str(scenario)]
        if '#define PASSIVE_IN_MEMORY 1' in header:
            (case/'passive_query_profile.h').write_text('#define PASSIVE_QUERY_AUX_PATH '+json.dumps(linux(observer))+'\n')
            query=case/'query.so'
            run(['gcc','-O2','-shared','-fPIC','-I',linux(case),'-I',linux(root),
                 linux(root/'native_passive_capture_query.c'),'-ldl','-o',linux(query)])
            arguments.append(linux(query))
        lines.append(run(arguments).strip())
    result=dict(schema='HOST_PASSIVE_BINDING_FIXTURES/1',camera_IO=False,cases=lines,
                real_host_loader_threads_and_page_permissions=True,
                native_camera_callback_or_card_write=False)
    (out/'report.private.json').write_text(json.dumps(result,indent=2))
    return result


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--profile',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();print(json.dumps(verify(a.profile,a.output),indent=2))
