"""Build a diagnostic that replaces exactly one archived 64-byte receipt."""
import argparse,json,subprocess
from pathlib import Path
from elftools.elf.elffile import ELFFile
from support.elf import codegen_flags,check_integer_isa
from build_native_passive_capture import compact,image_bytes


def build(zig,profile,aux_debug,receipt,out):
    out.mkdir(exist_ok=False);root=Path(__file__).parent
    (out/'pc_binding_profile.private.h').write_bytes(profile.read_bytes());old=receipt.read_bytes();assert len(old)==64
    with aux_debug.open('rb') as stream:
        e=ELFFile(stream);ctor=next(s['st_value'] for s in e.get_section_by_name('.symtab').iter_symbols() if s.name=='start')
        prefix=image_bytes(e,ctor,64)
    header='#define IO_EXISTING_REPORT "/tmp/jiritsu/pc-0000000000000339-l.bin"\n#define IO_PROBE_FILE "/tmp/jiritsu/pc-0000000000000355-probe.bin"\n#define IO_NONCE 854ull\n'
    header+='#define IO_AUX_CTOR_RVA '+hex(ctor)+'u\n'
    header+='static const unsigned char io_aux_ctor[]={'+','.join(map(str,prefix))+'};\n'
    header+='static const unsigned char io_expected_receipt[]={'+','.join(map(str,old))+'};\n'
    header+='static const char*const io_aliases[]={"/proc/self/fd/67","/proc/self/fd/68","/proc/self/fd/69","/proc/self/fd/70"};\n'
    (out/'load_io_probe_profile.h').write_text(header)
    full=out/'probe.full.so';target=out/'load.so'
    cmd=[str(zig),'cc','-target','aarch64-linux-gnu.2.25',*codegen_flags('aarch64'),'-O2','-g','-shared','-fPIC','-fvisibility=hidden','-mno-outline-atomics',
         '-I',str(out),str(root/'native_load_io_probe.c'),'-ldl','-Wl,-soname,pc-load-io-854.so','-o',str(full)]
    r=subprocess.run(cmd,capture_output=True,text=True,timeout=120)
    if r.returncode:raise RuntimeError(r.stderr)
    with full.open('rb') as stream:check_integer_isa(ELFFile(stream),'aarch64')
    compact(zig,full,target)
    result=dict(camera_IO=False,bytes=target.stat().st_size,report_bytes=64,overwrites_only_completed_receipt=True,CP_requests=False)
    (out/'probe.private.json').write_text(json.dumps(result,indent=2));return result


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('zig','profile','aux-debug','receipt','output'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();print(build(a.zig,a.profile,a.aux_debug,a.receipt,a.output))
