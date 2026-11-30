"""Build a separate retained heap client DSO offline; never load libJit here."""
import argparse,json,re,subprocess
from pathlib import Path
from elftools.elf.elffile import ELFFile
from support.elf import codegen_flags,check_integer_isa

def build(zig,profile,out,*,nonce,owner,old_boot,prefix):
    if not 0<nonce<1<<64 or not 0<owner<=0x7fffff00:raise ValueError('Bounded nonzero ownership required')
    if not re.fullmatch('[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}',old_boot):raise ValueError('Installation boot UUID required')
    if not re.fullmatch(r'(?:heap-[a-z0-9-]{1,48}|pc-[0-9a-f]{16}-heap(?:-[a-z0-9-]{1,24})?)',prefix):raise ValueError('Unique fixed heap prefix required; live use must share the owned pc namespace')
    out.mkdir(exist_ok=False)
    (out/'pc_binding_profile.private.h').write_bytes(profile.read_bytes())
    values={'HEAP_CLIENT_REPORT':'/tmp/jiritsu/'+prefix+'.bin','HEAP_CLIENT_CLOSED':'/tmp/jiritsu/'+prefix+'-closed.bin','HEAP_CLIENT_OLD_BOOT':old_boot}
    text=''.join('#define '+k+' '+json.dumps(v)+'\n' for k,v in values.items())
    text+=f'#define HEAP_CLIENT_NONCE {nonce}ull\n#define HEAP_CLIENT_OWNER {owner}u\n'
    (out/'heap_client_profile.h').write_text(text)
    target=out/(prefix+'-aux.so')
    cmd=[str(zig),'cc','-target','aarch64-linux-gnu.2.25',*codegen_flags('aarch64'),'-O2','-g','-shared','-fPIC','-fvisibility=hidden','-mno-outline-atomics','-Wl,-z,nodelete','-Wl,-soname,'+target.name,'-I',str(out),str(Path(__file__).with_name('native_heap_client.c')),'-pthread','-ldl','-o',str(target)]
    result=subprocess.run(cmd,capture_output=True,text=True,timeout=120)
    if result.returncode:raise RuntimeError(result.stderr)
    with target.open('rb') as stream:
        elf=ELFFile(stream);check_integer_isa(elf,'aarch64')
        tags=list(elf.get_section_by_name('.dynamic').iter_tags())
        assert any(t.entry.d_tag=='DT_FLAGS_1' and t.entry.d_val&8 for t in tags)
        assert any(t.entry.d_tag=='DT_SONAME' and t.soname==target.name for t in tags)
        assert all(s['p_flags']&3!=3 for s in elf.iter_segments() if s['p_type']=='PT_LOAD')
    report=dict(camera_IO=False,loaded=False,auxiliary_NODELETE=True,fixed_launcher_must_be_unloadable=True,
        nonce=nonce,owner=owner,installation_boot=old_boot,request_bytes=32,reply_bytes=64,report_bytes=760,
        stages=['query','reserve64KiB','query','release','reserve64KiB','query'],final_region_left_held=True)
    blob=target.read_bytes()
    macros={'HEAP_AUX_PATH':json.dumps('/tmp/jiritsu/'+target.name),'HEAP_LOAD_REPORT':json.dumps('/tmp/jiritsu/'+prefix+'-load.bin'),
        'HEAP_AUX_BYTES':str(len(blob))+'u','HEAP_LAUNCH_NONCE':str(nonce)+'ull'}
    (out/'heap_launcher_profile.h').write_text(''.join('#define '+k+' '+v+'\n' for k,v in macros.items()))
    launcher=out/'heap-launcher.so'
    cmd=[str(zig),'cc','-target','aarch64-linux-gnu.2.25',*codegen_flags('aarch64'),'-O2','-g','-shared','-fPIC','-fvisibility=hidden','-mno-outline-atomics','-I',str(out),str(Path(__file__).with_name('native_heap_launcher.c')),'-ldl','-o',str(launcher)]
    result=subprocess.run(cmd,capture_output=True,text=True,timeout=120)
    if result.returncode:raise RuntimeError(result.stderr)
    with launcher.open('rb') as stream:
        elf=ELFFile(stream);check_integer_isa(elf,'aarch64')
        assert not any(t.entry.d_tag=='DT_FLAGS_1' and t.entry.d_val&8 for t in elf.get_section_by_name('.dynamic').iter_tags())
        assert all(s['p_flags']&3!=3 for s in elf.iter_segments() if s['p_type']=='PT_LOAD')
    report.update(launcher_NODELETE=False,retained_auxiliary_fd=True,launcher_report_bytes=64,
        auxiliary_bytes=len(blob),launcher_bytes=launcher.stat().st_size)
    (out/'client.private.json').write_text(json.dumps(report,indent=2))
    return target

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('zig','profile','output'):p.add_argument('--'+n,type=Path,required=True)
    for n in ('nonce','owner'):p.add_argument('--'+n,type=lambda x:int(x,0),required=True)
    p.add_argument('--old-boot',required=True);p.add_argument('--prefix',required=True);a=p.parse_args()
    print(build(a.zig,a.profile,a.output,nonce=a.nonce,owner=a.owner,old_boot=a.old_boot,prefix=a.prefix))
