"""Build a fixed one-attempt SDK initializer;does not access a camera."""
import argparse,json,hashlib,subprocess
from pathlib import Path
from elftools.elf.elffile import ELFFile
def build(zig,binding,profile,out,*,operation,nonce,binding_path,core_path,report_path,self_path='/tmp/jiritsu/libJit.so'):
    if operation not in range(1,10) or not nonce or not nonce&0xffffffff:raise ValueError('Fixed operation/nonzero nonce required')
    for p in (binding_path,core_path,report_path,self_path):
        if not p.startswith('/') or any(x in ('','.','..') for x in p.split('/')[1:]) or any(ord(c)<32 for c in p):raise ValueError('Canonical absolute path required')
    out.mkdir(exist_ok=False);blob=binding.read_bytes();value=14695981039346656037
    for b in blob:value=((value^b)*1099511628211)&0xffffffffffffffff
    macros=dict(PC_BOOT_OPERATION=str(operation),PC_BOOT_NONCE=str(nonce)+'ull',
        PC_BOOT_BINDING_PATH=json.dumps(binding_path),PC_BOOT_CORE_PATH=json.dumps(core_path),PC_BOOT_REPORT_PATH=json.dumps(report_path),
        PC_BOOT_SELF_PATH=json.dumps(self_path),
        PC_BOOT_BINDING_BYTES=str(len(blob))+'u',PC_BOOT_BINDING_FNV=hex(value)+'ull',PC_BOOT_BINDING_PROFILE=hex(profile['profile_token'])+'ull')
    (out/'pc_boot_profile.private.h').write_text(''.join(f'#define {k} {v}\n' for k,v in macros.items()))
    root=Path(__file__).parent;target=out/'precapture-sdk-bootstrap.so'
    compiled=subprocess.run([str(zig),'cc','-target','aarch64-linux-gnu.2.25','-O2','-g','-shared','-fPIC',
        '-fvisibility=hidden','-I',str(root),'-I',str(out),str(root/'native_bootstrap.c'),'-ldl','-o',str(target)],
        capture_output=True,text=True,timeout=120)
    if compiled.returncode:raise RuntimeError(compiled.stderr[-4000:])
    with target.open('rb') as f:
        elf=ELFFile(f);symbols=[s.name for s in elf.get_section_by_name('.dynsym').iter_symbols() if s['st_shndx']!='SHN_UNDEF' and s.name]
        assert not symbols
        assert any(t.entry.d_tag=='DT_INIT_ARRAY' for t in elf.get_section_by_name('.dynamic').iter_tags())
        initializer=next(s['st_value'] for s in elf.get_section_by_name('.symtab').iter_symbols() if s.name=='precapture_sdk_constructor')
        array=elf.get_section_by_name('.init_array');assert array and array['sh_size']>=8
        entries=[r['r_addend'] for sec in elf.iter_sections() if sec['sh_type']=='SHT_RELA' for r in sec.iter_relocations()
            if array['sh_addr']<=r['r_offset']<array['sh_addr']+array['sh_size'] and r['r_info_type']==1027]
        assert initializer in entries
    result=dict(schema='FIXED_NATIVE_PRECAPTURE_SDK_BOOTSTRAP/1',camera_IO=False,operation=operation,nonce=nonce,
        report_path=report_path,profile_token=profile['profile_token'],file_sha256=hashlib.sha256(target.read_bytes()).hexdigest(),
        SDK_self_cleanup_path=self_path,
        constructor_does_not_join_native_worker=True,physical_SDK_invocation=False)
    (out/'bootstrap.private.json').write_text(json.dumps(result,indent=2)+'\n');return target
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('zig','binding','profile','output'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--operation',type=int,required=True);p.add_argument('--nonce',type=lambda s:int(s,0),required=True)
    for n in ('binding-path','core-path','report-path'):p.add_argument('--'+n,required=True)
    p.add_argument('--self-path',default='/tmp/jiritsu/libJit.so')
    a=p.parse_args();print(build(a.zig,a.binding,json.loads(a.profile.read_text()),a.output,operation=a.operation,nonce=a.nonce,
        binding_path=a.binding_path,core_path=a.core_path,report_path=a.report_path,self_path=a.self_path))
if __name__=='__main__':main()
