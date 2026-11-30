"""Build a standalone passive observer from the installed AP's owned bridges."""
import argparse, io, json, re, struct, subprocess
from pathlib import Path
from elftools.elf.elffile import ELFFile
from support.elf import codegen_flags, check_integer_isa


def image_bytes(elf, address, count):
    segment = next(s for s in elf.iter_segments() if s['p_type'] == 'PT_LOAD'
                   and s['p_vaddr'] <= address and address + count <= s['p_vaddr'] + s['p_filesz'])
    return segment.data()[address-segment['p_vaddr']:address-segment['p_vaddr']+count]


def compact(zig, source, target):
    subprocess.run([str(zig), 'objcopy', '--strip-all', str(source), str(target)], check=True, capture_output=True)
    def loaded(path):
        with path.open('rb') as stream:
            e = ELFFile(stream)
            return ([dict(s.header) for s in e.iter_segments()],
                    [(s['sh_addr'], s['sh_size'], s['sh_flags'], s.data())
                     for s in e.iter_sections() if s['sh_flags'] & 2])
    assert loaded(source) == loaded(target), 'Compact deployment changed loaded bytes'


def build(zig, ap, mpr, out, *, nonce, prefix, in_memory=False):
    if not re.fullmatch('pc-[0-9a-f]{16}', prefix) or not 0 < nonce < 2**64:
        raise ValueError('Unique owned prefix and nonzero nonce required')
    out.mkdir(exist_ok=False)
    root = Path(__file__).parent
    ae = ELFFile(io.BytesIO(ap.read_bytes()))
    me = ELFFile(io.BytesIO(mpr.read_bytes()))
    addresses = dict(FINISH=0x3573c2c, RECORD_BRIDGE=0x51a6d40,
                     RECORD_SLOT=0x51a6d78, RECORD_CALL=0x357cbec,
                     RECORD_ORIGINAL=0x165e280, RECORD_LAZY=0x165cfd0)
    plt = ae.get_section_by_name('.plt')
    reloc = list(ae.get_section_by_name('.rela.plt').iter_relocations())[
        (addresses['RECORD_ORIGINAL']-plt['sh_addr']-32)//16]
    symbol = ae.get_section_by_name('.dynsym').get_symbol(reloc['r_info_sym'])
    assert symbol.name == '_ZN3mpr11RecordStillERKNS_18recordStillInParamEPNS_19recordStillOutParamE'
    assert reloc['r_info_type'] == 1026 and reloc['r_addend'] == 0
    addresses['RECORD_GOT'] = reloc['r_offset']
    assert image_bytes(ae, addresses['RECORD_SLOT'], 8) == bytes(8)
    assert struct.unpack('<I', image_bytes(ae, addresses['RECORD_CALL'], 4))[0] == 0x9470a855
    assert struct.unpack('<Q', image_bytes(ae, addresses['RECORD_GOT'], 8))[0] == addresses['RECORD_LAZY']
    sy = {s.name:s for s in me.get_section_by_name('.dynsym').iter_symbols()}
    dispatch = sy['_ZN3mpr14SendIssueEventENS_5EVTIDEm']['st_value']
    header = ''.join(f'#define PASSIVE_{k}_RVA 0x{v:x}u\n' for k,v in addresses.items())
    header += f'#define PASSIVE_RECORD_CALL_WORD 0x9470a855u\n#define PASSIVE_NONCE {nonce}ull\n'
    report_path = '/tmp/jiritsu/'+prefix+'-r.bin'
    header += '#define PASSIVE_REPORT '+json.dumps(report_path)+'\n'
    if in_memory:header+='#define PASSIVE_IN_MEMORY 1\n'
    for name, data in [('finish_prefix',image_bytes(ae,addresses['FINISH'],64)),
                       ('record_bridge',image_bytes(ae,addresses['RECORD_BRIDGE'],52)),
                       ('record_plt',image_bytes(ae,addresses['RECORD_ORIGINAL'],16)),
                       ('record_lazy',image_bytes(ae,addresses['RECORD_LAZY'],32)),
                       ('mpr_dispatch',image_bytes(me,dispatch,64))]:
        header += 'static const unsigned char passive_'+name+'[]={'+','.join(map(str,data))+'};\n'
    (out/'passive_capture_profile.h').write_text(header)
    def compile(sources, target, extra):
        cmd = [str(zig),'cc','-target','aarch64-linux-gnu.2.25',*codegen_flags('aarch64'),
               '-O2','-g','-shared','-fPIC','-fvisibility=hidden','-mno-outline-atomics',
               '-ffunction-sections','-fdata-sections','-Wl,--gc-sections',
               '-I',str(out),'-I',str(root),*[str(root/s) for s in sources],
               '-pthread','-ldl',*extra,'-o',str(target)]
        result = subprocess.run(cmd,capture_output=True,text=True,timeout=120)
        if result.returncode: raise RuntimeError(result.stderr)
        with target.open('rb') as stream: check_integer_isa(ELFFile(stream),'aarch64')
    aux = out/(prefix+'-a.so')
    debug = out/'observer.debug.so'
    compile(['native_passive_capture_binding.c','native_capture_ingress.c','native_trace.c','writer_receipt.c'],
            debug,['-Wl,-z,nodelete','-Wl,-soname,'+aux.name])
    compact(zig, debug, aux)
    launcher = out/'passive-launcher.so'
    macros = dict(HEAP_AUX_PATH=json.dumps('/tmp/jiritsu/'+aux.name),
                  HEAP_LOAD_REPORT=json.dumps('/tmp/jiritsu/'+prefix+'-l.bin'),
                  HEAP_AUX_BYTES=str(aux.stat().st_size)+'u',HEAP_LAUNCH_NONCE=str(nonce)+'ull')
    (out/'heap_launcher_profile.h').write_text(''.join('#define '+k+' '+v+'\n' for k,v in macros.items()))
    compile(['native_heap_launcher.c'],out/'launcher.debug.so',[])
    compact(zig,out/'launcher.debug.so',launcher)
    for target, retained in [(aux,True),(launcher,False)]:
        with target.open('rb') as stream:
            e=ELFFile(stream)
            assert any(t.entry.d_tag=='DT_FLAGS_1' and t.entry.d_val&8 for t in e.get_section_by_name('.dynamic').iter_tags()) == retained
            assert all(s['p_flags']&3 != 3 for s in e.iter_segments() if s['p_type']=='PT_LOAD')
    query=None
    if in_memory:
        (out/'passive_query_profile.h').write_text('#define PASSIVE_QUERY_AUX_PATH '+json.dumps('/tmp/jiritsu/'+aux.name)+'\n')
        query=out/'passive-query-job.so'
        compile(['native_passive_capture_query.c'],out/'query.debug.so',[])
        compact(zig,out/'query.debug.so',query)
        with query.open('rb') as stream:
            dynamic=ELFFile(stream).get_section_by_name('.dynamic')
            assert not any(t.entry.d_tag=='DT_FLAGS_1' and t.entry.d_val&8 for t in dynamic.iter_tags())
    result = dict(schema='PASSIVE_CAPTURE_BUILD/1',camera_IO=False,nonce=nonce,prefix=prefix,
                  report=report_path,report_bytes=1808,aux_bytes=aux.stat().st_size,
                  launcher_bytes=launcher.stat().st_size,loaded=False,CP_commands=False,
                  capture_control=False,physical_finished_observed=False,
                  in_memory_report=in_memory,report_file_created=not in_memory,
                  query_job_bytes=query.stat().st_size if query else None)
    (out/'observer.private.json').write_text(json.dumps(result,indent=2))
    return result


if __name__ == '__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('zig','ap','mpr','output'): p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--nonce',type=lambda x:int(x,0),required=True)
    p.add_argument('--prefix',required=True)
    p.add_argument('--in-memory',action='store_true')
    a=p.parse_args()
    print(build(a.zig,a.ap,a.mpr,a.output,nonce=a.nonce,prefix=a.prefix,in_memory=a.in_memory))
