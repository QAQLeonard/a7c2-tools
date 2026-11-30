"""Execute the exact packaged module at unrelated bases, without ELF metadata.

Uses original CP heap instructions on synthetic RAM. No camera cache/MMU
transition, firmware write or live executable-module admission is performed.
"""
import argparse,json,struct
from pathlib import Path
from unicorn import UC_PROT_READ,UC_PROT_EXEC
from elftools.elf.elffile import ELFFile
from support.raw_lease_model import Fixture
from support.memory import MEM,STOP
from build_cp_runtime_module import EXPORTS

HEAP,HEAP_BYTES,ROOT,MUTEX=0x34000000,0x200000,0x1a9ddb0,0x1b85a14
REGISTRY,SLOTS,OPS,REQUEST,TOKEN_A,TOKEN_B,TOKEN_OLD=MEM+0x800,MEM+0x900,MEM+0x700,MEM+0x600,MEM+0xc00,MEM+0xc10,MEM+0xc20
def verify(module,cp_path,out):
    out.mkdir(exist_ok=False);m=json.loads((module/'module.private.json').read_text());code=(module/'cp-data-resources.code.bin').read_bytes()
    elf_path=module/'cp-data-resources.elf';rows=[]
    for code_start in (0x35000000,0x36000000):
        f=Fixture(elf_path,cp_path.read_bytes(),component_names=EXPORTS,component_arch='arm',
            extra_regions=((HEAP,HEAP_BYTES),(ROOT&~4095,4096),(MUTEX&~4095,4096),(0x2c16000,8192),(code_start,m['code_page_bytes'])),
            extra_spans=((0x50b528,16),(0x50b9b8,0x1e4),(0x50e558,0x2594),(0x510aec,0x110),(0x516d00,0x100),(0x514ce4,10)),
            extra_entries=(0x50e558,0x50b528,0x510aec,0x510b8c),extra_stops=(0x50ba58,))
        assert bytes(f.u.mem_read(m['ELF_code_origin'],len(code)))==code
        removed=set()
        with elf_path.open('rb') as stream:
            elf=ELFFile(stream)
            for s in elf.iter_segments():
                if s['p_type']!='PT_LOAD':continue
                for page in range(s['p_vaddr']&~4095,(s['p_vaddr']+s['p_memsz']+4095)&~4095,4096):
                    if page not in removed:f.u.mem_unmap(page,4096);removed.add(page)
        f.stack_top=0x2c17f00;f.reset()
        f.u.mem_write(code_start,code);f.u.mem_protect(code_start,m['code_page_bytes'],UC_PROT_READ|UC_PROT_EXEC)
        f.symbols={name:code_start+offset for name,offset in m['exports'].items()}
        root,end=f.call(0x50e558,HEAP,HEAP_BYTES,native=True,thumb=False);assert end==STOP;f.put(ROOT,root)
        assert f.call(0x50b528,MUTEX,native=True,thumb=False)==(0,STOP)
        f.u.mem_write(OPS,struct.pack('<3I',0x618aec,0x618b8c,ROOT))
        def call(name,*args):
            value,end=f.call('cp_heap_registry_'+name,*args);assert end==STOP;return value
        def reserve(owner,nonce,kind,size,token):
            f.u.mem_write(REQUEST,struct.pack('<5I',owner,nonce,kind,size,4096))
            return call('reserve',REGISTRY,REQUEST,token)
        assert call('init',REGISTRY,SLOTS,2,OPS)==0
        assert reserve(11,7,1,65536,TOKEN_A)==0;slot_a=call('get',REGISTRY,TOKEN_A);a=f.get(slot_a+28)
        assert reserve(22,8,2,16384,TOKEN_B)==0;slot_b=call('get',REGISTRY,TOKEN_B);b=f.get(slot_b+28)
        assert a+65536<=b or b+16384<=a
        f.u.mem_write(b,b'B'*16384);f.u.mem_write(TOKEN_OLD,bytes(f.u.mem_read(TOKEN_A,16)))
        assert call('retain',REGISTRY,TOKEN_A)==0 and call('drain',REGISTRY,TOKEN_A)==0
        assert call('release',REGISTRY,TOKEN_A)==-16 and not f.calls
        assert call('put',REGISTRY,TOKEN_A)==0 and call('release',REGISTRY,TOKEN_A)==0
        assert f.calls==['0x510b8c'] and bytes(f.u.mem_read(b,16384))==b'B'*16384
        assert reserve(11,9,1,65536,TOKEN_A)==0
        assert call('release',REGISTRY,TOKEN_OLD)==-116 and not f.calls
        for token in (TOKEN_A,TOKEN_B):assert call('drain',REGISTRY,token)==0 and call('release',REGISTRY,token)==0
        assert not f.pixel_reads
        rows.append(dict(code_base=hex(code_start),exact_payload_executed=True,all_original_ELF_pages_unmapped=len(removed),simulated_code_permissions='RX',
            independent_native_regions=True,references_drained=True,stale_token_refused=True))
    result=dict(camera_IO=False,physical_code_loading=False,synthetic_heap_bytes=HEAP_BYTES,cases=rows)
    (out/'report.private.json').write_text(json.dumps(result,indent=2));return result

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('module','cp','output'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();r=verify(a.module,a.cp,a.output);print(len(r['cases']),'exact module rebases passed without ELF metadata; original allocator/free, synthetic RAM only')
