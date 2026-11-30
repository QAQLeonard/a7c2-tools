"""Check target wrapper ABI and original translation/attribute instructions.

Cache/map/SMP calls stop at original entry boundaries. Page tables are
explicit fixtures, not loaded camera RAM. No native success is fabricated.
"""
import argparse,json,struct
from pathlib import Path
from unicorn import Uc,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_WRITE
from unicorn import arm_const as R
from support.build import compile_shared
from support.elf import image_loader
from support.memory import MEM,STACK,STOP

BASE,MMU,PGD,COARSE=0x108000,0x1a93d44,0x33000000,0x33010000
EXPORTS=tuple('cp_native_code_'+n for n in ('mapping','clean','protect','tlb','instructions'))
def verify(zig,cp,out):
    out.mkdir(exist_ok=False);here=Path(__file__).parent;native=here.parents[1]/'src/camera_runtime/native';elf=out/'native-code-binding.elf'
    compile_shared(zig,'arm',elf,[here/'cp_native_code_binding.c'],optimization='-O2',extra_flags=['-I'+str(native)])
    raw=cp.read_bytes();cases=[]
    def environment(boundary=None):
        u,symbols=image_loader(elf,'arm',EXPORTS,cpu_model=R.UC_CPU_ARM_CORTEX_A9)
        u.mem_map(BASE,(len(raw)+4095)&~4095);u.mem_write(BASE,raw)
        for at,size in ((MMU&~4095,4096),(PGD,16384),(COARSE,4096)):u.mem_map(at,size)
        seen=[]
        def code(cpu,address,size,unused):
            if address==boundary:seen.append(address);cpu.emu_stop();return
            if BASE<=address<BASE+len(raw):
                assert any(a<=address<address+size<=a+n for a,n in ((0x611b00,0x24),(0x611ddc,0x24),(0x61b040,0x88),(0x61b0c8,0x154))),hex(address)
        def memory(cpu,kind,address,size,value,unused):
            if BASE<=address<address+size<=BASE+len(raw):assert kind!=UC_MEM_WRITE;return
            assert any(a<=address<address+size<=a+n for a,n in ((MMU&~4095,4096),(PGD,16384),(COARSE,4096),(MEM,4096),(STACK,16384)))
        u.hook_add(UC_HOOK_CODE,code);u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,memory)
        return u,symbols,seen
    def call(u,symbols,name,args):
        for i,v in enumerate(args):u.reg_write(getattr(R,'UC_ARM_REG_R'+str(i)),v)
        u.reg_write(R.UC_ARM_REG_SP,STACK+0x3000);u.reg_write(R.UC_ARM_REG_LR,STOP)
        u.emu_start(symbols['cp_native_code_'+name],STOP,count=10000)
    address=0x03617000;physical=0x04617000
    for kind,descriptor,expected in (('unmapped',0,None),('section',0x03610c12,(address,0)),('page_RW',physical|0x41f,(physical,12)),('page_RX',physical|0x63e,(physical,15))):
        u,symbols,seen=environment();u.mem_write(MMU,struct.pack('<2I',PGD,COARSE));u.mem_write(MMU+0x210,struct.pack('<I',COARSE))
        entry=COARSE|1 if kind.startswith('page') else descriptor
        u.mem_write(PGD+(address>>20)*4,struct.pack('<I',entry))
        if kind.startswith('page'):u.mem_write(COARSE+((address>>12)&255)*4,struct.pack('<I',descriptor))
        call(u,symbols,'mapping',(address,MEM+0x800));assert u.reg_read(R.UC_ARM_REG_PC)==STOP
        status=u.reg_read(R.UC_ARM_REG_R0)&0xffffffff
        if expected is None:assert status==0xffffffe6
        else:assert status==0 and struct.unpack('<2I',u.mem_read(MEM+0x800,8))==expected
        cases.append(dict(case='original_mapping_'+kind,status=status,page_tables_are_fixture=True))
    for name,args,boundary,expected in (
        ('clean',(address,4096),0x61207c,(address,4096)),
        ('protect',(address,4096,15),0x61b380,(MMU,address,4096,15)),
        ('tlb',(address,4096,15),0x611f8c,(address,4096,15)),
        ('instructions',(address,4096,15),0x614348,(0x61202c,address,4096,15))):
        u,symbols,seen=environment(boundary);call(u,symbols,name,args);assert seen==[boundary]
        assert tuple(u.reg_read(getattr(R,'UC_ARM_REG_R'+str(i))) for i in range(len(expected)))==expected
        if name=='protect':assert struct.unpack('<2I',u.mem_read(u.reg_read(R.UC_ARM_REG_SP),8))==(1,0xffffffff)
        cases.append(dict(case='native_boundary_'+name,original_operation_executed=False,arguments_verified=True))
    result=dict(camera_IO=False,cases=cases,original_query_instructions_executed=True,
        cache_map_TLB_and_SMP_operations_executed=False,live_kernel_owner_or_lock_qualified=False)
    (out/'report.private.json').write_text(json.dumps(result,indent=2));return result
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('zig','cp','output'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();r=verify(a.zig,a.cp,a.output);print(len(r['cases']),'native binding cases; real query code, cache/map/SMP boundaries not executed')
