"""Production-address heap gateway on original CP allocator instructions.

Native IPC reply and ordinary-forward entries remain unexecuted boundaries.
Each request is an explicit separate invocation; no transport return or live
camera memory availability is supplied or claimed.
"""
import argparse,json,struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn import arm_const as R
from support.raw_lease_model import Fixture
from support.memory import MEM,STOP

BASE,HEAP,HEAP_BYTES,STATE=0x108000,0x34000000,0x200000,0x1209fa0
MESSAGE=MEM+0x400

def verify(cp_path,elf,out):
    out.mkdir(exist_ok=False);cp=bytearray(cp_path.read_bytes())
    with elf.open('rb') as stream:
        e=ELFFile(stream)
        for section in e.iter_sections():
            start,size=section['sh_addr'],section['sh_size']
            if section['sh_flags']&2 and size and 0x10c6b84<=start<start+size<=0x10c7000:
                cp[start-BASE:start-BASE+size]=section.data()
    f=Fixture(elf,bytes(cp),component_names=('cp_heap_gateway',),component_overlay=True,
        extra_regions=((HEAP,HEAP_BYTES),(0x1a9d000,4096),(0x1b85000,4096),(0x2c16000,8192)),
        image_state=((STATE,96),),extra_spans=((0x50b528,16),(0x50b9b8,0x1e4),
            (0x50e558,0x2594),(0x510aec,0x110),(0x516d00,0x100),(0x514ce4,10),
            (0xfbeb84,1148),(0xae402a,6),(0xae428e,18)),
        extra_entries=(0x50e558,0x50b528,0x510aec,0x510b8c),
        extra_stops=(0x7d2a14,0x3abe90,0x50ba58))
    def reset():
        f.stack_top=0x2c17f00;f.reset();f.u.mem_write(STATE,bytes(96))
        f.u.mem_write(HEAP,b'\xa5'*HEAP_BYTES)
        root,end=f.call(0x50e558,HEAP,HEAP_BYTES,native=True,thumb=False)
        assert end==STOP and HEAP<=root<HEAP+HEAP_BYTES;f.put(0x1a9ddb0,root)
        assert f.call(0x50b528,0x1b85a14,native=True,thumb=False)==(0,STOP)
    cases=[]
    def request(name,op,*,nonce=7,size=0,alignment=0,magic=0x314d454d,origin=0x80020002,
            root=0x1a52b38,length=32,ordinary=False,status=0,phase=None,forward=False,no_reply=False):
        data=bytearray(32);struct.pack_into('<HH7I',data,0,5,0x4172,101,magic,op,nonce,size,alignment,0)
        if ordinary:data[0]=0
        f.u.mem_write(MESSAGE-12,struct.pack('<3I',origin,length,0)+data)
        before=bytes(f.u.mem_read(STATE,96));value,end=f.call('cp_heap_gateway',root,MESSAGE)
        if forward:
            assert end==0x4b3e90 and f.u.reg_read(R.UC_ARM_REG_R0)==root and f.u.reg_read(R.UC_ARM_REG_R1)==MESSAGE
            assert bytes(f.u.mem_read(STATE,96))==before and not f.calls;reply=None
        elif no_reply:
            assert end==STOP and value==status and bytes(f.u.mem_read(STATE,96))==before and not f.calls;reply=None
        else:
            assert end==0x8daa14 and f.u.reg_read(R.UC_ARM_REG_R1)==64 and f.u.reg_read(R.UC_ARM_REG_R2)==origin
            ptr=f.u.reg_read(R.UC_ARM_REG_R0);reply=struct.unpack('<16I',f.u.mem_read(ptr,64))
            assert reply[:4]==(0x41720001,101,0x324d454d,1)
            signed=reply[4]-(1<<32) if reply[4]&(1<<31) else reply[4]
            assert signed==status,(name,signed,status)
            if phase is not None:assert reply[5]==phase
        cases.append(dict(name=name,status=status,reply_words=list(reply) if reply else None,
            native_calls=f.calls.copy(),native_reply_executed=False))
        return reply
    reset()
    request('ordinary_forward_once',0,ordinary=True,forward=True)
    request('empty_query_no_alloc',0,phase=0);assert not f.calls
    request('old_precapture_packet_rejected',1,length=16,status=-22,phase=0);assert not f.calls
    request('wrong_magic_no_alloc',1,magic=0,status=-22,phase=0);assert not f.calls
    request('foreign_origin_no_operation',1,origin=0x803f6112,status=-22,no_reply=True)
    request('foreign_root_no_operation',1,root=0x1a52b3c,status=-22,no_reply=True)
    held=request('reserve_64KiB_original_heap',1,size=65536,alignment=4096,phase=2)
    assert held[8]%4096==0 and held[9]==65536 and held[12:14]==(1,0) and '0x510aec' in f.calls
    observed=request('query_held_region',0,phase=2);assert observed[7:14]==held[7:14] and not f.calls
    request('duplicate_reserve_no_second_allocation',1,nonce=8,size=65536,alignment=4096,status=-16,phase=2);assert not f.calls
    request('wrong_owner_no_free',2,nonce=8,status=-116,phase=2);assert not f.calls
    freed=request('release_original_heap_once',2,phase=4);assert freed[7:9]==(0,0) and freed[12:14]==(1,1) and '0x510b8c' in f.calls
    request('query_released_no_native_calls',0,phase=4);assert not f.calls
    second=request('reserve_again_keep_held',1,nonce=8,size=65536,alignment=4096,phase=2)
    assert second[12:14]==(2,1) and '0x510aec' in f.calls
    observed=request('final_held_query',0,nonce=8,phase=2)
    assert observed[7:16]==second[7:16] and not f.calls
    assert not f.pixel_reads
    report=dict(schema='ORIGINAL_CP_HEAP_GATEWAY_WIRE/1',camera_IO=False,cases=cases,
        production_link_address=True,original_size_and_origin_accessors=True,
        original_allocator_and_free_executed=True,native_reply_or_forward_executed=False,
        synthetic_heap_bytes=HEAP_BYTES,physical_free_bytes_measured=False,
        code_execution_permission_granted=False)
    (out/'report.private.json').write_text(json.dumps(report,indent=2));return report
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('cp','elf','output'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();r=verify(a.cp,a.elf,a.output);print(len(r['cases']),'gateway cases; original allocation/free;IPC boundaries unexecuted')
if __name__=='__main__':main()
