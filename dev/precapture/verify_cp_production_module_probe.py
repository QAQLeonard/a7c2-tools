"""Exact production ingress reaches the original SMP entry with correct ABI.
Stops before original cross-core dispatch; no success return is supplied.
"""
import argparse,json,struct
from pathlib import Path
from unicorn import arm_const as R
from support.raw_lease_model import Fixture
from support.memory import MEM
BASE,STATE,MESSAGE=0x108000,0x1209fa0,MEM+0x400
def verify(cp,bootstrap,out):
    out.mkdir(exist_ok=False);meta=json.loads((bootstrap/'bootstrap.private.json').read_text())
    if meta['model_ports']:raise ValueError('Production bytes required')
    code=(bootstrap/'bootstrap.code.bin').read_bytes();image=bytearray(cp.read_bytes());image[0x10c6b84-BASE:0x10c6b84-BASE+len(code)]=code
    f=Fixture(bootstrap/'bootstrap.elf',bytes(image),component_names=('cp_module_bootstrap',),component_overlay=True,
        guard_only_violations=True,image_state=((STATE,96),),extra_spans=((0xfbeb84,1148),(0xae402a,6),(0xae428e,18)),
        extra_stops=(0x614348-BASE,0x7d2a14,0x3abe90))
    f.u.mem_write(STATE,bytes(96));request=struct.pack('<8I',0x41720005,101,0x31444c4d,4,0,0,0,0)
    f.u.mem_write(MESSAGE-12,struct.pack('<3I',0x80020002,32,0)+request)
    _,end=f.call('cp_module_bootstrap',0x1a52b38,MESSAGE);assert end==0x614348
    args=[f.u.reg_read(getattr(R,'UC_ARM_REG_R'+str(i))) for i in range(4)]
    assert args==[0x61c13c,0,0,15] and bytes(f.u.mem_read(STATE,96))==bytes(96)
    result=dict(camera_IO=False,production_ingress=True,original_size_origin_accessors_executed=True,
        stopped_before_original_SMP_dispatch=True,arguments=args,no_allocation_or_publication=True,native_completion_fabricated=False)
    (out/'report.private.json').write_text(json.dumps(result,indent=2));return result
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('cp','bootstrap','output'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();verify(a.cp,a.bootstrap,a.output);print('Production ingress -> original SMP ABI qualified; dispatch not executed')
