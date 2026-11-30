"""Direct single-window upgrade from installed heap ingress to module ingress.
No original-firmware intermediate, file-size change or automatic inverse.
"""
import argparse,json,struct
from pathlib import Path
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
BASE,INGRESS,CAPACITY=0x108000,0x10c6b84,1148
def build(current,bootstrap,previous,out):
    out.mkdir(exist_ok=False);before=current.read_bytes();old=previous.read_bytes();old+=bytes(CAPACITY-len(old))
    at=INGRESS-BASE
    if before[at:at+CAPACITY]!=old:raise ValueError('Owned ingress differs from the reviewed installed service')
    profile=json.loads((bootstrap/'bootstrap.private.json').read_text())
    if profile['model_ports'] or profile['entry']!=INGRESS|1:raise ValueError('Exact production entry required')
    branch=next(Cs(CS_ARCH_ARM,CS_MODE_THUMB).disasm(before[0x3ae6f4:0x3ae6f8],BASE+0x3ae6f4))
    if (branch.mnemonic,branch.op_str)!=('bl','#0x10c6b84'):raise ValueError('Current original S1 ingress binding differs')
    source,length,address=struct.unpack_from('<3I',before,0x2013c)
    if address+length!=0x120a000 or any(before[0x1209fa0-BASE:0x120a000-BASE]):raise ValueError('Declared state ownership differs')
    code=(bootstrap/'bootstrap.code.bin').read_bytes();value=code+bytes(CAPACITY-len(code))
    candidate=bytearray(before);candidate[at:at+CAPACITY]=value
    inverse=bytearray(candidate);inverse[at:at+CAPACITY]=old;assert bytes(inverse)==before
    (out/'candidate-cp.private.bin').write_bytes(candidate)
    windows=[dict(offset=at,bytes=CAPACITY,before=old.hex(),after=value.hex())]
    result=dict(camera_IO=False,source_file=str(current.resolve()),source_bytes=len(before),windows=windows,
        code_bytes=len(code),state_bytes=profile['state_bytes'],direct_upgrade=True,exact_inverse=True,
        AP_changes=False,boot_bridge_changes=False,capture_hooks_changed=False,
        no_original_firmware_intermediate=True,new_executable_module_load_requires_explicit_test=True)
    (out/'candidate.private.json').write_text(json.dumps(result,indent=2));return result
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('current','bootstrap','previous','output'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();r=build(a.current,a.bootstrap,a.previous,a.output);print('One owned ingress window; direct upgrade, exact inverse, no camera I/O')
