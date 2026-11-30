"""Compare original donor/target arbitration instructions and a pure port.

Only request-selection slices run. Request IDs/current IDs are explicit
inputs; no sensor, buffer allocation, notifications or scheduler is supplied.
"""
import argparse,hashlib,json,struct
from pathlib import Path
from unicorn import arm_const as R
from support.capture_native import NativeCapture,BASE,OWNER,STACK,STOP
from support.reference import SPECS
from support.build import compile_shared
from support.elf import image_loader,MEM as C_MEM,STACK as C_STACK,STOP as C_STOP

def audit(root,zig,out):
    out.mkdir(exist_ok=False);images={}
    for model in ('a1ii-4.00','a7c2-2.01'):
        blob=(root/model/'components/cpapp-b.bin').read_bytes()
        if hashlib.sha256(blob).hexdigest()!=SPECS[model]['sha256']:raise ValueError('Original source differs')
        images[model]=NativeCapture(blob)
    elf=out/'arbitration-policy.elf'
    compile_shared(zig,'thumb',elf,[Path(__file__).with_name('cp_arbitration_policy.c')])
    u,symbols=image_loader(elf,'thumb',('precapture_arbitration_preserve',))
    def component(active,candidate,current):
        for reg,value in ((R.UC_ARM_REG_R0,active),(R.UC_ARM_REG_R1,candidate),
                (R.UC_ARM_REG_R2,current),(R.UC_ARM_REG_SP,C_STACK+0x3000),(R.UC_ARM_REG_LR,C_STOP|1)):
            u.reg_write(reg,value)
        u.emu_start(symbols['precapture_arbitration_preserve'],C_STOP,count=500)
        assert u.reg_read(R.UC_ARM_REG_PC)==C_STOP
        return u.reg_read(R.UC_ARM_REG_R0)
    def native(model,candidate,current):
        n=images[model];n.u.mem_write(OWNER,bytes(256));n.u.mem_write(OWNER+0x10,struct.pack('<I',current))
        if model=='a1ii-4.00':
            start,end,outreg=0x396da6,0x396dc8,R.UC_ARM_REG_R6
            inputs=[(R.UC_ARM_REG_R11,OWNER),(R.UC_ARM_REG_R6,candidate)]
        else:
            start,end,outreg=0x9da2d2,0x9da2d4,R.UC_ARM_REG_R4
            inputs=[(R.UC_ARM_REG_R5,OWNER),(R.UC_ARM_REG_R0,candidate)]
        before=bytes(n.u.mem_read(OWNER,256))
        got=n.run(start,(end,),[*inputs,(R.UC_ARM_REG_SP,STACK+0x8000),(R.UC_ARM_REG_LR,STOP|1)])
        assert got['address']==BASE+end and bytes(n.u.mem_read(OWNER,256))==before
        return n.u.reg_read(outreg)
    cases=[];differences=[]
    for candidate in range(14):
        for current in range(14):
            donor=native('a1ii-4.00',candidate,current);target=native('a7c2-2.01',candidate,current)
            result=component(1,candidate,current)
            assert result==donor
            assert component(0,candidate,current)==target==candidate
            row=dict(candidate=candidate,current=current,donor=donor,target=target,ported=result)
            cases.append(row)
            if donor!=target:differences.append(row)
    for active,candidate,current in [(2,1,13),(1,14,13),(1,13,14),(1,0xffffffff,13)]:
        assert component(active,candidate,current)==candidate
    result=dict(schema='OFFLINE_ORIGINAL_DONOR_ARBITRATION_SELECTION/1',camera_IO=False,
        original_donor_and_target_slices_executed=True,cases=cases,differences=differences,
        disabled_and_unknown_request_passthrough=True,format_dependent_branch_in_slice=False,
        reference_notifications_still_require_port=True,installed=False,
        pixels_or_hardware_lifetime_verified=False)
    (out/'report.private.json').write_text(json.dumps(result,indent=2))
    return result
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('firmware-root','zig','output'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();r=audit(a.firmware_root,a.zig,a.output)
    print(len(r['cases']),'native donor/target selection cases;',len(r['differences']),'missing target transitions; no hardware actions')
if __name__=='__main__':main()
