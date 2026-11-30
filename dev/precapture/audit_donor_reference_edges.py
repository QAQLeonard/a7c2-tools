"""Original donor argument generation versus a target-layout edge planner.

Native notification calls remain explicit unexecuted boundaries. Separate
post-call slices consume no fabricated return or service-completion result.
This is not a sensor/S2 event-provider or physical lifetime test.
"""
import argparse,hashlib,json,struct
from pathlib import Path
from unicorn import arm_const as R
from support.capture_native import NativeCapture,BASE,OWNER,STACK,STOP
from support.reference import SPECS
from support.build import compile_shared
from support.elf import image_loader,MEM as C_MEM,STACK as C_STACK,STOP as C_STOP

def audit(root,zig,out):
    out.mkdir(exist_ok=False)
    cp=(root/'a1ii-4.00/components/cpapp-b.bin').read_bytes()
    if hashlib.sha256(cp).hexdigest()!=SPECS['a1ii-4.00']['sha256']:raise ValueError('Original donor differs')
    native=NativeCapture(cp);n=native;u=n.u;u.mem_map(0x1938000,4096)
    elf=out/'edge-policy.elf'
    compile_shared(zig,'thumb',elf,[Path(__file__).with_name('cp_arbitration_policy.c')])
    c,symbols=image_loader(elf,'thumb',('precapture_arbitration_edges',))
    def words(at,*values):u.mem_write(at,struct.pack('<'+'I'*len(values),*values))
    def original(old,new):
        table=OWNER+0x400;u.mem_write(OWNER,bytes(0x800));words(OWNER+4,table);words(OWNER+0x14,old)
        for i in range(15):
            active=(new>>i)&1;u.mem_write(table+0x20+20*i,bytes([active]));words(table+0x24+20*i,0x210000+i*16 if active else 0)
        got=n.run(0x396e44,(0x396ea0,0x396eda),[(R.UC_ARM_REG_R11,OWNER),
            (R.UC_ARM_REG_SP,STACK+0x8000),(R.UC_ARM_REG_LR,STOP|1)],instruction_budget=5000)
        calls=[]
        while got['address']==BASE+0x396ea0:
            calls.append(got['args'])
            # The BL was not executed. Continue a separate original slice;
            # its first instruction overwrites caller-clobbered r0 and does
            # not consume any notification return value.
            got=n.run(0x396ea4,(0x396ea0,0x396eda),instruction_budget=5000)
        assert got['address']==BASE+0x396eda
        return calls
    def planned(old,new,*,invalid=False):
        table=bytearray(0xf4)
        for i in range(14):
            active=(new>>i)&1;table[0x14+i*16]=active
            struct.pack_into('<I',table,0x18+i*16,0x210000+i*16 if active else 0)
        if invalid:table[0x14]=2
        c.mem_write(C_MEM,bytes(table));c.mem_write(C_MEM+512,bytes([0xa5])*232)
        for reg,value in [(R.UC_ARM_REG_R0,old),(R.UC_ARM_REG_R1,C_MEM),
            (R.UC_ARM_REG_R2,len(table)),(R.UC_ARM_REG_R3,C_MEM+512),
            (R.UC_ARM_REG_SP,C_STACK+0x3000),(R.UC_ARM_REG_LR,C_STOP|1)]:c.reg_write(reg,value)
        c.emu_start(symbols['precapture_arbitration_edges'],C_STOP,count=10000)
        assert c.reg_read(R.UC_ARM_REG_PC)==C_STOP and bytes(c.mem_read(C_MEM,len(table)))==bytes(table)
        if invalid:
            assert c.reg_read(R.UC_ARM_REG_R0)==0xffffffea and bytes(c.mem_read(C_MEM+512,232))==bytes([0xa5])*232
            return []
        assert c.reg_read(R.UC_ARM_REG_R0)==1
        data=bytes(c.mem_read(C_MEM+512,232));mask,count=struct.unpack_from('<II',data)
        assert mask==new and count<=14
        return [list(struct.unpack_from('<4I',data,8+16*i)) for i in range(count)]
    inputs=[(0,1<<13),(1<<13,(1<<13)|2),((1<<13)|2,1<<13),(1<<13,0),
        (2,2|(1<<13)),(2|(1<<13),1<<13),(0x3ffe,0),(0,0x3ffe),(0x3ffe,0x3ffe)]
    for i in range(1,14):inputs.extend([(1<<13,(1<<13)|(1<<i)),((1<<13)|(1<<i),1<<13)])
    cases=[]
    for old,new in inputs:
        actual=original(old,new);result=planned(old,new);assert result==actual,(old,new,result,actual)
        cases.append(dict(old=old,new=new,native_notice_arguments=actual))
    planned(0,0,invalid=True)
    report=dict(schema='OFFLINE_DONOR_REFERENCE_EDGE_ARGUMENTS/1',camera_IO=False,cases=cases,
        original_mask_getter_and_argument_loop_executed=True,
        target_stride=16,donor_stride=20,notification_calls_executed=False,
        omitted_donor_extra_parameter_fixture=0,invalid_target_state_refused=True,
        native_S2_delivery_and_physical_lifetime_unproven=True,installed=False)
    (out/'report.private.json').write_text(json.dumps(report,indent=2));return report
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('firmware-root','zig','output'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();r=audit(a.firmware_root,a.zig,a.output)
    print(len(r['cases']),'original donor notification-argument cases; no messages sent or hardware claims')
if __name__=='__main__':main()
