"""Continue saved original imager outputs through native Frame/class/selector.

The capability pair is the recorded result of original imager execution,
loaded at the source snapshot boundary. Only original byte-copy instructions
write the Frame capability fields. No mode membership or flag1 is fabricated.
"""
import argparse,json,struct,traceback
from pathlib import Path
from unicorn import arm_const as R
from verify_native_display_completion import Model,STACK
from support.stock_properties import property_bytes

ROOT=Path('P:/a7c2-fl23/firmware');SCRATCH=0x3c000000

def verify(bundle,source,out):
    out.mkdir(exist_ok=False);inputs=json.loads(source.read_text());assert inputs['passed']
    report=dict(passed=False,source_report=str(source),scope='COMPUTED_SNAPSHOT_TO_NATIVE_CLASS_SELECTOR',
                camera_IO=False,case_results=[])
    try:
        for row in inputs['models']:
            a1=row['model']=='a1ii-4.00';raw=(ROOT/row['model']/'components/cpapp-b.bin').read_bytes()
            m=Model(raw if a1 else (bundle/'cp-fixed-precapture.bin').read_bytes(),out,None if a1 else bundle)
            for at,size in ((SCRATCH,0x10000),(0x198d000,4096),(0x19bb000,4096),
                    (0x1aa4000,4096),(0x1ad4000,4096),(0x1938000,4096),(0x1ac5000,4096),(0x19ac000,4096)):
                for p in range(at,at+size,4096):
                    if not any(lo<=p<=hi for lo,hi,_ in m.u.mem_regions()):m.u.mem_map(p,4096)
            data,_=property_bytes((ROOT/row['model']/'components'/('CX89900_ALLLANG.bin' if a1 else 'CX89700_ALLLANG.bin')).read_bytes(),0x02a6000c)
            m.u.mem_write(0x198d2bc if a1 else 0x1aa4b4a,data[:16])
            frame=m.frame(0,2,owned=True)
            source_pair=bytes.fromhex(row['original_producer_flag_pair']);source_at=SCRATCH+0x4000
            m.u.mem_write(source_at,source_pair)
            m.call(0xb9f673 if a1 else 0xb0ba0b,end=0xb9f682 if a1 else 0xb0ba1a,extra=(
                (R.UC_ARM_REG_R11,source_at-(0xe98 if a1 else 0x9f0)),
                (R.UC_ARM_REG_R9,frame+(0x220 if a1 else 0x208))))
            assert bytes(m.u.mem_read(frame+(0xa51 if a1 else 0xa0d),2))==source_pair
            m.put(frame+(0x228 if a1 else 0x210),1);m.put(frame+(0x6238 if a1 else 0x6078),1)
            m.put(STACK+0x8000,0,0,0,1)
            if a1:
                m.put(STACK+0x8018,frame+0xce8)
                m.call(0x923ea1,end=0x923eb6,extra=((R.UC_ARM_REG_R8,0),(R.UC_ARM_REG_R10,0),
                    (R.UC_ARM_REG_R5,0),(R.UC_ARM_REG_R3,1),(R.UC_ARM_REG_R4,SCRATCH)))
            else:
                m.call(0x8b8039,end=0x8b804c,extra=((R.UC_ARM_REG_R6,frame+0x20),
                    (R.UC_ARM_REG_R8,0),(R.UC_ARM_REG_R10,0),(R.UC_ARM_REG_R5,0),
                    (R.UC_ARM_REG_R3,1),(R.UC_ARM_REG_R9,frame+0xc20),(R.UC_ARM_REG_R4,SCRATCH)))
            sdk_offset=0x1784 if a1 else 0x1698;sdk=m.word(frame+sdk_offset)
            if a1:
                m.call(0x4f30eb,end=0x4f3216,extra=((R.UC_ARM_REG_R11,frame),
                    (R.UC_ARM_REG_R6,frame+0x5da8),(R.UC_ARM_REG_R10,frame+sdk_offset),
                    (R.UC_ARM_REG_R4,0x19386ac)))
            else:
                m.put(STACK+0x8008,frame+sdk_offset)
                m.call(0x4a9c93,end=0x4a9da0,extra=((R.UC_ARM_REG_R10,frame),
                    (R.UC_ARM_REG_R6,frame+0x5c10),(R.UC_ARM_REG_R5,0),(R.UC_ARM_REG_R4,frame+0x5c10)))
            category=m.word(frame+(0xbfc if a1 else 0xbb4));m.put(SCRATCH,frame)
            m.call(0x4c8c59 if a1 else 0x4818d5,(SCRATCH+0x100,SCRATCH),
                end=0x4c8d56 if a1 else 0x4819bc,return_sp=STACK+0x8000-24)
            descriptor=m.u.reg_read(R.UC_ARM_REG_R8)
            assert sdk==2 and category==(4 if a1 else 0) and descriptor==(10 if a1 else 6)
            report['case_results'].append(dict(model=row['model'],computed_capability=source_pair.hex(),
                SDK_type=sdk,Frame_class=category,descriptor=descriptor,native_prequeue_selected=a1))
        report.update(passed=True,all_Frame_capability_writes_are_original_copy=True,
            C2_native_admission_passed=False,complete_native_precapture=False,
            note='Snapshot byte transfer between audit processes is explicit. It reuses calculated outputs; no full sensor execution or complete capture is asserted.')
    except Exception:report['error']=traceback.format_exc();raise
    finally:(out/'report.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    return report

if __name__=='__main__':
    p=argparse.ArgumentParser()
    for name in ('bundle','source','output'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();print(json.dumps(verify(a.bundle,a.source,a.output),indent=2))
