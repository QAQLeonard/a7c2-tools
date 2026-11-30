"""Original A1 type/class/stage selection versus the corrected C2 binding.

Only this changed connection is checked. Frame/header/configuration are
explicit inputs; no sensor, queue matrix, ISP, pixels or photo writer runs.
"""
import argparse,json,struct,traceback
from pathlib import Path
from unicorn import arm_const as R
from verify_native_display_completion import Model,STACK,PARENT
from support.stock_properties import property_bytes

TASK=Path('E:/CodexData/a7c2-precapture-20261110')
ROOT=Path('P:/a7c2-fl23/firmware')
SCRATCH=0x3c000000

def verify(bundle,out):
    out.mkdir(exist_ok=False)
    a1_raw=(ROOT/'a1ii-4.00/components/cpapp-b.bin').read_bytes()
    c2_raw=(ROOT/'a7c2-2.01/components/cpapp-b.bin').read_bytes()
    current=(bundle/'cp-fixed-precapture.bin').read_bytes()
    donor=Model(a1_raw,out);target=Model(current,out,bundle)
    def mapped(model,at,size):
        for p in range(at&~4095,(at+size+4095)&~4095,4096):
            if not any(lo<=p<=hi for lo,hi,_ in model.u.mem_regions()):model.u.mem_map(p,4096)
    for m in (donor,target):
        for at,size in ((SCRATCH,0x10000),(0x198d000,4096),(0x19bb000,4096),
                        (0x1aa4000,4096),(0x1ad4000,4096),(0x1938000,4096),(0x1ac5000,4096),(0x19ac000,4096)):
            mapped(m,at,size)
    profiles={}
    for label,model,path,at in (
        ('A1',donor,ROOT/'a1ii-4.00/components/CX89900_ALLLANG.bin',0x198d2bc),
        ('C2',target,ROOT/'a7c2-2.01/components/CX89700_ALLLANG.bin',0x1aa4b4a)):
        data,_=property_bytes(path.read_bytes(),0x02a6000c)
        model.u.mem_write(at,data[:16]);profiles[label]=int.from_bytes(data[4:6],'little')
    assert profiles=={'A1':0x1f00,'C2':0}
    report=dict(passed=False,scope='A1_NATIVE_TYPE_CLASS_STAGE5_CONNECTION',camera_IO=False,
        input_profiles=profiles,case_results=[],original_sensor_ISP_writer=False)
    try:
        # No borrowed ordinary-JPEG window is permitted in this candidate.
        for at in (0x481b52,0x481b66,0x481b76):
            assert current[at-0x108000:at-0x108000+4]==c2_raw[at-0x108000:at-0x108000+4]
        for enabled,context,parameter_flag,expected_type,expected_class in (
            (1,1,1,2,4),(0,1,1,0,0),(1,0,1,1,0),(1,1,0,2,0)):
            rows=[]
            for m in (donor,target):
                frame=m.frame(0,2,owned=bool(enabled))
                mode_offset=0x228 if m.a1 else 0x210
                sdk_offset=0x1784 if m.a1 else 0x1698
                m.put(frame+mode_offset,1)
                # Explicit original parameter-header input. Its actual sensor/
                # cache production is NOT established here. No production
                # adapter writes this flag or forces a final Frame category.
                m.u.mem_write(frame+(0xa51 if m.a1 else 0xa0d),bytes([parameter_flag]))
                m.put(frame+(0x6238 if m.a1 else 0x6078),1)
                m.put(STACK+0x8000,0,0,0,enabled)
                if m.a1:
                    # Original caller's owned SDK-record destination, whose
                    # A9C member is consumed at original4F2FC2 (Frame1784).
                    m.put(STACK+0x8018,frame+0xce8)
                    m.call(0x923ea1,end=0x923eb6,extra=(
                        (R.UC_ARM_REG_R8,0),(R.UC_ARM_REG_R10,0),(R.UC_ARM_REG_R5,0),
                        (R.UC_ARM_REG_R3,context),(R.UC_ARM_REG_R4,SCRATCH)))
                else:
                    m.call(0x8b8039,end=0x8b804c,extra=(
                        (R.UC_ARM_REG_R6,frame+0x20),(R.UC_ARM_REG_R8,0),(R.UC_ARM_REG_R10,0),
                        (R.UC_ARM_REG_R5,0),(R.UC_ARM_REG_R3,context),(R.UC_ARM_REG_R9,frame+0xc20),
                        (R.UC_ARM_REG_R4,SCRATCH)))
                sdk=m.word(frame+sdk_offset);assert sdk==expected_type,(m.a1,enabled,context,sdk)
                if m.a1:
                    m.call(0x4f30eb,end=0x4f3216,extra=(
                        (R.UC_ARM_REG_R11,frame),(R.UC_ARM_REG_R6,frame+0x5da8),
                        (R.UC_ARM_REG_R10,frame+sdk_offset),(R.UC_ARM_REG_R4,0x19386ac)))
                else:
                    m.put(STACK+0x8008,frame+sdk_offset)
                    m.call(0x4a9c93,end=0x4a9da0,extra=(
                        (R.UC_ARM_REG_R10,frame),(R.UC_ARM_REG_R6,frame+0x5c10),
                        (R.UC_ARM_REG_R5,0),(R.UC_ARM_REG_R4,frame+0x5c10)))
                category=m.word(frame+(0xbfc if m.a1 else 0xbb4))
                assert category==expected_class,(m.a1,enabled,context,category)
                # Stop at the native selector's common descriptor join,
                # before any downstream services. R8 is the selected index.
                m.put(SCRATCH,frame)
                m.call(0x4c8c59 if m.a1 else 0x4818d5,(SCRATCH+0x100,SCRATCH),
                    end=0x4c8d56 if m.a1 else 0x4819bc,return_sp=STACK+0x8000-24)
                descriptor=m.u.reg_read(R.UC_ARM_REG_R8)
                expected=(10 if m.a1 else 9)if category==4 else (7 if m.a1 else 6)
                # The ordinary JPEG selector additionally requires format1.
                assert descriptor==expected,(m.a1,enabled,context,descriptor,expected)
                rows.append(dict(model='A1'if m.a1 else'C2',sdk_type=sdk,frame_class=category,
                                 descriptor=descriptor))
            assert target.word(0x1aa4b4a+4)&0xffff==0
            report['case_results'].append(dict(enabled=enabled,context=context,
                declared_native_parameter_flag=parameter_flag,outputs=rows))
        report.update(passed=True,C2_original_JPEG_windows_unchanged=True,
            C2_global_model_halfword_preserved=0,A1_native_enabled_type=2,
            final_Frame_category_not_forced=True,native_dedicated_stage5_selected=True,
            enabled_without_context_does_not_force_prequeue=True,
            parameter_flag_producer_not_executed=True,
            source_header_admission_and_config_are_inputs=True,
            retention_matrix_and_destructor_not_rerun=True)
    except Exception:
        report['error']=traceback.format_exc();raise
    finally:
        (out/'report.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    return report

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--bundle',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();print(json.dumps(verify(a.bundle,a.output),indent=2))
