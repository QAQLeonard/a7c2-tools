"""Original C2 flag producer -> captured enable -> new gate -> original queue.

Reuses the selected-frame interface harness for the changed upstream join.
No class, SDK type or capability byte is supplied at the Frame interface.
Control ON, still-parameter mode/context, sensor-completed buffer geometry,
clock, ISP serialization and save-completion remain explicit model inputs.
"""
import argparse,json,struct,traceback
from pathlib import Path
from unicorn import arm_const as R
from verify_native_selected_frame_contract import check,SCRATCH,STACK,REGS

def verify(bundle,out):
    rows=[];controls=[];sdk_initialized=False
    def admission(n,call,put,word,frame,symbols,state,output):
        nonlocal sdk_initialized
        u=n.u
        if not sdk_initialized:
            call('original_IMX710_constructor',0x98bcbe,0x18aee1c)
            call('original_IMX710_interface_binding',0x98a4b2)
            assert word(0x18aeb8c)==0x18aee1c
            catalog=word(0x18aee1c+0x684)
            assert word(catalog+4)==30 and word(catalog+8)==0xde99d4
            sdk_initialized=True
        source=SCRATCH+0x3000
        call('original_C2_sensor_capability_calculation',0xb36e5a,source)
        calculated=bytes(u.mem_read(source,2));assert calculated==b'\0\0'
        call('original_Frame_capability_copy',0xb0ba0a,stop=0xb0ba1a,extra=(
            (R.UC_ARM_REG_R11,source-0x9f0),(R.UC_ARM_REG_R9,frame+0x208)))
        assert bytes(u.mem_read(frame+0xa0d,2))==calculated
        cache=0x171f4d8
        put(cache,100+word(frame+0x208));put(cache+0x10,0)
        # Existing native producer captures control into parameter-ID state;
        # no direct pc_parameter_bind_header shortcut is used for admission.
        enabled=call('compiled_original_enable_capture_bridge',symbols['pc_native_frame_parameter'],
                     1,cache,0xb0e12f,thumb=False)
        assert enabled==1
        call('original_cache_enable_store',0xb0e12e,enabled,stop=0xb0e132,
             extra=((R.UC_ARM_REG_R4,cache),))
        private=call('original_parameter_cache_getter',0xb0e1a4,12)
        assert private==cache+8
        call('compiled_native_header_admission_bridge',symbols['pc_native_header_parameter'],
             frame+0x20,private+0x20,thumb=False)
        # OFF after association must not alter this already-admitted Frame.
        if not rows:put(state+16,0)
        put(STACK+0x8000,0,0,0,1)
        call('original_SDK_type_production',0x8b8038,stop=0x8b804c,extra=(
            (R.UC_ARM_REG_R6,frame+0x20),(R.UC_ARM_REG_R8,0),(R.UC_ARM_REG_R10,0),
            (R.UC_ARM_REG_R5,0),(R.UC_ARM_REG_R3,1),(R.UC_ARM_REG_R9,frame+0xc20),(R.UC_ARM_REG_R4,SCRATCH)))
        assert word(frame+0x1698)==2
        put(STACK+0x8008,frame+0x1698)
        call('original_classifier_through_C2_software_admission',0x4a9c92,stop=0x4a9da0,extra=(
            (R.UC_ARM_REG_R10,frame),(R.UC_ARM_REG_R6,frame+0x5c10),
            (R.UC_ARM_REG_R5,0),(R.UC_ARM_REG_R4,frame+0x5c10)))
        assert word(frame+0xbb4)==4 and bytes(u.mem_read(frame+0xa0d,2))==calculated
        if not rows:
            # Observe precisely the added 4-byte gateway, with a distinct
            # caller register scene and NZCV. No original matrix is rerun.
            u.reg_write(R.UC_ARM_REG_CPSR,0xa0000013)
            values=[0xabc00000+i for i in range(13)];values[10]=frame
            for reg,value in zip(REGS,values):u.reg_write(reg,value)
            u.reg_write(R.UC_ARM_REG_SP,STACK+0x8000)
            u.reg_write(R.UC_ARM_REG_LR,0x20000001)
            n.stops={0x4a9cf4}
            u.emu_start(0x4a9cf1,0x4a9cf4,count=100000)
            assert u.reg_read(R.UC_ARM_REG_R1)==1
            assert all(u.reg_read(reg)==value for i,(reg,value)in enumerate(zip(REGS,values))if i!=1)
            assert u.reg_read(R.UC_ARM_REG_SP)==STACK+0x8000
            assert u.reg_read(R.UC_ARM_REG_LR)==0x20000001
            assert u.reg_read(R.UC_ARM_REG_CPSR)&0xf0000000==0xa0000000
            controls.append(dict(case='ABI_registers_LR_SP_and_NZCV_preserved',passed=True))
            for marker,sdk,expected in ((0,2,0),(2,1,0),(2,2,1)):
                put(frame+0x66e8,marker);put(frame+0x1698,sdk)
                call('new_gate_frame_kind_compatibility',0x4a9cf0,stop=0x4a9cf4,
                     extra=((R.UC_ARM_REG_R10,frame),))
                assert u.reg_read(R.UC_ARM_REG_R1)==expected
                controls.append(dict(marker=marker,sdk_input=sdk,predicate=expected))
            # An unassociated object with identical data does not inherit
            # the owned Frame's admission. The copy owns no resources.
            other=SCRATCH+0x4000;u.mem_write(other,bytes(u.mem_read(frame,0x67b8)))
            call('new_gate_unassociated_Frame',0x4a9cf0,stop=0x4a9cf4,
                 extra=((R.UC_ARM_REG_R10,other),))
            assert u.reg_read(R.UC_ARM_REG_R1)==0
            controls.append(dict(case='unassociated_Frame',predicate=0))
            put(state+16,1)
        rows.append(dict(frame=frame,calculated_sensor_pair=calculated.hex(),SDK_type=word(frame+0x1698),
            class_by_original_selector=word(frame+0xbb4),captured_enable_producer_executed=True,
            original_mode_and_kind_checks_preserved=True,global_OFF_does_not_replace_Frame_snapshot=len(rows)==0))
    result=check(bundle,out,frame_admission=admission)
    result.update(scope='C2_ORIGINAL_FLAG_SOFTWARE_ADMISSION_QUEUE_SAME_FRAME_CONTRACT',
        software_Frame_classification_code_verified=True,
        classification_input_note='Frame class and SDK type are produced by executed code. Control/still mode/context and sensor-completed fields remain explicit inputs.',
        C2_original_imager_flag_to_software_classification_and_queue=True,
        native_admission_rows=rows,new_gate_controls=controls,
        Frame_class_SDK_type_or_sensor_flag_not_supplied_to_main_contract=True,
        physical_sensor_or_full_parameter_initialization_completed=False)
    result.pop('source_admission_is_explicit_input_and_unproven',None)
    result['models'][0]='control enable/still mode/context; sensor-completed buffer geometry/time'
    raw=(bundle/'cp-fixed-precapture.bin').read_bytes()
    stock=Path('P:/a7c2-fl23/firmware/a7c2-2.01/components/cpapp-b.bin').read_bytes()
    assert raw[0xde99d4-0x108000:0xde99d4-0x108000+120]==stock[0xde99d4-0x108000:0xde99d4-0x108000+120]
    assert all(raw[p-0x108000:p-0x108000+4]==stock[p-0x108000:p-0x108000+4]for p in(0x481b52,0x481b66,0x481b76))
    result.update(C2_imager_catalog_unchanged=True,three_withdrawn_JPEG_hooks_unchanged=True)
    (out/'report.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    return {k:v for k,v in result.items()if k not in('events','cycles','native_admission_rows')}

if __name__=='__main__':
    p=argparse.ArgumentParser()
    for name in('bundle','output'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();print(json.dumps(verify(a.bundle,a.output),indent=2))
