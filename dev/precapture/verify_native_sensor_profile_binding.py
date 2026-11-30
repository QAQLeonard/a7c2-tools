"""New sensor-profile join and whole native descriptor/cache production.

Restore initialized native objects, overlay only current gateway/code/state,
and execute the newly covered classification suffix. The Frame parameter
input is a saved code-contract result, not a sensor exposure or photo.
"""
import argparse,json,struct,traceback
from pathlib import Path
from unicorn import UC_HOOK_CODE
from unicorn import arm_const as R
from verify_native_display_completion import Model,STACK

TASK=Path('E:/CodexData/a7c2-precapture-20261110');FRAME=0x3d010000

def verify(bundle,out,*,first_only=False):
    out.mkdir(exist_ok=False);raw=(bundle/'cp-fixed-precapture.bin').read_bytes()
    m=Model(raw,out,bundle,cpu_model=R.UC_CPU_ARM_CORTEX_A15);u=m.u
    def mapped(at,size):
        cursor=at&~4095;end=(at+size+4095)&~4095
        for lo,hi,_ in sorted(u.mem_regions()):
            if hi<cursor:continue
            if lo>=end:break
            if cursor<lo:u.mem_map(cursor,lo-cursor)
            cursor=max(cursor,hi+1)
        if cursor<end:u.mem_map(cursor,end-cursor)
    seed=TASK/'native-parameter-source-01/producer-watch-03/parameter-replay-seed'
    for r in json.loads((seed/'regions.json').read_text()):
        mapped(r['address'],r['bytes']);u.mem_write(r['address'],(seed/r['file']).read_bytes())
    mapped(FRAME,0x10000)
    meta=json.loads((bundle/'report.private.json').read_text())
    for window in json.loads((bundle/'gateways/gateways.private.json').read_text())['windows']:
        u.mem_write(window['address'],bytes.fromhex(window['after']))
    u.mem_write(0x2700000,(bundle/'fixed-code.bin').read_bytes())
    for dst,src,size in meta['initialized_state_copies']:u.mem_write(dst,raw[src:src+size])
    # BOOT forwarding literals are added after the runtime gateway manifest.
    for at in (0x112364,0x112370):u.mem_write(at,raw[at-0x108000:at-0x108000+12])
    source=TASK/'c2-native-admission-01/contract-02/selected-1.frame.bin'
    u.mem_write(FRAME,source.read_bytes())
    if first_only:m.put(FRAME+0x208,0)
    assert m.word(FRAME+0xbb4)==4 and m.word(FRAME+0x1698)==2
    assert bytes(u.mem_read(FRAME+0xa0d,2))==b'\0\0'
    m.parameters=m.call(m.symbols['precapture_feature_parameters'])
    assert m.invoke('pc_parameter_bind_header',m.parameters,FRAME,1)==0
    report=dict(passed=False,scope='C2_NATIVE_SENSOR_PROFILE_AND_FULL_DESCRIPTOR_JOIN',
        camera_IO=False,cases=[],Frame_source=str(source),copied_seed_Frame_not_advanced=True)
    diagnostics=[]
    def diagnostic(cpu,at,size,_):
        if at!=0xb4457a:return
        # Original first-frame mode comparison may log an incomplete saved
        # global-mode view. Record it without supplying a mode/result.
        args=[cpu.reg_read(getattr(R,'UC_ARM_REG_R'+str(i)))for i in range(4)]
        def text(p):return bytes(cpu.mem_read(p,180)).split(b'\0')[0].decode('ascii','replace')
        diagnostics.append(dict(LR=hex(cpu.reg_read(R.UC_ARM_REG_LR)),format=text(args[0]),
            message=text(args[1]),source_mode=hex(args[2]),calculated_mode=hex(args[3])))
        cpu.reg_write(R.UC_ARM_REG_PC,cpu.reg_read(R.UC_ARM_REG_LR))
    if first_only:u.hook_add(UC_HOOK_CODE,diagnostic)
    try:
        for crop in ((0,)if first_only else(0,1)):
            m.put(FRAME+0x950,crop)
            m.call(0x4a9da1,end=0x4a9dbe,extra=((R.UC_ARM_REG_R10,FRAME),(R.UC_ARM_REG_R1,3)))
            mode=m.word(FRAME+0x694)
            assert mode==(0xa030 if crop else 0xa000)
            # Execute original caller parameter packing through both whole
            # 170-byte imager descriptor and 24-byte SDK cache producers.
            m.call(0x4a9ea3,end=0x4a9ed2,extra=((R.UC_ARM_REG_R10,FRAME),
                (R.UC_ARM_REG_R11,0x1730c68)))
            pointer=m.word(FRAME+0x938)
            assert pointer and mode==m.word(STACK+0x8014)
            output=bytes(u.mem_read(FRAME+0x710,0x170));view=bytes(u.mem_read(FRAME+0x938,24))
            (out/('descriptor-crop'+str(crop)+'.bin')).write_bytes(output)
            (out/('cache-crop'+str(crop)+'.bin')).write_bytes(view)
            report['cases'].append(dict(native_field950_input=crop,frame_counter_input=m.word(FRAME+0x208),original_sensor_mode=hex(mode),
                Frame938=hex(pointer),native_descriptor_bytes=len(output),native_cache_bytes=len(view),
                Frame_class=m.word(FRAME+0xbb4),physical_capability=bytes(u.mem_read(FRAME+0xa0d,2)).hex()))
        # New compatibility condition only: unowned or physical-capable
        # frames keep the stock class-index result; these are mode calls,
        # not claims that the resulting physical mode is supported on C2.
        if not first_only:
            other=FRAME+0x8000;u.mem_write(other,bytes(u.mem_read(FRAME,0x67b8)))
            mode=m.invoke('cp_resident_sensor_profile',other,3);assert mode==0xa031
        report.update(passed=True,ordinary_crop_modes_calculated_not_hardcoded=True,
            whole_original_imager_descriptor_and_cache_producers_executed=True,
            same_Frame_parameter_buffers_filled=True,unowned_Frame_class_input_preserved=not first_only,
            full_sensor_ISP_MPR_or_photo=False,queue_and_final_cleanup_not_rerun=True,
            no_physical_flag1_input=True,first_Frame_diagnostics=diagnostics,
            diagnostic_only_transport_is_actor=first_only)
    except Exception:
        report.update(error=traceback.format_exc(),PC=hex(u.reg_read(R.UC_ARM_REG_PC)));raise
    finally:(out/'report.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    return report

if __name__=='__main__':
    p=argparse.ArgumentParser()
    for name in('bundle','output'):p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--first-only',action='store_true')
    a=p.parse_args();print(json.dumps(verify(a.bundle,a.output,first_only=a.first_only),indent=2))
