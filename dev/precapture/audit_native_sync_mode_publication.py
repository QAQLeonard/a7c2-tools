"""Trace first-setup latch -> original constructor publication -> mode compare.

The saved replay stopped before the imager-setup increment. Execute only the
newly inspected increment, native flag store and publication suffix; no full
boot claim and no supplied A000, synchronous mode or first flag.
"""
import argparse,json,traceback
from pathlib import Path
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_WRITE
from unicorn import arm_const as R
from verify_native_display_completion import Model

TASK=Path('E:/CodexData/a7c2-precapture-20261110');FRAME=0x3d010000

def audit(out):
    out.mkdir(exist_ok=False);bundle=TASK/'fixed-resident-14'
    raw=(bundle/'cp-fixed-precapture.bin').read_bytes()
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
    for region in json.loads((seed/'regions.json').read_text()):
        mapped(region['address'],region['bytes'])
        u.mem_write(region['address'],(seed/region['file']).read_bytes())
    mapped(FRAME,0x10000)
    meta=json.loads((bundle/'report.private.json').read_text())
    for w in json.loads((bundle/'gateways/gateways.private.json').read_text())['windows']:
        u.mem_write(w['address'],bytes.fromhex(w['after']))
    u.mem_write(0x2700000,(bundle/'fixed-code.bin').read_bytes())
    for dst,src,size in meta['initialized_state_copies']:u.mem_write(dst,raw[src:src+size])
    for at in(0x112364,0x112370):u.mem_write(at,raw[at-0x108000:at-0x108000+12])
    source=TASK/'c2-native-admission-01/contract-02/selected-1.frame.bin'
    u.mem_write(FRAME,source.read_bytes())
    # Explicit first-counter input; first-setup flag is never supplied.
    m.put(FRAME+0x208,0)
    parameters=m.call(m.symbols['precapture_feature_parameters'])
    assert m.invoke('pc_parameter_bind_header',parameters,FRAME,1)==0
    writes=[];logs=[]
    def write(cpu,kind,at,size,value,_):
        if 0x1742210<=at<0x1742220 or at==FRAME+0xbca or at==0x1a3a578:
            writes.append(dict(PC=hex(cpu.reg_read(R.UC_ARM_REG_PC)),address=hex(at),bytes=size,value=hex(value)))
    def code(cpu,at,size,_):
        if at==0xb4457a:
            logs.append(dict(LR=hex(cpu.reg_read(R.UC_ARM_REG_LR)),args=[hex(cpu.reg_read(getattr(R,'UC_ARM_REG_R'+str(i))))for i in range(4)]))
            cpu.reg_write(R.UC_ARM_REG_PC,cpu.reg_read(R.UC_ARM_REG_LR))
    u.hook_add(UC_HOOK_MEM_WRITE,write);u.hook_add(UC_HOOK_CODE,code)
    source_at=m.word(0x173eff4)
    report=dict(passed=False,scope='NATIVE_FIRST_SETUP_LATCH_AND_SYNC_PUBLICATION_SUFFIX',
        Frame_source=str(source),counter_zero_is_explicit_boundary_input=True,
        original_setup_prefix_or_sensor_completion_executed=False,
        initial_latch=m.word(0x1a3a578),initial_sync_mode=m.word(0x1742210),writes=writes,logs=logs)
    try:
        assert m.word(0x1a3a578)==0 and m.word(0x1742210)==0
        expected=[m.word(source_at+off)for off in(0x9ec,0x9e8,0x9e0,0x9e4)]
        # This call is the real original imager-setup tail, not a newly
        # inserted production initializer. Its hardware prefix is outside scope.
        m.call(0x4e14df,end=0x4e14e2)
        m.call(0x4759eb,end=0x4759f8,extra=((R.UC_ARM_REG_R4,FRAME),))
        assert u.mem_read(FRAME+0xbca,1)==b'\1'
        # Current constructor gateway then ORIGINAL source reads / publication.
        m.call(0xb0c507,end=0xb0c536,extra=((R.UC_ARM_REG_R4,FRAME),(R.UC_ARM_REG_R11,0x173efe8)))
        actual=[m.word(0x1742210+off)for off in range(0,16,4)]
        assert actual==expected
        mode=m.invoke('cp_resident_sensor_profile',FRAME,3)
        assert mode==actual[0] and not logs
        report.update(passed=True,source_pointer=hex(source_at),source_words=list(map(hex,expected)),
            published_words=list(map(hex,actual)),mode_calculated=hex(mode),
            first_setup_flag_produced_by_original_code=True,sync_view_published_by_original_code=True,
            previous_zero_view_due_to_replay_setup_tail_not_executed=True,
            no_mode_or_first_flag_or_counter_latch_value_injected=True,
            production_firmware_changed=False,full_startup_or_actual_sensor_ISP_photo=False)
    except Exception:
        report.update(error=traceback.format_exc(),PC=hex(u.reg_read(R.UC_ARM_REG_PC)));raise
    finally:(out/'report.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    return report

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    print(json.dumps(audit(a.output),indent=2))
