"""Execute original clock-latch and Frame timestamp stores, not a clock model.

Clock returns are explicit inputs at the actual native call boundary. No
direct Frame timestamp fill, sensor interrupt, or prequeue completion occurs.
"""
import argparse,json,traceback
from pathlib import Path
from unicorn import arm_const as R
from verify_original_imager_flag_source import Original,TASK,FRAME,OBJECT

def verify(out):
    out.mkdir(exist_ok=False)
    m=Original('a7c2-2.01',TASK/'native-parameter-source-01/producer-watch-03/parameter-replay-seed')
    u=m.u;report=dict(passed=False,camera_IO=False,scope='ORIGINAL_CLOCK_LATCH_TO_FrameB98_AND_QUEUE_TIME')
    try:
        got=m.call(0x49e7f4,end=0x7a7488)
        assert u.reg_read(R.UC_ARM_REG_LR)==0x49e7ff
        first_tick=0x12340000;u.reg_write(R.UC_ARM_REG_R0,first_tick)
        m.stops={0x49e810};u.emu_start(0x49e7ff,0xffffffff,count=1000)
        assert u.reg_read(R.UC_ARM_REG_PC)==0x49e810 and m.word(0x1a508a0)==first_tick
        m.call(0x4aae24,(FRAME,),end=0x4aae3a)
        assert m.word(FRAME+0xb98)==first_tick
        # Separate native phase clock return, with a privately backed parent.
        # No previously waiting native Frame is advanced or released.
        m.put(FRAME+0x5aa0,OBJECT)
        second_tick=first_tick+0x100
        m.call(0x49aa48,end=0x49aa88,extra=((R.UC_ARM_REG_R0,second_tick),
            (R.UC_ARM_REG_R4,FRAME),(R.UC_ARM_REG_R5,0)))
        assert m.word(FRAME+0x66f4)==second_tick
        assert m.word(FRAME+0xb98)==first_tick
        report.update(passed=True,clock_call=hex(0x7a7488),latch=hex(0x1a508a0),
            original_clock_latch_writer=hex(0x49e80e),original_Frame_time_writer=hex(0x4aae36),
            FrameB98=hex(first_tick),Frame66F4=hex(second_tick),
            clock_values_are_explicit_returns_not_hardware=True,direct_Frame_timestamp_fill=False,
            distinct_time_fields_not_conflated=True,native_sensor_event_or_full_boot=False,
            no_queue_or_final_cleanup_rerun=True)
    except Exception:report.update(error=traceback.format_exc(),PC=hex(u.reg_read(R.UC_ARM_REG_PC)));raise
    finally:(out/'report.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    return report

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    print(json.dumps(verify(a.output),indent=2))
