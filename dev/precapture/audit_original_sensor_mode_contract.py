"""Check native class-index -> sensor-mode -> original descriptor producer.

Reuse initialized original memory. A saved selected Frame is an explicit
parameter input; no sensor lookup result or descriptor is supplied. This is
new downstream coverage, not a replay of queue or cleanup tests.
"""
import argparse,json,struct,traceback
from pathlib import Path
from unicorn import UC_HOOK_CODE
from unicorn import arm_const as R
from verify_original_imager_flag_source import Original,TASK,OBJECT,FRAME,STACK

def audit(out):
    out.mkdir(exist_ok=False)
    seed=TASK/'native-parameter-source-01/producer-watch-03/parameter-replay-seed'
    m=Original('a7c2-2.01',seed);u=m.u
    frame_source=TASK/'c2-native-admission-01/contract-02/selected-1.frame.bin'
    u.mem_write(FRAME,frame_source.read_bytes());m.put(FRAME+0x1698,2)
    report=dict(passed=False,camera_IO=False,Frame_source=str(frame_source),
        scope='ORIGINAL_CLASS_INDEX_TO_IMX710_DESCRIPTOR',cases=[])
    stop={}
    def boundary(cpu,at,size,_):
        if at==0xb4457a:
            args=[cpu.reg_read(getattr(R,'UC_ARM_REG_R'+str(i)))for i in range(4)]
            stop.update(PC=hex(at),LR=hex(cpu.reg_read(R.UC_ARM_REG_LR)),args=list(map(hex,args)))
            cpu.emu_stop()
    u.hook_add(UC_HOOK_CODE,boundary)
    try:
        for index in(3,0):
            stop.clear();mode=m.call(0x4a8b68,(FRAME,index))
            assert not stop
            config=OBJECT+0x4000;descriptor=OBJECT+0x5000;cache=OBJECT+0x6000
            m.put(config,mode,0);u.mem_write(descriptor,b'\xa5'*0x170)
            # Original object descriptor query, no logging or SDK fabrication.
            result=m.call(0x989d8c,(0x18aeb8c,0,config,descriptor))
            descriptor_changed=bytes(u.mem_read(descriptor,0x170))!=b'\xa5'*0x170
            cache_result=m.call(0x873114,(0,config,cache))
            report['cases'].append(dict(class_index_input=index,mode_by_original_code=hex(mode),
                original_descriptor_result=result,original_cache_result=cache_result,
                descriptor_bytes_written=descriptor_changed,
                cache_six_words=list(struct.unpack('<6I',u.mem_read(cache,24)))))
            if result==0:
                (out/'ordinary-mode-descriptor.bin').write_bytes(u.mem_read(descriptor,0x170))
                (out/'ordinary-mode-cache.bin').write_bytes(u.mem_read(cache,24))
        assert report['cases'][0]['mode_by_original_code']=='0xa001'
        assert report['cases'][0]['original_descriptor_result']!=0
        assert report['cases'][0]['original_cache_result']!=0
        assert report['cases'][1]['original_descriptor_result']==0
        assert report['cases'][1]['original_cache_result']==0
        report.update(passed=True,C2_class4_profile_is_not_automatically_a_valid_sensor_mode=True,
            original_ordinary_profile_produces_supported_descriptor=True,
            sensor_mode_mapping_or_firmware_modified=False,actual_sensor_or_pixels=False)
    except Exception:
        report.update(error=traceback.format_exc(),PC=hex(u.reg_read(R.UC_ARM_REG_PC)),boundary=stop);raise
    finally:(out/'report.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    return report

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    print(json.dumps(audit(a.output),indent=2))
