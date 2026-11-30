"""Run actual callback/fallback windows and the new controller configuration.

Original C2 wrapper/configuration is the absent-module reference. The donor
configuration decision is tested separately. No owner scheduling, sensor,
card write or physical exposure is provided by this execution fixture.
"""
import argparse,itertools,json,struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_WRITE
from unicorn import arm_const as R
from verify_cp_native_hook_pipeline import layout

CODE,STATE,DIRECTORY,STACK,STOP=0x36000000,0x33000000,0x3a000000,0x34000000,0x35000000
QUEUE,DEBUG=0x1a45c70,0x1a53494

def verify(cp,controller,gateways,out):
    out.mkdir(exist_ok=False);raw=cp.read_bytes();fm=json.loads((controller/'feature.private.json').read_text())
    gm=json.loads((gateways/'gateways.private.json').read_text())
    payload=bytearray((controller/fm['code_file']).read_bytes());struct.pack_into('<I',payload,fm['state_binding']['offset'],STATE)
    with (controller/'precapture-control.elf').open('rb') as f:
        e=ELFFile(f);symbols={s.name:CODE+s['st_value']-fm['ELF_code_origin'] for s in e.get_section_by_name('.symtab').iter_symbols()}
    machines=[]
    for patched in (False,True):
        u=Uc(UC_ARCH_ARM,UC_MODE_ARM);u.mem_map(0x108000,(len(raw)+4095)&~4095);u.mem_write(0x108000,raw)
        for at,n in ((CODE,(len(payload)+4095)&~4095),(STATE,0x10000),(DIRECTORY,4096),
                (STACK,0x10000),(STOP,4096),(0x1a44000,8192),(0x1a52000,4096),(DEBUG&~4095,4096),(0x1209000,4096)):
            for page in range(at,at+n,4096):
                if not any(lo<=page<=hi for lo,hi,_ in u.mem_regions()):u.mem_map(page,4096)
        u.mem_write(CODE,bytes(payload));assertions=[]
        if patched:
            for w in gm['windows']:u.mem_write(w['address'],bytes.fromhex(w['after']))
        def actor(cpu,at,size,state):
            if at==0xb4457a:
                state.append(tuple(cpu.reg_read(r) for r in (R.UC_ARM_REG_R0,R.UC_ARM_REG_R1,R.UC_ARM_REG_R2)))
                cpu.emu_stop()
        def no_debug_write(cpu,kind,at,size,value,_):
            raise AssertionError('Native debug/source write at '+hex(at))
        u.hook_add(UC_HOOK_CODE,actor,user_data=assertions)
        u.hook_add(UC_HOOK_MEM_WRITE,no_debug_write,begin=DEBUG,end=DEBUG+3)
        machines.append((u,assertions))
    def put(u,at,*v):u.mem_write(at,struct.pack('<'+'I'*len(v),*v))
    def words(u,at,n):return struct.unpack('<'+'I'*n,u.mem_read(at,n*4))
    def call(index,entry,*args):
        u,assertions=machines[index];assertions.clear()
        for reg,value in zip((R.UC_ARM_REG_R0,R.UC_ARM_REG_R1,R.UC_ARM_REG_R2,R.UC_ARM_REG_R3),args):u.reg_write(reg,value)
        u.reg_write(R.UC_ARM_REG_SP,STACK+0x8000);u.reg_write(R.UC_ARM_REG_LR,STOP)
        u.emu_start(entry,STOP,count=20000)
        assert u.reg_read(R.UC_ARM_REG_PC)==STOP or assertions,hex(u.reg_read(R.UC_ARM_REG_PC))
        assert u.reg_read(R.UC_ARM_REG_SP)==STACK+0x8000
        value=u.reg_read(R.UC_ARM_REG_R0);return value if value<0x80000000 else value-0x100000000
    u=machines[1][0];assert call(1,symbols['cp_precapture_initialize'],STATE)==0
    def reset(index,flags,policy,selection,busy=0,limit=7):
        u=machines[index][0]
        put(u,QUEUE,0xe75730,QUEUE+4,QUEUE+4,0,0x1a444f4,9,limit,busy)
        u.mem_write(DEBUG,bytes([flags,0,policy,selection]))
    fallback=0
    for flags,policy,selection,busy in itertools.product((0,0x10),(0,1,2,255),(0,1,100,255),(0,1,2)):
        values=[]
        for index in (0,1):
            reset(index,flags,policy,selection,busy);put(machines[index][0],0x1209fdc,0)
            result=call(index,0xb11b29)
            values.append((result,words(machines[index][0],QUEUE,8),list(machines[index][1])))
        assert values[0]==values[1],(flags,policy,selection,busy,values)
        fallback+=1
    applied=late=busy_cases=0
    for flags,policy,selection,duration in itertools.product((0,0x10),(0,1,2),(0,1,255),(5,100,255,1000)):
        reset(1,flags,policy,selection);put(u,0x1209fdc,DIRECTORY);put(u,DIRECTORY+8,STATE)
        u.mem_write(STATE+80,bytes(16));before=bytes(u.mem_read(DEBUG,4))
        assert call(1,symbols['precapture_native_config_apply'],STATE+80,QUEUE,1,duration)==1
        expected=(0,duration) if not flags&0x10 else (0,selection*10) if policy==1 else (1,selection)
        assert words(u,QUEUE+20,2)==expected
        for _ in range(2):
            assert call(1,0xb11b29)==QUEUE and words(u,QUEUE+20,2)==expected
            assert bytes(u.mem_read(DEBUG,4))==before;late+=1
        # Original A1 equal-duration busy no-op, even under debug override.
        put(u,QUEUE+24,duration,1);old=bytes(u.mem_read(QUEUE,32))
        assert call(1,0xb11b29)==QUEUE and not machines[1][1] and bytes(u.mem_read(QUEUE,32))==old;busy_cases+=1
        put(u,QUEUE+24,duration^0x55,1)
        call(1,0xb11b29);assert machines[1][1]==[(0xf5ce1c,0xfbf320,44)];busy_cases+=1
        old=bytes(u.mem_read(STATE+80,16));assert call(1,symbols['precapture_native_config_apply'],STATE+80,QUEUE,2,0)==-16
        assert bytes(u.mem_read(STATE+80,16))==old
        put(u,QUEUE+28,0)
        assert call(1,symbols['precapture_native_config_apply'],STATE+80,QUEUE,2,0)==1
        restored=(0,selection*10) if policy==1 else (1,selection)
        assert words(u,QUEUE+20,2)==restored and bytes(u.mem_read(DEBUG,4))==before
        assert call(1,0xb11b29)==QUEUE and words(u,QUEUE+20,2)==restored
        applied+=1
    # Real compiled recorder: paired ON/OFF, then a busy assertion must
    # retain its entry without fabricating a return.
    _,fields=layout(controller/'precapture-control.elf','precapture_feature')
    reset(1,0,0,0);u.mem_write(STATE+80,bytes(16))
    put(u,STATE+fields['flight_armed'],1);put(u,STATE+fields['flight_reserved'],0)
    assert call(1,symbols['precapture_native_config_apply'],STATE+80,QUEUE,1,100)==1
    assert call(1,symbols['precapture_native_config_apply'],STATE+80,QUEUE,2,0)==1
    rows=[words(u,STATE+fields['flight']+i*40,10) for i in range(4)]
    assert [row[1] for row in rows]==[28,27,28,27]
    assert rows[0][2:6]==(100,0,0,1) and rows[1][2:6]==(100,0,100,1)
    assert rows[2][2:6]==(0,0,0,2) and rows[3][2:6]==(0,1,0,2)
    put(u,STATE+92,100);put(u,QUEUE+24,1,1)
    call(1,0xb11b29)
    assert machines[1][1] and words(u,STATE+fields['flight_reserved'],1)==(5,)
    assert words(u,STATE+fields['flight']+160,2)==(5,28)
    report=dict(camera_IO=False,installed=False,original_C2_fallback_cases=fallback,
        real_controller_apply_and_OFF_cases=applied,late_native_callback_executions=late,
        busy_noop_and_original_assertion_cases=busy_cases,all_four_native_debug_source_bytes_preserved=True,
        native_policy_uses_actual_duration_including_5_and_255_ms=True,
        paired_ON_OFF_logs_and_unreturned_busy_entry_executed=True,
        owner_task_scheduling_not_executed=True,physical_corruption_cause_unconfirmed=True)
    (out/'report.private.json').write_text(json.dumps(report,indent=2));return report

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('cp','controller','gateways','output'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();print(json.dumps(verify(a.cp,a.controller,a.gateways,a.output),indent=2))
