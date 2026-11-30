"""Continuous Frame contract through the actual fixed CP retention code.

The image producer and downstream processing are explicit interface models.
Native DMM allocation, Frame-holder pool, history, retention enqueue/worker,
age trim and selection execute original/current ARM instructions. This does
not model a whole CP boot, CAIF sensor, pixels, ISP or photo writer. No hashes.
"""
import argparse
import json
import struct
import traceback
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_INVALID
from unicorn import arm_const as R
from support.capture_native import NativeCapture, BASE, STACK, STOP
from support.backing_config import REGIONS

TASK = Path('E:/CodexData/a7c2-precapture-20261110')
QUEUE, HOLDER_POOL = 0x1a45c70, 0x1a31f40
CONTEXT, TCB = 0x31000000, 0x31002000
FRAMES, PARENT, SCRATCH = 0x35000000, 0x35030000, 0x35040000


def check(bundle, out):
    out.mkdir(exist_ok=False)
    raw = (bundle/'cp-fixed-precapture.bin').read_bytes()
    n = NativeCapture(raw, cpu_model=R.UC_CPU_ARM_CORTEX_A15)
    n.external.clear()
    u = n.u
    events, selected, depths, frames = [], [], [], []
    stage = 'setup'

    def mapped(at, size):
        begin,end=at&~4095,(at+size+4095)&~4095
        for lo,hi,_ in sorted(u.mem_regions()):
            if hi<begin:continue
            if lo>=end:break
            if begin<lo:u.mem_map(begin,lo-begin)
            begin=max(begin,hi+1)
        if begin<end:u.mem_map(begin,end-begin)

    def put(at,*values):
        u.mem_write(at,struct.pack('<'+'I'*len(values),*values))

    def word(at):
        return int.from_bytes(u.mem_read(at,4),'little')

    for at,size in ((0x1100000,0x1800000),(0x2700000,0x400000),
                    (CONTEXT,0x10000),(FRAMES,0x50000),
                    (0x2c16000,0x8000),(STACK,0x10000)):
        mapped(at,size)

    def actor(cpu,at,size,_):
        args=[cpu.reg_read(r) for r in (R.UC_ARM_REG_R0,R.UC_ARM_REG_R1,
                                       R.UC_ARM_REG_R2,R.UC_ARM_REG_R3)]
        if at==0x485d28:
            holder=args[0]; frame=word(holder)
            selected.append(dict(frame=hex(frame),holder=hex(holder),
                handle=word(frame+0x5adc),save=u.mem_read(frame+0x6710,1)[0],
                timestamp=word(frame+0xb98),counter=word(frame+0x208)))
            events.append(dict(actor='downstream_processing_model',**selected[-1]))
        elif at==0xb106ca:
            assert args[1]==6
            events.append(dict(actor='downstream_stage6_model',holder=hex(args[0]),
                               native_dispatch_flag=args[2],
                               no_ISP_or_writer_execution=True))
        elif at in (0xb4361c,0x59d7dc):
            pass  # Diagnostic sink, no capture result.
        elif at in (0x5e6d8c,0x5e7814):
            assert args[0]==0x10
            events.append(dict(actor='serialized_record_history_lock',entry=hex(at)))
        elif at==0xb4457a:
            message=bytes(cpu.mem_read(args[0],180)).split(b'\0',1)[0]
            raise AssertionError(('native diagnostic',message,args[1:]))
        elif at==0xb1fb5c:
            events.append(dict(actor='AP_notification_transport',
                               payload=bytes(cpu.mem_read(args[0],args[1])).hex()))
        elif at==0x5f5710:
            assert word(CONTEXT)==word(CONTEXT+4)
        else:
            return
        cpu.reg_write(R.UC_ARM_REG_R0,0)
        cpu.reg_write(R.UC_ARM_REG_PC,cpu.reg_read(R.UC_ARM_REG_LR))

    def fault(cpu,kind,address,size,value,_):
        events.append(dict(fault=hex(address),PC=hex(cpu.reg_read(R.UC_ARM_REG_PC))))
        return False

    u.hook_add(UC_HOOK_CODE,actor)
    u.hook_add(UC_HOOK_MEM_INVALID,fault)
    u.cpr_write(15,0,1,0,2,0,False,0xf00000)
    u.reg_write(R.UC_ARM_REG_FPEXC,0x40000000)

    def call(label,at,*args,thumb=True,stop=STOP,budget=500000):
        nonlocal stage
        stage=label
        for r,v in zip((R.UC_ARM_REG_R0,R.UC_ARM_REG_R1,
                        R.UC_ARM_REG_R2,R.UC_ARM_REG_R3),args):
            u.reg_write(r,v)
        u.reg_write(R.UC_ARM_REG_SP,STACK+0x8000)
        u.reg_write(R.UC_ARM_REG_LR,STOP|1)
        u.reg_write(R.UC_ARM_REG_CPSR,0x13)
        n.stops={stop}
        u.emu_start(at|int(thumb),stop,count=budget)
        assert u.reg_read(R.UC_ARM_REG_PC)==stop,hex(u.reg_read(R.UC_ARM_REG_PC))
        return u.reg_read(R.UC_ARM_REG_R0)

    report=dict(scope='SOURCE_INTERFACE_MODEL',point1_codelevel_passed=False,
                point1_native_sensor_passed=False,camera_IO=False,
                pixels_or_original_ISP_or_writer=False,
                models=['completed image Frame/header/timestamp producer',
                        'downstream processing after native dequeue',
                        'scheduler context and object-pool backing',
                        'control already enabled; full S1 enable not modeled'],
                events=events)
    try:
        call('original_BSS_clear',0x60d334,thumb=False,stop=0x60d358,budget=3000000)
        put(0x1b30708,CONTEXT); put(0x1b30d30,TCB)
        put(CONTEXT,TCB+135*88,TCB+135*88)
        put(CONTEXT+12,1)
        put(0x1b29194+53*4,CONTEXT+0x1000)
        put(0x1b29194+54*4,CONTEXT+0x1100)
        put(0x1b29194+107*4,CONTEXT+0x1200)
        put(CONTEXT+0x1208,0x55)
        manifest=json.loads((bundle/'report.private.json').read_text())
        meta=json.loads((bundle/'controller/feature.private.json').read_text())
        u.mem_write(0x2700000,(bundle/'fixed-code.bin').read_bytes())
        for dst,src,size in manifest['initialized_state_copies']:
            u.mem_write(dst,raw[src:src+size])
        state=manifest['state']
        put(state+16,1); put(state+52,1)
        with (bundle/'controller/precapture-control.elf').open('rb') as stream:
            elf=ELFFile(stream)
            symbols={s.name:s['st_value']-meta['ELF_code_origin']+0x2700400
                     for s in elf.get_section_by_name('.symtab').iter_symbols() if s['st_value']}
        for label,address,args in (
            ('original_holder_pool',0xb0995a,()),
            ('original_retention_queue_pool',0xb11cce,()),
            ('original_stage_descriptors',0xb1446a,()),
            ('original_pipeline_pools',0xb10e2c,()),
            ('original_capture_context',0xb0dd8e,()),
            ('original_retention_owner',0xb11a8e,(0x1a3aae0,))):
            call(label,address,*args)
        for i in range(90):
            _,_,size,at=struct.unpack_from('<4I',raw,0xeb12b8-BASE+i*16)
            mapped(at,size)
        call('original_MBF_initialize',0x5ec280,thumb=False)
        call('current_native_configuration',symbols['precapture_native_config_apply'],
             state+80,QUEUE,1,500,thumb=False)
        assert [word(QUEUE+20),word(QUEUE+24)]==[0,500]
        seed=TASK/'isp-mpr-frame-01/frame-allocator-seed'
        info=json.loads((seed/'complete.json').read_text())
        for at,size in REGIONS:
            mapped(at,size); u.mem_write(at,(seed/(hex(at)+'.bin')).read_bytes())
        u.mem_write(0x120614c,bytes.fromhex(info['diagnostic']))
        handles=[info['handle']]
        for i in range(4):
            call('native_DMM_lock',0x5ee6f0,0x6c,thumb=False)
            result=call('native_DMM_allocate',0xc1e45a,0x5056e,0x31,SCRATCH)
            call('native_DMM_unlock',0x5ee8a8,0x6c,thumb=False)
            assert result==0,hex(result)
            handles.append(word(SCRATCH))
        assert len(set(handles))==5
        for i,(ms,handle) in enumerate(zip((0,200,400,900,1000),handles)):
            call('native_holder_get',0xb09858,HOLDER_POOL,SCRATCH)
            holder=u.reg_read(R.UC_ARM_REG_R0)
            frame=FRAMES+i*0x7000
            tick=10000000+ms*2000
            # Explicit completed-image interface model. Offsets/units come
            # from475858/4A1C92, native retention and its history consumers.
            data=bytearray(0x67b8)
            for off,value in ((0,0xe75694),(4,2),(0x208,i),(0x210,1),
                (0xb98,tick),(0xbb4,4),(0x5aa0,PARENT),(0x5adc,handle),
                (0x5c04,0),(0x5c10,0),(0x6078,1),(0x617c,0),
                (0x66e8,2),(0x5ec0,0x200),(0x5ec4,0x1800)):
                struct.pack_into('<I',data,off,value)
            struct.pack_into('<2H',data,0x21c,32,24)
            u.mem_write(frame,bytes(data)); put(holder,frame)
            frames.append(dict(frame=hex(frame),holder=hex(holder),handle=handle,ms=ms))
            if i==4:
                call('original_full_press_history',0x474fac,i,tick)
            # Original record-state snapshot, with only the clock as a model
            # input. In particular pre-S2 Frame66EC is FFFFFFFF, not zero.
            u.reg_write(R.UC_ARM_REG_R4,frame)
            call('native_record_state_snapshot',0x49aa3a,stop=0x7a7488)
            call('native_clock_snapshot_store',0x49aa48,tick,stop=0x49aa88)
            u.reg_write(R.UC_ARM_REG_R6,frame)
            call('native_frame_history_transfer',0x4753b8,stop=0x4753c6)
            call('native_retention_frozen_enqueue',0xb11b34,holder)
            call('native_Task136_receive_dispatch',0x510020,0x1a3aae0,stop=0x510096)
            depths.append(word(QUEUE+12))
        report.update(queue_depths=depths,inputs=frames,outputs=selected,
                      holder_pool_free=word(HOLDER_POOL+8))
        assert depths==[1,2,3,2,0],depths
        assert [s['handle'] for s in selected]==handles
        # At S2=1000ms,400ms is600ms old and must be discarded even
        # though the rolling two-frame floor kept it until the full press.
        assert [s['save'] for s in selected]==[0,0,0,1,1]
        assert [s['frame'] for s in selected]==[f['frame'] for f in frames]
        report.update(point1_codelevel_passed=True,native_retention_metadata_pool_free=word(0x1a444f4+8),
                      native_allocation=True,native_queue_worker=True,
                      supplied_frames_are_explicit_models=True,
                      downstream_processing_is_not_saved_photo=True,
                      original_Frame_factory_not_executed_by_this_check=True)
    except Exception:
        report.update(stage=stage,PC=hex(u.reg_read(R.UC_ARM_REG_PC)),
                      LR=hex(u.reg_read(R.UC_ARM_REG_LR)),error=traceback.format_exc(),
                      queue_depths=depths,inputs=frames,outputs=selected)
        raise
    finally:
        (out/'report.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    return report


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--bundle',type=Path,default=TASK/'fixed-resident-04')
    p.add_argument('--output',type=Path,required=True)
    a=p.parse_args()
    result=check(a.bundle,a.output)
    print(json.dumps({k:v for k,v in result.items() if k!='events'},indent=2))
