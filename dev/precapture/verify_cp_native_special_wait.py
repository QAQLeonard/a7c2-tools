"""Compare special wait body with A1 native body and native flag queries.

Both kernel ref_flg implementations execute on explicit empty-waiter kernel
fixtures. Capture mask service, delay and bottom device-state queries are
actors. This is not IRQ/scheduler delivery or physical capture validation.
"""
import argparse,itertools,json,struct
from pathlib import Path
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_HOOK_CODE
from unicorn import arm_const as R
from support.elf import image_loader,STACK,STOP

FRAME,PARENT,CONTEXT,FLAG=0x38000000,0x39000000,0x37000000,0x37001000

def verify(component,cp,donor,out):
    out.mkdir(exist_ok=False)
    generated,symbols=image_loader(component,'arm',('pc_timeshift_special_wait',));models=[]
    def put(cpu,at,value):cpu.mem_write(at,struct.pack('<I',value))
    def word(cpu,at):return struct.unpack('<I',cpu.mem_read(at,4))[0]
    for a1,path,cpu in ((False,cp,generated),(True,donor,Uc(UC_ARCH_ARM,UC_MODE_THUMB))):
        raw=path.read_bytes();cpu.mem_map(0x108000,(len(raw)+4095)&~4095);cpu.mem_write(0x108000,raw)
        s=dict(a1=a1,mode=0x228 if a1 else 0x210,subtype=0x5da0 if a1 else 0x5c08,
            parent=0x5c28 if a1 else 0x5aa0,snapshot=0x21 if a1 else 0x1d,
            check=0xb75cb2 if a1 else 0xae2742,delay=0x645df0 if a1 else 0x5f4144,
            query=0x63c69c if a1 else 0x5ea9f0,
            contexts=0x1a1a2a8 if a1 else 0x1b30708,
            count=0xf73a70 if a1 else 0xeb573c,
            objects=0x1a1ada4 if a1 else 0x1b311a4,
            mutex=0x1a6f850 if a1 else 0x1b859dc,
            driver_guard=0x121d4a0 if a1 else 0x1107178,
            ready=0xb2d506 if a1 else 0xa91b8e,
            device=0xb29910 if a1 else 0xa8dfe8,
            events=[],checks=0,sleeps=0,queries=0,ready_value=0,device_value=0,
            flag_value=0,masks=())
        for at,n in ((FRAME,0x7000),(PARENT,4096),(CONTEXT,0x2000),
            (STACK,0x4000),(STOP,4096),(s['contexts']&~4095,4096),
            (s['objects']&~4095,4096),(s['mutex']&~4095,4096),(s['driver_guard']&~4095,4096)):
            for page in range(at,at+n,4096):
                if not any(lo<=page<=hi for lo,hi,_ in cpu.mem_regions()):cpu.mem_map(page,4096)
        assert word(cpu,s['count'])>=0x38,'Native flag count must cover group38'
        put(cpu,s['contexts'],CONTEXT);put(cpu,CONTEXT+0x40,0)
        put(cpu,s['objects']+4*(0x38-1),FLAG)
        put(cpu,FLAG,FLAG);put(cpu,FLAG+4,FLAG);put(cpu,s['mutex'],0)
        put(cpu,s['driver_guard'],1)
        def actor(cpu,at,size,s):
            if s['a1'] and at==0xbabde6:cpu.emu_stop();return
            a=cpu.reg_read(R.UC_ARM_REG_R0)
            if at==s['query']:
                assert a==0x38
                s['queries']+=1;s['events'].append(('query',s['flag_value']))
                put(cpu,FLAG+0xc,s['flag_value'])
                return # Execute the complete original ARM kernel query.
            if at==s['check']:
                assert a==0x400000
                value=s['masks'][s['checks']];s['checks']+=1
                s['events'].append(('mask',value))
            elif at==s['delay']:
                assert a==1
                s['sleeps']+=1;s['events'].append(('sleep',a));value=0
            elif at==s['ready']:
                value=s['ready_value'];s['events'].append(('ready',value))
            elif at==s['device']:
                value=s['device_value'];s['events'].append(('device',value))
            else:return
            cpu.reg_write(R.UC_ARM_REG_R0,value);cpu.reg_write(R.UC_ARM_REG_PC,cpu.reg_read(R.UC_ARM_REG_LR))
        cpu.hook_add(UC_HOOK_CODE,actor,user_data=s);models.append((cpu,s))
    cases=queries=0
    masks=((0,),(2,),(1,0),(1,2,0),(1,1,0))
    for mode,subtype,present,snapshot,ready,device,flags,mask in itertools.product(
            (0,1,2,3),(0,1),(0,1),(0,1),(0,1,2),(0,1),(0,0x4000,0x10000,0x14000),masks):
        results=[]
        for cpu,s in models:
            cpu.mem_write(FRAME,bytes(0x7000));cpu.mem_write(PARENT,bytes(4096))
            put(cpu,FRAME+s['mode'],mode);put(cpu,FRAME+s['subtype'],subtype)
            put(cpu,FRAME+s['parent'],PARENT if present else 0)
            cpu.mem_write(PARENT+s['snapshot'],bytes([snapshot]))
            s.update(events=[],checks=0,sleeps=0,queries=0,ready_value=ready,
                device_value=device,flag_value=flags,masks=mask)
            cpu.reg_write(R.UC_ARM_REG_CPSR,0x13)
            cpu.reg_write(R.UC_ARM_REG_SP,STACK+0x3000);cpu.reg_write(R.UC_ARM_REG_LR,STOP|1)
            if s['a1']:
                cpu.reg_write(R.UC_ARM_REG_R4,FRAME);entry=0xbabd73
            else:cpu.reg_write(R.UC_ARM_REG_R0,FRAME);entry=symbols['pc_timeshift_special_wait']
            cpu.emu_start(entry,STOP,count=20000)
            assert cpu.reg_read(R.UC_ARM_REG_PC)==(0xbabde6 if s['a1'] else STOP)
            assert cpu.reg_read(R.UC_ARM_REG_SP)==STACK+0x3000
            assert word(cpu,s['mutex'])==0
            assert word(cpu,FRAME+s['mode'])==mode and word(cpu,FRAME+s['subtype'])==subtype
            assert word(cpu,FRAME+s['parent'])==(PARENT if present else 0)
            results.append(s['events']);queries+=s['queries']
        assert results[0]==results[1],(mode,subtype,present,snapshot,ready,device,flags,mask,results)
        cases+=1
    result=dict(camera_IO=False,native_wait_body_cases=cases,original_kernel_flag_queries=queries,
        C2_and_A1_original_ref_flg_execute_on_empty_waiter_kernel_fixtures=True,
        bound_C2_parent_snapshot_byte_1D_not_donor_21=True,
        original_state_getter_trampolines_and_driver_guards_executed=True,
        exact_initial_mask1_and_later_nonzero_behavior_preserved=True,
        no_forced_event_timeout_mode_or_auxiliary_override=True,
        capture_mask_delay_and_bottom_device_queries_are_actors=True,
        phase_annotation_and_donor_diagnostics_outside_this_body=True,
        special_descriptor_and_physical_capture_not_yet_validated=True)
    (out/'report.private.json').write_text(json.dumps(result,indent=2));return result

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('component','cp','donor','output'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();print(json.dumps(verify(a.component,a.cp,a.donor,a.output),indent=2))
