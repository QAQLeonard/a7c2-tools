"""Resident ledger against original DMM allocate/add/drop/return instructions.

Resource metadata and task contexts are fixtures, not sensor pixels. Native
capture/save callees at the observation sites are actors; DMM release and
notification below actually execute. No camera or user VM is accessed.
"""
import argparse,json,struct
from pathlib import Path
from unicorn import UC_HOOK_CODE
from unicorn import arm_const as R
from support.backing_config import audit,REGIONS
from support.capture_native import BASE,OWNER,STACK as NATIVE_STACK,STOP as NATIVE_STOP
from verify_fixed_cp_ingress import verify,ROOT,STATE,PACKET,STACK,STOP


def check(bundle,stock,config,out):
    allocated={}
    def retain(n,handle):
        allocated['handle']=handle
        allocated['regions']=[(at,bytes(n.u.mem_read(at,size)))for at,size in REGIONS]
        allocated['diagnostic']=bytes(n.u.mem_read(0x120614c,2))
        return dict(original_allocated_handle=handle,original_kind=0x5056e)
    allocation=audit(stock.read_bytes(),config.read_bytes(),allocation_probe=retain)
    def scenario(u,call,wire,snapshot,put,word,report,meta,io):
        def map_write(at,data):
            for page in range(at&~4095,(at+len(data)+4095)&~4095,4096):
                if not any(a<=page<=b for a,b,_ in u.mem_regions()):u.mem_map(page,4096)
            u.mem_write(at,data)
        for at,data in allocated['regions']:map_write(at,data)
        u.mem_write(0x120614c,allocated['diagnostic'])
        # Original allocator output, not a manufactured handle or RAW region.
        handle=allocated['handle'];node=0x22a4760+64*(handle&1023)
        assert word(node)==0x5056e and bytes(u.mem_read(node+8,2))==b'\1\0'
        context,lock=0x31000000,0x31001000
        for at,size in ((context,0x3000),(0x1b30000,8192),(0x1b29000,4096)):
            map_write(at,bytes(size))
        put(0x1b30708,context);put(0x1b29194+107*4,lock);put(lock+8,0x55)
        metadata_lock=lock+0x100
        put(0x1b29194+53*4,metadata_lock);put(metadata_lock+8,0x56)
        assert wire((0x41720005,7,0,0))==1
        assert wire((0x41720005,8,1,500))==1
        # Explicit active-session input for this isolated reference test.
        # It is NOT a claim that the sensor start/enable transition completed.
        put(STATE+16,1);put(STATE+16+36,1)
        frame,holder=PACKET+0x1000,PACKET+0x800
        u.mem_write(frame,bytes(0x6800));put(holder,frame)
        for off,v in ((0x5adc,handle),(0x208,100),(0x66e8,2),(0x6710,1),(0x6714,201)):
            put(frame+off,v)
        boundary=[];notifier=[];counter=[];metadata_calls=[]
        def observe(cpu,at,size,unused):
            if at in (0x5ee450,0x5ee8a8) and cpu.reg_read(R.UC_ARM_REG_R0)==0x36:
                metadata_calls.append(at)
            if at in(0x479fc8,0x485d28):
                assert word(metadata_lock)==0
                boundary.append((at,[cpu.reg_read(r)for r in(R.UC_ARM_REG_R0,R.UC_ARM_REG_R1)]))
                cpu.reg_write(R.UC_ARM_REG_R0,0);cpu.reg_write(R.UC_ARM_REG_PC,cpu.reg_read(R.UC_ARM_REG_LR))
            elif at==0xc1f46c:
                assert word(metadata_lock)==0
                notifier.append(dict(metadata_free=word(0x22b4730),state=int.from_bytes(cpu.mem_read(node+12,2),'little')))
            elif at==BASE+0x4fdb44:
                counter.append(cpu.reg_read(R.UC_ARM_REG_R0)|(cpu.reg_read(R.UC_ARM_REG_R1)<<32))
        u.hook_add(UC_HOOK_CODE,observe)
        assert call(0xb11b79,0x1a45c70,holder)==0
        assert call(0x47a5c7,holder,stop=0x47a5ca)==0
        assert boundary==[(0x479fc8,[0x1a45c70,holder]),(0x485d28,[holder,holder])]
        from elftools.elf.elffile import ELFFile
        with (bundle/'controller/precapture-control.elf').open('rb')as f:
            e=ELFFile(f);syms={s.name:s['st_value']-meta['ELF_code_origin']+report['code_base']for s in e.get_section_by_name('.symtab').iter_symbols()if s['st_value']}
        trace=call(syms['precapture_feature_lifetime'])
        assert word(trace+16)==1 and word(trace+12)==0
        assert word(trace+32+24)>>16==2 # native saved/discard classifier recorded SAVE.
        # Native add-owner and two drops execute; first cannot be terminal.
        assert call(0xc1e779,0x5056e,handle)==0
        assert bytes(u.mem_read(node+8,2))==b'\2\0'
        u.reg_write(R.UC_ARM_REG_CPSR,0x13) # Explicit task-mode fixture before original lock acquisition.
        assert call(0x5ee6f0,0x6c)==0
        assert call(0xc1ebd7,handle)==0
        assert call(0x5ee8a8,0x6c)==0
        assert bytes(u.mem_read(node+8,2))==b'\1\0'
        assert word(trace+32+32)==2 and not notifier
        assert word(0x22b4730)==1022 and word(context+16)==word(lock)==0
        assert call(0x5ee6f0,0x6c)==0
        assert call(0xc1ebd7,handle)==0
        assert call(0x5ee8a8,0x6c)==0
        assert word(0x22b4730)==1023 and bytes(u.mem_read(node+8,2))==bytes(2)
        assert int.from_bytes(u.mem_read(node+12,2),'little')==0
        assert word(trace+32+32)==3 and word(trace+12)==0
        assert notifier==[dict(metadata_free=1023,state=0)]
        assert word(context+16)==word(lock)==0 and not u.reg_read(R.UC_ARM_REG_CPSR)&0x80
        # Reconfigure preserves the completed row, rather than resetting proof.
        before=bytes(u.mem_read(trace,608));put(STATE+16,0)
        assert wire((0x41720005,9,1,250))==1
        assert bytes(u.mem_read(trace,608))==before
        assert wire((0x41720005,10,0x32544c51,7,0xffffffff))==1
        summary=struct.unpack('<18I',io['replies'][-1][1])
        assert summary[5:7]==(1,0) and summary[8:14]==(1,0,0xffffffff,1,0x32534c43,0)
        serial=word(trace+32)
        assert wire((0x41720005,11,0x32544c41,7,serial))==1
        ack=struct.unpack('<18I',io['replies'][-1][1])
        assert ack[5:7]==(0,0) and ack[8]==serial and ack[9]==handle and ack[17]==3
        assert word(trace+16)==0 and word(0x22b4730)==1023
        assert metadata_calls and metadata_calls==[0x5ee450,0x5ee8a8]*(len(metadata_calls)//2)
        assert word(metadata_lock)==word(trace+8)==0
        assert counter and all(b>=a for a,b in zip(counter,counter[1:]))
        return dict(camera_IO=False,installed=False,complete_precapture=False,
            original_allocation=allocation,actual_resident_capture_and_save_windows=True,
            native_capture_and_save_callees_are_actors=True,
            explicit_active_session_fixture=True,native_DMM_add_owner_and_both_drops_executed=True,
            first_drop_remains_nonterminal=True,original_final_free_and_notifier_returned=True,
            actual_generic_timer_instructions_executed=True,counter_samples=counter,CPU_model='Cortex-A15 timer-capable fixture',
            native_owner_and_lock_returned=True,terminal_row_preserved_across_configuration=True,
            actual_summary_and_terminal_ACK_execute=True,ACK_does_not_free_RAW_again=True,
            original_metadata_free=1023,actual_sensor_pixels_card_save_and_AP_release_not_executed=True)
    result=verify(bundle,out,scenario=scenario,cpu_model=R.UC_CPU_ARM_CORTEX_A15)
    (out/'report.json').write_text(json.dumps(result,indent=2)+'\n');return result


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in('bundle','stock-cp','config','output'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();r=check(a.bundle,a.stock_cp,a.config,a.output)
    print(json.dumps({k:v for k,v in r.items()if k!='original_allocation'},indent=2))
