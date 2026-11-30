"""Execute the actual diagnostic controller; queue/button words are fixtures.
No capture, card I/O, native send completion or physical power loss is modeled.
"""
import argparse,json,struct,re
from pathlib import Path
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_ARM,UC_PROT_READ,UC_PROT_EXEC,UC_HOOK_CODE
from unicorn import arm_const as R
from elftools.elf.elffile import ELFFile
from verify_cp_native_hook_pipeline import layout
from support.flight_receipt import EVENTS

def verify(module,out,cp,incident=None):
    out.mkdir(exist_ok=False)
    meta=json.loads((module/'feature.private.json').read_text())
    assert meta['flight_recorder'];capacity=meta['flight_capacity']
    payload=(module/meta['code_file']).read_bytes();cases=[]
    _,fields=layout(module/'precapture-control.elf','precapture_feature')
    with (module/'precapture-control.elf').open('rb') as stream:
        elf=ELFFile(stream)
        record=next(x for x in elf.get_section_by_name('.symtab').iter_symbols() if x.name=='precapture_flight_record')
        meta['exports']['fixture_record']=record['st_value']-meta['ELF_code_origin']
        for name in ('precapture_flight_attach_frames','precapture_flight_detach_frames'):
            symbol=next(x for x in elf.get_section_by_name('.symtab').iter_symbols() if x.name==name)
            meta['exports'][name]=symbol['st_value']-meta['ELF_code_origin']
    header=(module/'frame_watch_profile.h').read_text()
    table=[int(x.rstrip('u'),16) for x in re.search(r'stage_table\[\]=\{([^}]+)',header)[1].split(',')]
    for base in (0x36000000,0x37000000):
        state,request,output,stack,stop=0x33000000,0x33010000,0x33010100,0x34000000,0x35000000
        u=Uc(UC_ARCH_ARM,UC_MODE_ARM);pages=(len(payload)+4095)&~4095
        for at,size in ((base,pages),(state,0x20000),(stack,4096),(stop,4096),(0x1a45000,4096),(0x1a52000,4096)):u.mem_map(at,size)
        u.mem_map(0x171f000,0x2000)
        u.mem_map(0xbec000,4096);u.mem_write(0xbec000,cp.read_bytes()[0xbec000-0x108000:0xbec000-0x108000+4096])
        for native_page in (0x473000,0xc1e000):
            u.mem_map(native_page,4096);u.mem_write(native_page,cp.read_bytes()[native_page-0x108000:native_page-0x108000+4096])
        u.mem_map(0x22a4000,0x11000);u.mem_write(0x22a4764,b'\xff'*4)
        code=bytearray(payload);struct.pack_into('<I',code,meta['state_binding']['offset'],state)
        u.mem_write(base,bytes(code));u.mem_protect(base,pages,UC_PROT_READ|UC_PROT_EXEC)
        def put(at,v):u.mem_write(at,struct.pack('<I',v))
        def call(name,*args):
            for reg,value in zip((R.UC_ARM_REG_R0,R.UC_ARM_REG_R1,R.UC_ARM_REG_R2,R.UC_ARM_REG_R3),args):u.reg_write(reg,value)
            u.reg_write(R.UC_ARM_REG_SP,stack+0x800);u.reg_write(R.UC_ARM_REG_LR,stop)
            for index,value in enumerate(args[4:]):put(stack+0x800+index*4,value)
            u.emu_start(base+meta['exports'][name],stop,count=100000)
            assert u.reg_read(R.UC_ARM_REG_PC)==stop
            return u.reg_read(R.UC_ARM_REG_R0)
        def rpc(op,arg=0):
            u.mem_write(request,struct.pack('<8I',0,0,0,36,1,2,op,arg))
            u.mem_write(output,b'\xa5'*64)
            status=call('cp_precapture_request',state,request,output)
            return status,struct.unpack('<16I',u.mem_read(output,64))
        assert call('cp_precapture_initialize',state)==0
        before=bytes(u.mem_read(state,96))
        put(0x1a52c14+0x24,2);put(0x1a45c70+12,3);put(0x1a45c70+24,100)
        assert rpc(8,1)[0]==0xfffffff5
        if incident:
            event_ids={name:key for key,name in EVENTS.items()}
            for event in json.loads(incident.read_text())['CP_events']:
                call('fixture_record',event_ids[event['event']],*event['arguments'])
        for i in range(1000):call('cp_precapture_reference',0x100+i,1,0)
        assert rpc(9)[1][6]==0 and rpc(8,1)[0]==0xfffffff5
        # Arming is an explicit model input here; the composed native hook
        # test separately reaches actual accepted-enable -> arm -> OS post.
        put(state+fields['flight_armed'],1)
        for i in range(capacity+5):assert call('cp_precapture_reference',0x100+i,1,0)==0x100+i
        assert rpc(9)[1][6:9]==(capacity+5,capacity,4)
        for ticket in range(1,capacity+1):
            status,row=rpc(8,ticket)
            assert status==0 and row[6:16]==(ticket,9,0xff+ticket,1,0,0xff+ticket,2,3,100,0)
        assert rpc(8,capacity+1)[0]==0xffffffea
        assert bytes(u.mem_read(state,96))==before
        # Separate zero-state fixture: actual native CAP accessor and length
        # instructions, ordinary1 and pre-capture13 messages both observed.
        u.mem_write(state,bytes(meta['state_bytes']));assert call('cp_precapture_initialize',state)==0
        put(state+fields['flight_armed'],1)
        for i in range(1000):
            message=state+0x12000
            u.mem_write(message-12,struct.pack('<7I',0x90030001,16,0,0x403d0005,123,0x8000,0xa5a5a501))
            assert call('cp_precapture_release_native',message)==0x90030001
        assert rpc(9)[1][6]==1
        u.mem_write(state,bytes(meta['state_bytes']));assert call('cp_precapture_initialize',state)==0
        put(state+fields['flight_armed'],1)
        for ticket,(command,subtype) in enumerate(((0x4038,1),(0x4038,13),(0x4039,13),(0x403d,4)),1):
            message=state+0x12000
            value=subtype if command==0x403d else 0xa5a5a500|subtype
            u.mem_write(message-12,struct.pack('<7I',0x90030001,16,0,(command<<16)|5,123,value,0xa5a5a501))
            assert call('cp_precapture_release_native',message)==0x90030001
            status,row=rpc(8,ticket)
            assert status==0 and row[6:12]==(ticket,12,command,subtype,int(command==0x403d),0x90030001)
        u.mem_write(state,bytes(meta['state_bytes']));assert call('cp_precapture_initialize',state)==0
        put(state+fields['flight_armed'],1)
        for i in range(1000):call('fixture_record',8,0,0,0,1)
        assert rpc(9)[1][6]==1
        put(0x1a45c70+12,4);call('fixture_record',8,0,0,0,1)
        assert rpc(9)[1][6]==2 and rpc(8,2)[1][13]==4
        # Parameter sampling starts on the actual native request13 receipt,
        # never on enable or an ordinary request. Only changed samples log.
        u.mem_write(state,bytes(meta['state_bytes']));assert call('cp_precapture_initialize',state)==0
        put(state+fields['flight_armed'],1)
        cache=0x171f4d8
        put(cache,777);put(cache+4,2);put(cache+16,0x1234);put(cache+0x160,9)
        u.mem_write(cache+0xd9c,b'\x0d');u.mem_write(cache+0xd97,b'\x00')
        assert rpc(9)[1][6]==0
        message=state+0x12000
        def receive(subtype):
            u.mem_write(message-12,struct.pack('<7I',0x90030001,16,0,0x40380005,123,subtype,0))
            assert call('cp_precapture_release_native',message)==0x90030001
        receive(1);assert rpc(9)[1][6]==1
        receive(13);assert rpc(9)[1][6]==3
        assert rpc(8,3)[1][7:12]==(14,0x1234,9,0x2000d,777)
        for i in range(100):assert rpc(9)[1][6]==3
        u.mem_write(cache+0xd97,b'\x01');assert rpc(9)[1][6]==4
        assert rpc(8,4)[1][10]==0x2010d
        # All original descriptor words qualified once, callbacks forwarded
        # exactly once with all four arguments/result. The original fixture
        # unmaps Frame before returning to catch any after-release read.
        u.mem_map(0x1a4f000,0x2000)
        raw_header=(module/'raw_watch_profile.h').read_text()
        raw_table=[int(x.rstrip('u'),16) for x in re.search(r'raw_stage_table\[\]=\{([^}]+)',raw_header)[1].split(',')]
        raw_address=int(re.search(r'PC_RAW_STAGE_TABLE (0x[0-9a-f]+)',raw_header)[1],16)
        u.mem_write(raw_address,struct.pack('<40I',*raw_table))
        u.mem_map(0x1a8c000,4096);u.mem_map(0xe75000,4096)
        methods=[int(x.rstrip('u'),16) for x in re.search(r'frame_methods\[\]=\{([^}]+)',header)[1].split(',')]
        u.mem_write(0xe75694,struct.pack('<4I',*methods))
        put(0x1a8c558,0x22a4760);put(0x1a8c554,state+0x14000);put(state+0x14000+20,0xc1e20b)
        table_address=0x1a4fe38
        table_raw=struct.pack('<50I',*table);u.mem_write(table_address,table_raw)
        put(table_address,table[0]^1)
        assert call('precapture_flight_attach_frames')==0xffffff8c
        assert bytes(u.mem_read(table_address+4,196))==table_raw[4:]
        u.mem_write(table_address,table_raw)
        assert call('precapture_flight_attach_frames')==0
        wrappers=[struct.unpack('<I',u.mem_read(table_address+20*i+8,4))[0] for i in range(10)]
        assert call('precapture_flight_attach_frames')==0xfffffff0
        frame=0x38000000;holder=state+0x13000;forwarded=[];release_frame=False
        original_addresses={table[5*i+2]&~1 for i in range(10)}
        for page in {a&~4095 for a in original_addresses}:u.mem_map(page,4096)
        def original(cpu,at,size,_):
            if at not in original_addresses:return
            forwarded.append((at,tuple(cpu.reg_read(reg) for reg in (R.UC_ARM_REG_R0,R.UC_ARM_REG_R1,R.UC_ARM_REG_R2,R.UC_ARM_REG_R3))))
            if release_frame:cpu.mem_unmap(frame,0x7000)
            cpu.reg_write(R.UC_ARM_REG_R0,0x87654321)
            cpu.reg_write(R.UC_ARM_REG_PC,cpu.reg_read(R.UC_ARM_REG_LR))
        hook=u.hook_add(UC_HOOK_CODE,original)
        def stage(index,frame_value):
            put(holder,frame_value);u.mem_write(holder+39,b'\x07')
            meta['exports']['fixture_stage']=wrappers[index]-base
            n=len(forwarded)
            assert call('fixture_stage',holder,22,33,44)==0x87654321
            assert forwarded[n:]==[(table[5*index+2]&~1,(holder,22,33,44))]
        # Null/unrecognized frames only read their known pointer prefix.
        stage(0,0)
        u.mem_map(frame,0x7000);put(frame,0x1234);stage(1,frame)
        put(frame,0xe75694);put(frame+0x208,91)
        for offset,value in ((0x66e8,2),(0xbb4,3),(0x5c10,0),(0x617c,0),(0x54,1),(0x98,2)):put(frame+offset,value)
        first=rpc(9)[1][6]
        for index in range(10):stage(index,frame)
        assert rpc(9)[1][6]==first+20
        assert rpc(8,first+20)[1][7:12]==(16,2,3,0,0)
        assert rpc(9)[1][9:16]==(frame,2,3,0,0,1,2)
        stage(9,frame);assert rpc(9)[1][6]==first+20
        put(frame+0x66e8,0);stage(9,frame)
        assert rpc(9)[1][9:16]==(frame,0,3,0,0,1,2)
        assert rpc(8,first+22)[1][7:12]==(16,0,3,0,0)
        # Earlier non-class4 identities cannot occupy the reserved candidate.
        put(frame+0x208,92);stage(9,frame);second=rpc(9)[1][6]
        put(frame+0x208,93);stage(9,frame);assert rpc(9)[1][6]==second
        put(frame+0xbb4,4);put(frame+0x66e8,2);put(frame+0x54,3);put(frame+0x98,0x12345678)
        stage(9,frame)
        assert rpc(9)[1][9:16]==(frame,2,4,0,0,3,0x12345678)
        assert rpc(9)[1][7]==capacity|((1<<3|1<<4)<<16)
        assert rpc(9)[1][6]==second+2
        release_frame=True;stage(8,frame);release_frame=False
        assert call('precapture_flight_detach_frames')==0
        assert bytes(u.mem_read(table_address,200))==table_raw
        u.hook_del(hook)
        cases.append(dict(RX_base=base,first_prefix_immutable=True,event_capacity=capacity,full_does_not_change_reference_result=True,
            absent_event_not_fabricated=True,runtime_control_unchanged=True,
            actual_native_CAP_origin_accessor_preserved=True,ordinary_and_precapture_requests_distinguished=True,
            pre_enable_noise_ignored=True,incident_replayed_before_arm=bool(incident),
            repeated_cancels_and_duplicate_arbitration_do_not_fill_log=True,
            native_byte_fields_do_not_include_uninitialized_padding=True,
            parameter_samples_only_after_actual_request13=True,parameter_changes_and_nonzero_context_preserved=True,
            phase5_all10_forwarded_once=True,first_Frame_and_first_native_class4_independent=True,
            no_Frame_reads_after_original_release=True,descriptor_table_restored_exactly=True))
    result=dict(camera_IO=False,compiled_diagnostic_controller_executed=True,queue_and_buttons_are_fixture_words=True,
        capture_or_power_loss_verified=False,cases=cases)
    (out/'report.private.json').write_text(json.dumps(result,indent=2));return result

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('module','output','cp'):p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--incident',type=Path)
    a=p.parse_args();print(json.dumps(verify(a.module,a.output,a.cp,a.incident),indent=2))
