"""Execute the controller payload at independent RX addresses; no camera I/O."""
import argparse,json,struct,re
from pathlib import Path
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_HOOK_MEM_INVALID,UC_PROT_READ,UC_PROT_EXEC
from unicorn import arm_const as R

STATE,PACKET,REQUEST,OUTPUT,STACK,STOP=0x33000000,0x33010000,0x33011000,0x33011100,0x34000000,0x35000000

def verify(module,cp,out):
    out.mkdir(exist_ok=False);meta=json.loads((module/'feature.private.json').read_text())
    payload=(module/meta['code_file']).read_bytes();native=cp.read_bytes();cases=[]
    for code_base in (0x36000000,0x37000000):
        u=Uc(UC_ARCH_ARM,UC_MODE_ARM)
        if meta.get('flight_recorder'):
            u.mem_map(0x1a45000,4096);u.mem_map(0x1a4f000,0x2000)
            header=(module/'frame_watch_profile.h').read_text()
            table=[int(x.rstrip('u'),16) for x in re.search(r'stage_table\[\]=\{([^}]+)',header)[1].split(',')]
            u.mem_write(0x1a4fe38,struct.pack('<50I',*table))
            raw_header=(module/'raw_watch_profile.h').read_text()
            raw_table=[int(x.rstrip('u'),16) for x in re.search(r'raw_stage_table\[\]=\{([^}]+)',raw_header)[1].split(',')]
            raw_address=int(re.search(r'PC_RAW_STAGE_TABLE (0x[0-9a-f]+)',raw_header)[1],16)
            u.mem_write(raw_address,struct.pack('<40I',*raw_table))
        pages=(len(payload)+4095)&~4095
        u.mem_map(code_base,pages);u.mem_map(STATE,0x12000);u.mem_map(STACK,0x10000);u.mem_map(STOP,4096)
        u.mem_map(0xbec000,4096);u.mem_write(0xbec000,native[0xbec000-0x108000:0xbed000-0x108000])
        u.mem_map(0xb37000,4096)
        for address in (0x4b3000,0xb11000,0xb1f000,0xb20000,0x4b5000,0xe77000,0xe75000,0x473000,0xc1e000):
            u.mem_map(address,4096);u.mem_write(address,native[address-0x108000:address-0x108000+4096])
        if meta.get('flight_recorder'):
            u.mem_map(0x1a8c000,4096)
            # Explicit original service-node/pool inputs used by the same
            # frame-attachment fixture as the complete bulk-flight verifier.
            u.mem_write(0x1a8c558,struct.pack('<I',0x22a4760))
            u.mem_write(0x1a8c554,struct.pack('<I',STATE+0x11800))
            u.mem_write(STATE+0x11800+20,struct.pack('<II',0xc1e20b,0))
        u.mem_map(0x1a52000,4096)
        for address,size in ((0x165a000,4096),(0x1733000,4096),(0x1a53000,4096),
                (0x171f000,8192),(0x1a3a000,4096),(0x1ac5000,4096)):
            u.mem_map(address,size)
        u.mem_map(0x1209000,4096);u.mem_write(0x1209fa0,b'\xa5'*96)
        code=bytearray(payload);struct.pack_into('<I',code,meta['state_binding']['offset'],STATE)
        u.mem_write(code_base,bytes(code));u.mem_protect(code_base,pages,UC_PROT_READ|UC_PROT_EXEC)
        entered=[]
        def native_boundary(cpu,at,size,unused):
            if at in (0xb370fa,0xb1ffba,0xb2015c,0x4b57b0):
                entered.append(at);cpu.emu_stop()
            elif not(code_base<=at<code_base+pages or 0xbec28e<=at<0xbec2a0 or 0x4b3e50<=at<0x4b3e90 or at==STOP):
                raise AssertionError('Unexpected native call '+hex(at))
        def forbidden_old_runtime(cpu,access,at,size,value,unused):
            raise AssertionError('Controller accessed retired fixed state '+hex(at))
        u.hook_add(UC_HOOK_CODE,native_boundary)
        def invalid(cpu,access,address,size,value,unused):
            fault=dict(RX_base=hex(code_base),PC=hex(cpu.reg_read(R.UC_ARM_REG_PC)),LR=hex(cpu.reg_read(R.UC_ARM_REG_LR)),address=hex(address),bytes=size)
            (out/'fault.private.json').write_text(json.dumps(fault,indent=2));print(fault);return False
        u.hook_add(UC_HOOK_MEM_INVALID,invalid)
        u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,forbidden_old_runtime,begin=0x1209fa0,end=0x1209fff)
        def call(name,*args,boundary=False):
            entered.clear()
            for reg,value in zip((R.UC_ARM_REG_R0,R.UC_ARM_REG_R1,R.UC_ARM_REG_R2,R.UC_ARM_REG_R3),args):u.reg_write(reg,value)
            u.reg_write(R.UC_ARM_REG_SP,STACK+0x8000);u.reg_write(R.UC_ARM_REG_LR,STOP)
            u.emu_start(code_base+meta['exports'][name],STOP,count=100000)
            assert u.reg_read(R.UC_ARM_REG_PC)==((0xb370fa if boundary is True else boundary) if boundary else STOP)
            value=u.reg_read(R.UC_ARM_REG_R0)
            return value if value<0x80000000 else value-(1<<32)
        def request(op,arg=0):
            u.mem_write(REQUEST,struct.pack('<8I',0,0,0,36,1,2,op,arg));u.mem_write(OUTPUT,bytes(64))
            status=call('cp_precapture_request',STATE,REQUEST,OUTPUT)
            return status,struct.unpack('<16I',u.mem_read(OUTPUT,64))
        assert call('cp_precapture_initialize',STATE+16)==-116
        assert call('cp_precapture_initialize',STATE)==0
        status,summary=request(0);assert status==0 and summary[6:16]==(1,0,1,500,0,0,0,0,0,0)
        assert request(1,(250<<8)|2)[0]==0
        assert request(0)[1][8:10]==(2,250)
        before=bytes(u.mem_read(STATE,96));assert request(1,(1001<<8)|1)[0]==-22
        assert bytes(u.mem_read(STATE,96))==before
        # Original IPC length accessor executes; no OS send/reply is supplied.
        packet=struct.pack('<3I',0x41730005,91,1)
        u.mem_write(PACKET-8,struct.pack('<I',12)+bytes(4)+packet)
        if 'cp_precapture_frame' in meta['exports']:
            assert call('cp_precapture_queue',0x1a52b38,PACKET)==-95
        else:
            assert call('cp_precapture_queue',0x1a52b38,PACKET)==0
            assert request(6,1)[0]==-95
        assert bytes(u.mem_read(STATE,96))==before
        status,exports=request(2);assert status==0
        for index,name in enumerate(('queue','replay','button','frame','reference')):
            if name=='frame' and 'cp_precapture_frame' not in meta['exports']:assert exports[6+index]==0
            else:assert exports[6+index]==code_base+meta['exports']['cp_precapture_'+name]
        assert exports[12]==STATE and exports[14:16]==(0,127)
        u.mem_write(STATE+28,struct.pack('<I',1))
        assert request(1,(500<<8)|1)[0]==-16
        u.mem_write(STATE+28,bytes(4))
        assert call('cp_precapture_reference',0x1234,1,1)==0x1234
        if 'cp_precapture_frame' in meta['exports']:
            call('cp_precapture_frame',0,1,0,boundary=True)
            assert entered==[0xb370fa]
        def put(address,value):u.mem_write(address,struct.pack('<I',value))
        def word(address):return struct.unpack('<I',u.mem_read(address,4))[0]
        put(0x1a52b3c,0x1a52bd0);put(0x1a52b40,0x1a52b44)
        put(0x1a52bd0,0xe77a94);put(0x1a52b44,0xe77ba0);put(0x1a52c14,0xe77b40)
        root=0x1a52b38
        for offset,value in ((4,root+0xac),(8,root+0xdc),(12,root+0x108),(16,root+0x34)):put(root+0x98+offset,value)
        for offset,value in ((4,root+0x398),(8,root+0x34),(12,root+0x108),(28,root+0xac)):put(root+0xdc+offset,value)
        put(root+0x108,0xe77f08)
        assert request(3,1)[0]==0 and request(0)[1][15]==7
        proxy=word(0x1a52b3c);vtable=word(0x1a52c14)
        assert proxy!=0x1a52bd0 and vtable!=0xe77b40
        assert bytes(u.mem_read(vtable-8,8))==native[0xe77b38-0x108000:0xe77b40-0x108000]
        for slot in range(13):
            if slot not in (5,7):assert word(vtable+4*slot)==word(0xe77b40+4*slot)
        meta['exports']['saved_s1']=word(word(proxy))-code_base
        meta['exports']['saved_replay5']=word(vtable+20)-code_base
        u.mem_write(PACKET-8,struct.pack('<I',12)+bytes(4)+struct.pack('<3I',0,0x102,0))
        call('saved_s1',proxy,PACKET+4,boundary=0xb1ffba)
        assert u.reg_read(R.UC_ARM_REG_R0)==0x1a52bd0 and u.reg_read(R.UC_ARM_REG_R1)==PACKET+4
        u.mem_write(PACKET,struct.pack('<7I',0x102,0,0,0,0,0,0))
        call('saved_replay5',0x1a52c14,PACKET,boundary=0xb2015c)
        u.mem_write(PACKET,struct.pack('<7I',0x8240,0,0,0,0,0,0))
        assert call('saved_replay5',0x1a52c14,PACKET)==-22
        assert request(3,0)[0]==0 and request(0)[1][15]==0
        assert word(0x1a52b3c)==0x1a52bd0 and word(0x1a52b40)==0x1a52b44 and word(0x1a52c14)==0xe77b40
        # Already-fetched replay wrapper code remains valid after detach.
        u.mem_write(PACKET,struct.pack('<7I',0x102,0,0,0,0,0,0))
        call('saved_replay5',0x1a52c14,PACKET,boundary=0xb2015c)
        cases.append(dict(code_base=code_base,exact_payload_RX=True,independent_runtime=True,default_OFF=True,
            configuration_reused=True,incomplete_bridges_cannot_enable=True,ordinary_frame_gateway_is_separate='cp_precapture_frame' not in meta['exports'],
            retired_state_never_accessed=True,native_length_accessor_executed=True,
            original_S1_registration_executed=True,controller_RTTI_and_original_methods_preserved=True,
            ordinary_events_reach_original_boundaries=True,malformed_private_event_consumed=True,
            original_objects_restored=True,fetched_replay_callback_survives_detach=True))
    report=dict(camera_IO=False,cases=cases,physical_capture=False,OS_enqueue_or_native_capture_not_executed=True)
    (out/'report.private.json').write_text(json.dumps(report,indent=2));return report

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('module','cp','output'):parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args();print(json.dumps(verify(args.module,args.cp,args.output),indent=2))
