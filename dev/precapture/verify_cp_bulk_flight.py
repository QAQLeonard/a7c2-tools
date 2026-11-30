"""Execute compiled bulk collector and original native dispatch/reply wrappers.
RTOS delivery, resource service and image actors are explicit boundaries.
No sensor, SD operation or physical power loss is modeled.
"""
import argparse,json,re,struct
from pathlib import Path
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_ARM,UC_HOOK_CODE,UC_PROT_READ,UC_PROT_EXEC
from unicorn import arm_const as R
from elftools.elf.elffile import ELFFile
from verify_cp_native_hook_pipeline import layout
from support.flight_receipt import decode_flight

def array(path,name):
    text=path.read_text();body=re.search(name+r'\[\]=\{([^}]+)',text)[1]
    return [int(x.rstrip('u'),16) for x in body.split(',')]

def verify(module,cp,out):
    out.mkdir(exist_ok=False);meta=json.loads((module/'feature.private.json').read_text())
    raw=cp.read_bytes();code=(module/meta['code_file']).read_bytes()
    _,fields=layout(module/'precapture-control.elf','precapture_feature')
    with (module/'precapture-control.elf').open('rb') as f:
        elf=ELFFile(f);symbols={s.name:s['st_value']-meta['ELF_code_origin'] for s in elf.get_section_by_name('.symtab').iter_symbols()}
    tables=[(0x1a4fe38,array(module/'frame_watch_profile.h','stage_table')),
            (0x1a505a4,array(module/'raw_watch_profile.h','raw_stage_table'))]
    methods=array(module/'frame_watch_profile.h','frame_methods')
    cases=[]
    for base in (0x36000000,0x37000000):
        state,query,request,reply,proxy,vtable,node,holder=0x33000000,0x33010000,0x33011000,0x33012000,0x33013000,0x33013100,0x33014000,0x33015000
        stack,stop,frame,pool=0x34000000,0x35000000,0x38000000,0x22a4760
        u=Uc(UC_ARCH_ARM,UC_MODE_ARM)
        for address,size in ((0x108000,(len(raw)+4095)&~4095),(base,(len(code)+4095)&~4095),
                (state,0x20000),(stack,4096),(stop,4096),(0x1a45000,4096),(0x1a4f000,0x2000),
                (0x1a52000,0x2000),(0x171f000,0x2000),(0x1a8c000,4096),(0x22a4000,0x11000),
                (0x165a000,4096),(0x1a3a000,4096),(0x1ac5000,4096),(0x1733000,4096)):
            u.mem_map(address,size)
        u.mem_write(0x108000,raw);image=bytearray(code);struct.pack_into('<I',image,meta['state_binding']['offset'],state)
        u.mem_write(base,bytes(image));u.mem_protect(base,(len(code)+4095)&~4095,UC_PROT_READ|UC_PROT_EXEC)
        def put(at,value):u.mem_write(at,struct.pack('<I',value))
        def words(at,count):return struct.unpack('<'+str(count)+'I',u.mem_read(at,count*4))
        def call(address,*args):
            for reg,value in zip((R.UC_ARM_REG_R0,R.UC_ARM_REG_R1,R.UC_ARM_REG_R2,R.UC_ARM_REG_R3),args):u.reg_write(reg,value)
            u.reg_write(R.UC_ARM_REG_SP,stack+0x800);u.reg_write(R.UC_ARM_REG_LR,stop)
            for i,value in enumerate(args[4:]):put(stack+0x800+i*4,value)
            u.emu_start(address,stop,count=200000)
            assert u.reg_read(R.UC_ARM_REG_PC)==stop
            return u.reg_read(R.UC_ARM_REG_R0)
        def fn(name,*args):return call(base+symbols[name],*args)
        def rpc(op,arg=0):
            u.mem_write(request,struct.pack('<8I',0x41720005,1,0x31444c4d,36,1601,1602,op,arg))
            status=fn('cp_precapture_request',state,request,reply)
            return status,words(reply,16)
        assert fn('cp_precapture_initialize',state)==0 and rpc(0)[0]==0
        # Qualified data-only descriptors; originals remain fixture actors.
        for address,table in tables:u.mem_write(address,struct.pack('<'+str(len(table))+'I',*table))
        put(0x1a8c554,node);put(node+20,0xc1e20b);put(0x1a8c558,pool)
        assert fn('precapture_flight_attach_frames')==0
        put(state+fields['flight_armed'],1)
        originals={table[5*i+2]&~1 for _,table in tables for i in range(len(table)//5)}
        packets=[];forwarded=[];drop_release=False;replay_buttons=[0];stage_release=[False]
        def actor(cpu,at,size,_):
            args=tuple(cpu.reg_read(reg) for reg in (R.UC_ARM_REG_R0,R.UC_ARM_REG_R1,R.UC_ARM_REG_R2,R.UC_ARM_REG_R3))
            if at==0x4b3c48 and args[2]==0x90040193:
                forwarded.append(('precap_send',words(args[0],4)))
                cpu.reg_write(R.UC_ARM_REG_R0,0);cpu.reg_write(R.UC_ARM_REG_PC,cpu.reg_read(R.UC_ARM_REG_LR));return
            if at in (0xb2015c,0x4b57b0):
                forwarded.append(('replay',at,args));put(args[0]+0x24,replay_buttons[0])
                cpu.reg_write(R.UC_ARM_REG_R0,0x87654321);cpu.reg_write(R.UC_ARM_REG_PC,cpu.reg_read(R.UC_ARM_REG_LR));return
            if at==0xb20bce: # Native diagnostic logging is not executed.
                cpu.reg_write(R.UC_ARM_REG_PC,cpu.reg_read(R.UC_ARM_REG_LR));return
            if at==0x565204: # Original allocation API is an explicit actor.
                assert args[0]==0x80020002 and args[2]==4096 and args[3]==1
                put(args[1],state+0x16020);put(state+0x16020-8,args[2])
                cpu.reg_write(R.UC_ARM_REG_R0,0);cpu.reg_write(R.UC_ARM_REG_PC,cpu.reg_read(R.UC_ARM_REG_LR));return
            if at==0x61e60c: # libc memcpy actor, not a sensor operation.
                assert args[2]<=4096
                cpu.mem_write(args[0],bytes(cpu.mem_read(args[1],args[2])))
                cpu.reg_write(R.UC_ARM_REG_R0,args[0]);cpu.reg_write(R.UC_ARM_REG_PC,cpu.reg_read(R.UC_ARM_REG_LR));return
            if at==0x564b38: # Native sender has allocated/copied before queue.
                assert args[0]==0x80020002 and args[1]==state+0x16020
                packets.append(bytes(cpu.mem_read(args[1],words(args[1]-8,1)[0])))
            elif at==0xc1e20a:
                forwarded.append(('resource',args));msg=args[0];handle=words(msg+8,1)[0]
                put(msg,0x8023);put(msg+4,0x55<<16);put(msg+12,handle)
                cpu.mem_write(pool+64+8,b'\0\0');cpu.mem_write(pool+64+12,b'\0\0')
            elif at==(methods[3]&~1):
                forwarded.append(('drop',args))
                if drop_release:cpu.mem_unmap(frame,0x7000)
            elif at in originals:
                forwarded.append(('stage',at,args))
                if stage_release[0]:
                    cpu.mem_unmap(frame,0x7000);cpu.mem_unmap(holder&~4095,4096)
            elif at==0x4b58b0:
                forwarded.append(('ordinary_S1',args))
                if words(args[1],1)[0]==0x100:
                    put(0x165a720+0x138,31);put(0x165a720+0x128,37)
                    cpu.mem_write(0x1733bbc,b'\x01')
            else:return
            cpu.reg_write(R.UC_ARM_REG_R0,0x87654321 if at!=0x564b38 else 0)
            cpu.reg_write(R.UC_ARM_REG_PC,cpu.reg_read(R.UC_ARM_REG_LR))
        u.hook_add(UC_HOOK_CODE,actor)
        # Exercise real native lookup -> module proxy -> variable native reply.
        put(proxy,vtable);put(proxy+4,0);put(proxy+8,0);put(vtable,base+symbols['s1_dispatch']);put(0x1a52b38+4,proxy)
        def bulk(cursor,owner=1601):
            put(query-12,0x80020002);put(query-8,32);put(query-4,0)
            u.mem_write(query,struct.pack('<8I',0,0x8241,77,owner,1602,cursor,0x314c4350,4096))
            n=len(packets);assert call(0x4b3e91,0x1a52b38,query)==1
            assert len(packets)==n+1
            return packets[-1],struct.unpack('<'+str(len(packets[-1])//4)+'I',packets[-1])
        empty,h=bulk(0);assert h[4]==0 and h[7]==4096 and h[15]==1664 and h[12]==0 and h[14]==0x7ffff
        if base==0x36000000:(out/'empty-reply.private.bin').write_bytes(empty)
        bad,h=bulk(0,999);assert h[4]==0xffffffea and h[7]==4096 and h[15]==64 and not any(bad[64:])
        put(query-12,0x90030001);put(query-8,16)
        u.mem_write(query,struct.pack('<4I',0x40380005,0,13,0))
        fn('precapture_flight_native_message',query)
        # General resource traffic is summarized, not allowed to exhaust the
        # immutable event prefix before a capture Frame appears.
        for i in range(1000):
            put(query-8,24);u.mem_write(query,struct.pack('<6I',0x23,0,1,0,0,0x55))
            put(pool+64,0x1234);put(pool+64+4,0x66)
            u.mem_write(pool+64+8,b'\x01\0');u.mem_write(pool+64+12,b'\x01\0')
            assert call(words(node+20,1)[0],query,2,3,4)==0x87654321
        _,quiet=bulk(0)
        assert quiet[9]==17 and quiet[16+64:16+66]==(1000,1000)
        # All18 original phase callbacks forward once; Frame fields precede
        # originals. RAW six-key source and END marker remain observational.
        u.mem_map(frame,0x7000);put(frame,0xe75694);put(frame+4,1);put(frame+0x208,91)
        for offset,value in ((0x66e8,2),(0xbb4,4),(0x5c10,0),(0x617c,0),(0x54,3),(0x98,9)):
            put(frame+offset,value)
        put(frame+0x210,1);put(frame+0x5764,3);put(frame+0x38,7);put(frame+0x3c,2)
        u.mem_write(frame+0xbb8,b'\x05');u.mem_write(frame+0xa0d,b'\x06')
        put(0x165a720+0x128,19);put(0x165a720+0x138,23);put(0x1a3ab38,29)
        put(frame+0x5adc,1);put(pool+64,0x1234);put(pool+64+4,0x66)
        u.mem_write(pool+64+8,b'\x01\0');u.mem_write(pool+64+12,b'\x01\0')
        keys=(11,22,33,44,55,66)
        for offset,value in zip((0x12c,0xec,0xdc,0xfc,0x1bc,0xb4),keys):put(frame+0x5c58+offset,value)
        put(holder,frame);u.mem_write(holder+39,b'\x07')
        ordinary_Frame=bytes(u.mem_read(frame,0x7000))
        put(frame+0x208,90);put(frame+0xbb4,3)
        assert call(words(tables[0][0]+6*20+8,1)[0],holder,2,3,4)==0x87654321
        first_vtable=words(frame,1)[0];assert first_vtable!=0xe75694
        drop_release=True;assert call(words(first_vtable+12,1)[0],frame,2,3,4)==0x87654321;drop_release=False
        u.mem_map(frame,0x7000);u.mem_write(frame,ordinary_Frame)
        for address,table in tables:
            for i in range(len(table)//5):
                target=words(address+20*i+8,1)[0];n=len(forwarded)
                assert call(target,holder,2,3,4)==0x87654321
                assert forwarded[n:]==[('stage',table[i*5+2]&~1,(holder,2,3,4))]
        owned_vtable=words(frame,1)[0];assert owned_vtable!=0xe75694
        put(frame+0x66e8,3);call(words(tables[0][0]+8,1)[0],holder,2,3,4)
        # Explicit resource actor changes its response and pool metadata.
        put(query-8,24);u.mem_write(query,struct.pack('<6I',0x23,0,1,0,0,0x55))
        put(pool+64,0x1234);put(pool+64+4,0x66);u.mem_write(pool+64+8,b'\x01\0');u.mem_write(pool+64+12,b'\x01\0')
        assert call(words(node+20,1)[0],query,2,3,4)==0x87654321
        drop_release=True;assert call(words(owned_vtable+12,1)[0],frame,2,3,4)==0x87654321;drop_release=False
        packet,h=bulk(0);snap=h[16:112]
        if base==0x36000000:(out/'Frame-reply.private.bin').write_bytes(packet)
        assert snap[58:64]==keys and snap[64:66]==(1001,1001) and snap[72:76]==(0x1234,0x66,1,1)
        assert snap[77:82]==(0x1234,0x66,0,0,1) and snap[86:88]==(2,2) and snap[89]>=1
        boot='11111111-1111-4111-8111-111111111111'
        file_header=struct.pack('<8sIIQq40s',b'PCLOG003',1,256,1604,99,boot.encode()+b'\n\0\0\0')
        log=file_header+struct.pack('<IIQ',8,16+len(packet),1)+packet
        cursor=h[13]
        while cursor<min(h[9],h[10]):
            tail,header=bulk(cursor);cursor=header[13]
            log+=struct.pack('<IIQ',8,16+len(tail),cursor)+tail
        decoded=decode_flight(log,nonce=1604,boot=boot)
        assert any(e['event']=='native_Frame_drop_return' for e in decoded['CP_events'])
        assert any(e['event']=='native_resource_return' for e in decoded['CP_events'])
        assert decoded['records'][0]['bulk_snapshot']['class4_candidate']['frame']==frame
        producer=decoded['records'][0]['bulk_snapshot']['first_Frame']['producer_inputs']
        assert tuple(producer.values())==(1,3,6,5,7,2,3,9)
        query_inputs=decoded['records'][0]['bulk_snapshot']['query_time_producer_inputs']
        assert (query_inputs['master_128'],query_inputs['master_138'],query_inputs['global_Frame_mode'])==(19,23,29)
        assert decoded['records'][0]['bulk_snapshot']['first_Frame_Drop_hook_published']
        stage_totals=decoded['records'][0]['bulk_snapshot']['Frame_stage_calls']
        assert stage_totals['entered']==stage_totals['returned']==20
        assert any(e['event']=='native_Frame_drop_return' and e['arguments'][1]==90 for e in decoded['CP_events'])
        assert any(e['event']=='native_Frame_stage_return' and e['arguments'][:2]==[frame,90] for e in decoded['CP_events'])
        ledger=decoded['records'][0]['bulk_snapshot']['Frame_ledger']
        assert len(ledger)==1 and ledger[0]['handle']==1 and ledger[0]['pool_sequence']==0x66
        assert ledger[0]['drop_entered']==ledger[0]['drop_returned']==1 and ledger[0]['observed_flags']&3==3
        # Independent identities survive Frame-address reuse. A17th identity
        # is forwarded normally and reports trace overflow, not capture fault.
        for i in range(1,17):
            u.mem_map(frame,0x7000);put(frame,0xe75694);put(frame+4,1);put(frame+0x208,91+i)
            put(frame+0xbb4,4);put(frame+0x66e8,2)
            handle=1|(i<<10);put(frame+0x5adc,handle)
            put(pool+64,0x1234);put(pool+64+4,0x66+i)
            u.mem_write(pool+64+8,b'\x01\0');u.mem_write(pool+64+11,bytes([i]));u.mem_write(pool+64+12,b'\x01\0')
            assert call(words(tables[0][0]+9*20+8,1)[0],holder,2,3,4)==0x87654321
            owned=words(frame,1)[0]
            if i==16:
                assert owned==0xe75694;u.mem_unmap(frame,0x7000);break
            assert owned!=0xe75694
            put(query-8,24);u.mem_write(query,struct.pack('<6I',0x23,0,handle,0,0,0x55))
            assert call(words(node+20,1)[0],query,2,3,4)==0x87654321
            drop_release=True;assert call(words(owned+12,1)[0],frame,2,3,4)==0x87654321;drop_release=False
        packet,h=bulk(0);assert h[16+96]==16 and h[16+97]>=1
        for i in range(16):
            row=h[16+112+16*i:16+128+16*i]
            assert row[1]==91+i and row[10:12]==(1,1) and row[15]&3==3
        # The original phase callback can destroy both input objects before
        # returning. Return logging must use only the copied identity.
        u.mem_map(frame,0x7000);put(frame,0xe75694);put(frame+0x208,200);put(frame+0xbb4,3)
        stage_release[0]=True
        assert call(words(tables[0][0]+6*20+8,1)[0],holder,2,3,4)==0x87654321
        stage_release[0]=False
        packet,h=bulk(0);assert h[16+392]==h[16+393]
        assert h[16+397:16+400]==(frame,6|(7<<8),0x87654321)
        # Ordinary native object1 still dispatches to its original exactly once.
        put(proxy+0x200,vtable);put(proxy+0x204,0x1a52b44);put(proxy+0x208,1)
        put(0x1a52b44,0xe77ba0);put(0x1a52b38+8,proxy+0x200)
        put(query,1);put(query+4,0x202);n=len(packets);previous=len(forwarded)
        assert call(0x4b3e91,0x1a52b38,query)==0x87654321
        assert len(packets)==n and len(forwarded)==previous+1 and forwarded[-1][0]=='ordinary_S1'
        # Observe raw context around an original S1 mutation without moving
        # button policy before the original handler's committed state.
        put(proxy+4,0x1a52b44);put(query,0x100)
        before_cursor=words(state+fields['flight_reserved'],1)[0]
        assert call(base+symbols['s1_dispatch'],proxy,query)==0x87654321
        packet,h=bulk(before_cursor);start=16+h[11]
        rows=[h[start+10*i:start+10*i+10] for i in range(h[12])]
        context_rows=[row for row in rows if row[1]==23]
        assert [row[2:6] for row in context_rows]==[(0x100,0,23,19),(0x10100,1,31,37)]
        # A deferred native replay, rather than the outer S1 call, can
        # commit the mask. It must immediately drive one edge and preserve
        # the native return; later identical observations cannot resend it.
        _,nf=layout(module/'precapture-control.elf','pc_native_bridge')
        _,rf=layout(module/'precapture-control.elf','precapture_runtime')
        _,bf=layout(module/'precapture-control.elf','precapture_backend_state')
        _,cf=layout(module/'precapture-control.elf','precapture_control')
        owner=state+fields['native']+nf['owner'];controller=0x1a52c14
        u.mem_write(owner,struct.pack('<5I',0x165a720,0x1a52c40,controller,0x1a52ed0,0x1a52b34))
        control=state+rf['state']+bf['control'];put(control+cf['enabled'],1);put(control+cf['trigger'],3)
        put(query,0x100);put(controller+0x24,0);replay_buttons[0]=2
        n=len(forwarded);assert call(base+symbols['replay5'],controller,query)==0x87654321
        assert [x[0] for x in forwarded[n:]]==['replay','precap_send'] and forwarded[-1][1][0]>>16==0x4038
        n=len(forwarded);assert call(base+symbols['replay7'],controller,query)==0x87654321
        assert [x[0] for x in forwarded[n:]]==['replay']
        replay_buttons[0]=0;n=len(forwarded);assert call(base+symbols['replay7'],controller,query)==0x87654321
        assert [x[0] for x in forwarded[n:]]==['replay','precap_send'] and forwarded[-1][1][0]>>16==0x4039
        put(control+cf['enabled'],0);replay_buttons[0]=2;n=len(forwarded)
        assert call(base+symbols['replay5'],controller,query)==0x87654321
        assert [x[0] for x in forwarded[n:]]==['replay']
        # Drain the prefix using the packet-declared snapshot extent.
        u.mem_write(state,bytes(meta['state_bytes']));assert fn('cp_precapture_initialize',state)==0 and rpc(0)[0]==0
        put(state+fields['flight_armed'],1)
        for i in range(517):fn('precapture_flight_record',9,i,1,0,i)
        cursor=0;parts=[]
        while cursor<512:
            packet,h=bulk(cursor);assert h[9]==517 and h[12]<=64 and h[13]>cursor
            parts.append(packet);cursor=h[13]
        capacity=(4096-(16+h[11])*4)//40
        assert len(parts)==(512+capacity-1)//capacity
        all_log=file_header+b''.join(struct.pack('<IIQ',8,16+len(p),i+1)+p for i,p in enumerate(parts))
        decoded=decode_flight(all_log,nonce=1604,boot=boot);assert len(decoded['CP_events'])==512
        truncated=decode_flight(all_log[:-13],nonce=1604,boot=boot)
        assert len(truncated['CP_events'])==capacity*(len(parts)-1) and truncated['incomplete_tail_bytes']>0
        (out/('bulk-'+hex(base)+'.private.bin')).write_bytes(all_log)
        cases.append(dict(RX_base=base,native_S1_dispatch_reply_and_send_wrappers_executed=True,
            original_allocation_and_OS_send_are_explicit_actors=True,reply_copied_before_OS_queue=True,stage_callbacks_forwarded_once=18,
            RAW_keys_preserved=True,END_observed=True,resource_callback_is_explicit_actor=True,
            Frame_drop_actor_unmaps_Frame_and_returns_original_value=True,
            first512_in_native_packets=len(parts),producer_fields_survive_original_Frame_release=True,S1_context_before_and_after_original_mutation=True,deferred_button_commit_drives_one_start_and_stop=True,ordinary_OFF_replay_does_not_start_capture=True,first_class3_Drop_does_not_occupy_RAW_ledger=True,native_callback_returns_after_Frame_and_holder_unmapped=True,stage_enter_return_counts_match=True,Frame_ledger_keeps_original_ack_separate_from_Drop=True,
            sixteen_Frame_identities_with_address_reuse_and_bounded_overflow=True,ordinary_native_dispatch_preserved=True,
            thousand_unassociated_resource_callbacks_preserve_totals_and_do_not_fill_prefix=True,
            truncated_packet_not_fabricated=True))
    report=dict(camera_IO=False,cases=cases,physical_sensor_card_and_power_loss_unverified=True)
    (out/'report.private.json').write_text(json.dumps(report,indent=2));return report

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('module','cp','output'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();print(json.dumps(verify(a.module,a.cp,a.output),indent=2))
