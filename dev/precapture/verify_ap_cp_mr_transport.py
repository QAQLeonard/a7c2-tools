"""Execute native AP MR call windows and native CP request/clear/reply.

Two emulators exchange actual request/reply bytes via an explicit transport
actor. AP parameter serialization and OS delivery are actors; no image,
camera, physical IPC latency or card completion is claimed.
"""
import argparse,itertools,json,struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn import UC_HOOK_CODE
from unicorn import arm64_const as A
from audit_native_menu_conditions import Image,INPUT,STACK
from verify_cp_native_mr_cycle import Cycle
from verify_cp_native_mr_runtime import CODE,PACKET
from support.build import compile_shared


def verify(zig,ap,cp,controller,gateways,out):
    out.mkdir(exist_ok=False)
    module=out/'ap-mr-packet.elf'
    compile_shared(zig,'aarch64',module,[Path(__file__).with_name('ap_mr_packet.c')],optimization='-O2')
    layout=json.loads((ap.parent/'candidate.private.json').read_text())
    rows=[]
    for bias in (0x70000000,0x71000000):
        image=Image(ap);u=image.cpu;peer=Cycle(cp,controller,gateways,out,CODE)
        pages=set();symbols={}
        with module.open('rb')as f:
            elf=ELFFile(f)
            for segment in elf.iter_segments():
                if segment['p_type']!='PT_LOAD' or not segment['p_memsz']:continue
                start=bias+segment['p_vaddr'];end=start+segment['p_memsz']
                for page in range(start&~4095,(end+4095)&~4095,4096):
                    if page not in pages:u.mem_map(page,4096);pages.add(page)
                u.mem_write(start,segment.data())
            for section in elf.iter_sections():
                if section['sh_type'] in ('SHT_RELA','SHT_REL')and section['sh_flags']&2:
                    assert not section.num_relocations(),'Unexpected helper runtime relocation'
            symbols={s.name:bias+s['st_value']for s in elf.get_section_by_name('.symtab').iter_symbols()if s['st_value']}
        slot=layout['MR_callback_RVA']
        # Force only the declared RX callback page into the lazy source map.
        u.reg_write(A.UC_ARM64_REG_PC,0)
        image.fault(u,0,slot,8,0,None)
        state={}

        def actor(cpu,at,size,unused):
            if at==0x36825d0:
                # Explicit already-serialized scalar input fixture. This
                # callback is a boundary, not original SDK serialization.
                cpu.reg_write(A.UC_ARM64_REG_PC,cpu.reg_read(A.UC_ARM64_REG_LR));return
            if at!=0x35358b8:return
            args=[cpu.reg_read(getattr(A,'UC_ARM64_REG_X'+str(i)))for i in range(6)]
            target,packet,size,command,reply,reply_size=args
            assert target==0x90030001 and command==0x40df and reply_size==12
            data=bytes(cpu.mem_read(packet,size));state['wire']=data;state['calls']+=1
            peer.put(PACKET-12,0x80020002,size,0);peer.u.mem_write(PACKET,data)
            assert peer.native_request()==1
            peer.invoke_next();peer.native_apply()
            peer.setbyte(peer.owner+0x244,1);peer.setbyte(peer.owner+0x940,1);peer.native_latch()
            if not state['normalized_forced']:
                peer.first_result(0x200b5a0,1);peer.complete_images(0x200b5a0,0x1869ab4)
                for entry,values in ((0x8776be,(0x200b5a0,)),(0x87761a,(0x1869ab4,)),
                                     (0x8777b6,()),(0x877784,())):peer.call(entry,values)
                peer.setbyte(peer.owner+0x244,2)
            peer.cycle();assert len(peer.queue)==1
            assert not any(e[0]=='reply'for e in peer.events)
            peer.invoke_next();assert peer.events[-1][0]=='reply'
            response=bytes.fromhex(peer.events[-1][1]);cpu.mem_write(reply,response)
            state['reply']=response
            cpu.reg_write(A.UC_ARM64_REG_X0,0)
            cpu.reg_write(A.UC_ARM64_REG_PC,cpu.reg_read(A.UC_ARM64_REG_LR))
        u.hook_add(UC_HOOK_CODE,actor)
        originals={}
        for bound,status,forced in itertools.product((False,True),range(4),(0,1,255)):
            peer.prepare(loaded=True,enabled=1);peer.buffer_setup(0,0)
            state.clear();state.update(calls=0,normalized_forced=int(bound and bool(forced)))
            u.mem_write(slot,struct.pack('<Q',symbols['pc_ap_mr_send']if bound else 0))
            data=bytearray(128);struct.pack_into('<I',data,0,0x12340000+status)
            struct.pack_into('<I',data,0x54,status);data[0x58]=forced
            u.mem_write(INPUT,bytes(data))
            for i in range(31):u.reg_write(getattr(A,'UC_ARM64_REG_X'+str(i)),0xabc00000+i)
            u.reg_write(A.UC_ARM64_REG_X0,INPUT);u.reg_write(A.UC_ARM64_REG_X1,INPUT+0x200)
            u.reg_write(A.UC_ARM64_REG_SP,STACK+0x8000);u.reg_write(A.UC_ARM64_REG_LR,0x45000000)
            u.emu_start(0x353dfe0,0x353e0ec,count=10000)
            assert u.reg_read(A.UC_ARM64_REG_PC)==0x353e0ec
            assert u.reg_read(A.UC_ARM64_REG_SP)==STACK+0x8000-0x60
            assert u.reg_read(A.UC_ARM64_REG_X29)==STACK+0x8000-0x60
            assert state['calls']==1
            packet=state['wire']
            if not bound:
                assert len(packet)==16;originals[status]=packet
            else:
                base=originals[status]
                expected=base[:8]+bytes(8)+bytes((1,0,0,0))if forced else base+bytes(4)
                assert packet==expected,(status,forced,packet.hex(),expected.hex())
            assert peer.word(peer.input_forced)==state['normalized_forced']
            frame=STACK+0x8000-0x60
            assert bytes(u.mem_read(frame+0x40,12))==state['reply']
            assert bytes(u.mem_read(frame+0x50,16))==originals[status]
            assert u.mem_read(frame+0x4c,1)[0]==forced
            rows.append(dict(helper_base=hex(bias),callback_bound=bound,status=status,forced=forced,
                wire_bytes=len(packet),CP_input_forced=state['normalized_forced'],
                one_original_sender_call=True,reply_after_native_queued_clear=True))
    report=dict(camera_IO=False,installed=False,complete_precapture=False,
        native_AP_to_CP_MR_transport_cases=len(rows),
        native_AP_input_capture_and_sender_windows_executed=True,
        native_CP_request_apply_latch_cycle_clear_reply_executed=True,
        no_native_AP_stack_or_unwind_expansion=True,
        original16_byte_fallback_preserved=True,
        AP_parameter_serializer_and_cross_CPU_OS_transport_are_actors=True,
        physical_AP_CP_timing_images_or_card_save_tested=False,rows=rows)
    (out/'report.private.json').write_text(json.dumps(report,indent=2)+'\n')
    return{k:v for k,v in report.items()if k!='rows'}


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('zig','ap','cp','controller','gateways','output'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();print(json.dumps(verify(a.zig,a.ap,a.cp,a.controller,a.gateways,a.output),indent=2))
