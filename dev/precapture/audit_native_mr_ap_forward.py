"""Compare original AP MR input publication and request-packet preparation.

Both original functions stop before serialization/transport. No SDK query,
copy service or CP acknowledgement is made successful by this audit.
"""
import argparse
import itertools
import json
import struct
from pathlib import Path

from unicorn import arm64_const as R
from audit_native_menu_conditions import Image,INPUT,STACK
from support.build import compile_shared
from support.elf import image_loader,STACK as COMPONENT_STACK,STOP as COMPONENT_STOP


def audit(cp,donor,output,zig=None):
    output.mkdir(exist_ok=False)
    component=None
    if zig is not None:
        elf=output/'ap-mr-packet.elf'
        compile_shared(zig,'aarch64',elf,[Path(__file__).resolve().parent/'ap_mr_packet.c'],optimization='-O2')
        component,symbols=image_loader(elf,'aarch64',('pc_ap_mr_packet_prepare',))
        component.mem_map(0x47000000,4096)
    models=((Image(cp),0x3410a50,0x353dfe0,0x353e0b0,0x50,16),
            (Image(donor),0x30d7944,0x31ea4a0,0x31ea580,0x58,20))
    def registers(image):
        for i in range(31):image.cpu.reg_write(getattr(R,'UC_ARM64_REG_X'+str(i)),0)
        image.cpu.reg_write(R.UC_ARM64_REG_SP,STACK+0x8000)
        image.cpu.reg_write(R.UC_ARM64_REG_X29,STACK+0x8000)
    published=[]
    for image,producer,_,_,_,_ in models:
        for forced in (0,1,255):
            registers(image)
            image.cpu.mem_write(INPUT,bytes(128));image.cpu.mem_write(INPUT+0x10,bytes([forced]))
            image.cpu.reg_write(R.UC_ARM64_REG_X19,INPUT)
            image.cpu.emu_start(producer,producer+8,count=10)
            assert bytes(image.cpu.mem_read(STACK+0x80c8,1))==bytes([forced])
            published.append(dict(source=str(image.path),forced_input=forced,real_input_offset=0x58))
    def packet(model,status,style,forced,context):
        image,_,entry,end,offset,size=model
        registers(image)
        buf=bytearray(128)
        struct.pack_into('<I',buf,0,context)
        for i in range(4):
            struct.pack_into('<I',buf,4+4*i,style)
            struct.pack_into('<I',buf,0x24+4*i,style)
        struct.pack_into('<I',buf,0x54,status);buf[0x58]=forced
        image.cpu.mem_write(INPUT,bytes(buf))
        image.cpu.reg_write(R.UC_ARM64_REG_X0,INPUT)
        image.cpu.reg_write(R.UC_ARM64_REG_X1,INPUT+0x200)
        image.cpu.emu_start(entry,end,count=3000)
        assert image.cpu.reg_read(R.UC_ARM64_REG_PC)==end
        frame=image.cpu.reg_read(R.UC_ARM64_REG_X29)
        return bytes(image.cpu.mem_read(frame+offset,size))
    cases=[]
    projected=0
    for status,style,context in itertools.product(range(4),(0,1),(0,16,0xffffffff)):
        baseline=packet(models[0],status,style,0,context)
        for forced in (0,1,255):
            c=packet(models[0],status,style,forced,context)
            a=packet(models[1],status,style,forced,context)
            assert c==baseline
            if forced:
                assert a[:8]==c[:8] and a[8:16]==bytes(8) and a[16:]==bytes((1,0,0,0))
            else:assert a==c+bytes(4)
            if component is not None:
                component.mem_write(0x47000100,c)
                component.mem_write(0x47000000,bytes([0xa5])*20)
                component.reg_write(R.UC_ARM64_REG_X0,0x47000000)
                component.reg_write(R.UC_ARM64_REG_X1,0x47000100)
                component.reg_write(R.UC_ARM64_REG_X2,forced)
                component.reg_write(R.UC_ARM64_REG_SP,COMPONENT_STACK+0x3000)
                component.reg_write(R.UC_ARM64_REG_LR,COMPONENT_STOP)
                component.emu_start(symbols['pc_ap_mr_packet_prepare'],COMPONENT_STOP,count=300)
                assert component.reg_read(R.UC_ARM64_REG_PC)==COMPONENT_STOP
                assert component.reg_read(R.UC_ARM64_REG_SP)==COMPONENT_STACK+0x3000
                assert bytes(component.mem_read(0x47000000,20))==a
                projected+=1
            cases.append(dict(status=status,style=style,context=context,forced=forced,
                              C2_packet=c.hex(),A1II_packet=a.hex()))
    report=dict(camera_IO=False,production_changes=False,original_AP_input_publication_cases=len(published),
                original_AP_packet_comparison_cases=len(cases),ordinary_five_fields_match=True,
                C2_original_producer_already_supplies_forced_input=True,
                C2_original_request_prefix_ignores_forced_input=True,
                C2_packet_bytes=16,A1II_packet_bytes=20,
                A1II_forced_path_clears_MR_fields_and_adds_forced_byte=True,
                compiled_C2_packet_projection_cases=projected,
                projection_linked_into_AP=False,
                serialization_transport_CP_and_live_calls_executed=False,complete_precapture=False)
    (output/'packet-cases.private.json').write_text(json.dumps(cases,indent=2))
    (output/'report.private.json').write_text(json.dumps(report,indent=2));return report


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('cp','donor','output'):p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--zig',type=Path)
    args=p.parse_args();print(json.dumps(audit(args.cp,args.donor,args.output,args.zig),indent=2))
