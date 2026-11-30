"""Inspect/execute the stock1C3 processing-workarea allocator, not an ISP IRQ.

Use existing native allocator state. No fabricated allocation result, area
labels, pixels or file-success callback. The original incomplete sensor Frame
is not advanced or released.
"""
import argparse,json,traceback
from pathlib import Path
from unicorn import UC_HOOK_CODE
from unicorn import arm_const as R
from verify_original_imager_flag_source import Original,TASK,OBJECT,FRAME,STACK
from support.stock_properties import property_bytes

def audit(out,metadata=False,readback=False):
    out.mkdir(exist_ok=False)
    m=Original('a7c2-2.01',TASK/'native-parameter-source-01/producer-watch-03/parameter-replay-seed');u=m.u
    report=dict(passed=False,scope='ORIGINAL_1C3_PROCESSING_WORKAREA_ALLOCATION',steps=[],
        replay_seed_used=True,incomplete_sensor_Frame_untouched=True)
    logs=[];boundary={};mapped_workareas=[];normal_RAM_property=None;property_reads=[]
    backup=Path('P:/a7c2-fl23/firmware/a7c2-2.01/components/CX89700_ALLLANG.bin').read_bytes() if metadata else None
    def log(cpu,at,size,_):
        if metadata and at==0x611ddc:
            address=cpu.reg_read(R.UC_ARM_REG_R0)
            if any(lo<=address<hi for lo,hi in mapped_workareas):
                # RAM-backing interface for the isolated allocated range.
                # Same memory attributes as original native writable BSS;
                # not a claim that real DMM/MMU publication ran end-to-end.
                m.put(cpu.reg_read(R.UC_ARM_REG_R1),normal_RAM_property)
                cpu.reg_write(R.UC_ARM_REG_R0,0)
                cpu.reg_write(R.UC_ARM_REG_PC,cpu.reg_read(R.UC_ARM_REG_LR));return
        if metadata and at==0x510790:
            key=cpu.reg_read(R.UC_ARM_REG_R0);length=cpu.reg_read(R.UC_ARM_REG_R2)
            try:data,provenance=property_bytes(backup,key)
            except Exception:
                boundary.update(service='unresolved_original_parameter_query',key=hex(key),PC=hex(at))
                cpu.emu_stop();return
            assert length<=len(data)
            cpu.mem_write(cpu.reg_read(R.UC_ARM_REG_R1),data[:length])
            property_reads.append(dict(key=hex(key),bytes=length,data=data[:length].hex(),source=provenance))
            cpu.reg_write(R.UC_ARM_REG_R0,0)
            cpu.reg_write(R.UC_ARM_REG_PC,cpu.reg_read(R.UC_ARM_REG_LR));return
        if at in(0xb4457a,0xb4361c):
            logs.append(dict(PC=hex(at),LR=hex(cpu.reg_read(R.UC_ARM_REG_LR))))
            cpu.reg_write(R.UC_ARM_REG_PC,cpu.reg_read(R.UC_ARM_REG_LR))
    u.hook_add(UC_HOOK_CODE,log)
    try:
        if metadata:
            # Seed predates runtime MMU setup. Restore ORIGINAL boot prefix
            # (no candidate loader) and execute native table construction.
            # Do not clear BSS or advance the retained incomplete sensor Frame.
            original=Path('P:/a7c2-fl23/firmware/a7c2-2.01/components/cpapp-b.bin').read_bytes()
            u.mem_write(0x108000,original[:0x1000]);m.map(0x3e42000,4096)
            for start,end in((0x108398,0x108974),(0x1083a4,0x108768),
                              (0x108768,0x1084bc),(0x1084bc,0x108520),
                              (0x108520,0x108728)):
                m.stops={end};u.reg_write(R.UC_ARM_REG_SP,0x109f20)
                u.reg_write(R.UC_ARM_REG_CPSR,0x13)
                u.emu_start(start,0xffffffff,count=4000000)
                assert u.reg_read(R.UC_ARM_REG_PC)==end
            m.stops={0x20000000}
            u.reg_write(R.UC_ARM_REG_R0,0x1a93d44)
            u.reg_write(R.UC_ARM_REG_SP,STACK+0x8000)
            u.reg_write(R.UC_ARM_REG_LR,0x20000000)
            u.emu_start(0x619f54,0xffffffff,count=4000000)
            assert u.reg_read(R.UC_ARM_REG_PC)==0x20000000
            report['original_boot_tables_and_runtime_MMU_setup_executed']=True
            report['physical_MMU_or_complete_boot_proven']=False
            u.reg_write(R.UC_ARM_REG_R0,0x1a533a4)
            u.reg_write(R.UC_ARM_REG_R1,OBJECT+0x4000)
            u.reg_write(R.UC_ARM_REG_LR,0x20000000)
            u.emu_start(0x611ddc,0xffffffff,count=10000)
            assert u.reg_read(R.UC_ARM_REG_R0)==0
            normal_RAM_property=m.word(OBJECT+0x4000)
            report.update(workarea_RAM_attributes_are_explicit_interface=True,
                attributes_from_original_BSS_page=hex(normal_RAM_property),original_backup_property_reads=property_reads)
        result=m.call(0xc1e45a,(0x1c3,0x31,OBJECT))
        report['steps'].append(dict(operation='native_C1E45A_allocate',resource_class='0x1c3',flags='0x31',result=hex(result),key=hex(m.word(OBJECT))))
        assert result==0
        key=m.word(OBJECT)
        result=m.call(0xc1ea52,(key,1,OBJECT+0x100,OBJECT+0x200))
        count=int.from_bytes(u.mem_read(OBJECT+0x200,2),'little')
        rows=[]
        for i in range(count):
            at=OBJECT+0x100+i*16
            address=int.from_bytes(u.mem_read(at,8),'little');size=m.word(at+8)
            rows.append(dict(address=hex(address),bytes=size));m.map(address,size)
        report['steps'].append(dict(operation='native_C1EA52_view',result=hex(result),count=count,segments=rows))
        assert result==0 and count
        report.update(passed=True,native_allocator_produced_key_and_geometry=True,
            class1C3_is_resource_allocation_not_ISP_completion=True,
            allocated_workarea_has_no_proven_ISP_pixels=True,
            processing_metadata_or_photo_complete=False,diagnostics=logs)
        if metadata:
            report['passed']=False
            # Explicit transport boundary: descriptor combines ORIGINAL
            # allocator key and ORIGINAL view output, not area/pixel labels.
            descriptor=STACK+0x8048
            m.put(descriptor+0xc,key)
            u.mem_write(descriptor+8,count.to_bytes(2,'little'))
            u.mem_write(descriptor+0x18,bytes(u.mem_read(OBJECT+0x100,count*16)))
            context=OBJECT+0x3000
            m.call(0xb1ea08,(context,))
            m.call(0xb1eb28,end=0xb1eb4c,extra=((R.UC_ARM_REG_R4,context),
                (R.UC_ARM_REG_R5,1),(R.UC_ARM_REG_R6,descriptor)))
            u.mem_write(FRAME,(TASK/'c2-native-admission-01/contract-02/selected-1.frame.bin').read_bytes())
            # Original physical -> virtual mapping table; no selected CP VA.
            for i in range(4):
                lo=int.from_bytes(u.mem_read(0xcee7b0+i*32,8),'little')
                va=int.from_bytes(u.mem_read(0xcee7b0+i*32+8,8),'little')
                length=int.from_bytes(u.mem_read(0xcee7b0+i*32+24,8),'little')
                physical=int(rows[0]['address'],16)
                if lo<=physical<lo+length:
                    m.map(physical-lo+va,rows[0]['bytes'])
                    mapped_workareas.append((physical-lo+va,physical-lo+va+rows[0]['bytes']));break
            report.update(scope='ORIGINAL_WORKAREA_TO_METADATA_PRODUCER_FRONTIER',
                allocator_to_descriptor_transport_is_explicit_interface=True,
                saved_Frame_parameters_are_input_not_sensor_output=True)
            m.call(0x4a68b2,end=0x4a69e2,extra=((R.UC_ARM_REG_R8,FRAME),
                (R.UC_ARM_REG_R11,context),(R.UC_ARM_REG_R6,descriptor)))
            report.update(passed=True,original_metadata_construction_body_reached_epilogue=True,
                full_4A687C_entry_and_allocation_transport_executed=False)
            if readback:
                metadata_at=FRAME+0x5c58
                key_at_area=m.word(metadata_at+0x1bc)
                parameter=m.word(FRAME+0x5a48)
                area_words={hex(off):[hex(m.word(metadata_at+off+j))for j in range(0,16,4)]
                    for off in(0x12c,0xec,0xdc,0xfc,0x1bc,0xb4)}
                lo,hi=mapped_workareas[0]
                (out/'constructed.Frame.bin').write_bytes(u.mem_read(FRAME,0x6800))
                (out/'constructed.CP-metadata.bin').write_bytes(u.mem_read(metadata_at,0x244))
                (out/'constructed.workarea.bin').write_bytes(u.mem_read(lo,hi-lo))
                report['native_output_readback']=dict(area_words=area_words,
                    workarea_CP_range=[hex(lo),hex(hi)],Frame5A48=hex(parameter),
                    Frame_output_format_fields=[m.word(FRAME+0x5a88),m.word(FRAME+0x5a90)])
                assert key_at_area==key
                assert lo<=parameter<hi
                assert m.word(lo+0x14)==0x44332211
                assert m.word(metadata_at+0xec)==0 # Thumbnail not encoded.
                assert m.word(FRAME+0x5a88)==0 and m.word(FRAME+0x5a90)==0
                report.update(native_output_readback=dict(area_words=area_words,
                    workarea_CP_range=[hex(lo),hex(hi)],Frame5A48=hex(parameter),
                    Frame_output_format_fields=[m.word(FRAME+0x5a88),m.word(FRAME+0x5a90)]),
                    actual_allocator_key_reaches_metadata_A0=True,
                    native_workarea_header_and_parameter_offsets_produced=True,
                    RawInfo90_thumbnail_producer_not_executed=True,
                    saved_Frame_input_does_not_select_RAW_or_JPEG_outputs=True,
                    valid_capture_input_or_photo_proven=False)
    except Exception:
        report.update(passed=False,error=traceback.format_exc(),PC=hex(u.reg_read(R.UC_ARM_REG_PC)),boundary=boundary,
            registers=[hex(u.reg_read(getattr(R,'UC_ARM_REG_R'+str(i))))for i in range(13)]);raise
    finally:(out/'report.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    return report

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--output',type=Path,required=True);p.add_argument('--metadata',action='store_true');p.add_argument('--readback',action='store_true');a=p.parse_args()
    print(json.dumps(audit(a.output,a.metadata,a.readback),indent=2))
