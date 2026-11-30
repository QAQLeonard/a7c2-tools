"""Compiled hook directory/controller plus exact native gateway windows.
Feature slots and button states are explicit model inputs. Native recording
helpers are boundaries; no successful enqueue, capture or save is supplied.
"""
import argparse,json,struct,re
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_ARM,UC_HOOK_CODE,UC_PROT_READ,UC_PROT_EXEC
from unicorn import arm_const as R

STATE,CORE_STATE,REQUEST,OUTPUT,PARAM,CONTROL,CONTEXT=0x33000000,0x33008000,0x33012000,0x33012100,0x3300a000,0x3300c000,0x3300c100
CODE,CORE_CODE,STACK,STOP=0x36000000,0x37000000,0x34000000,0x35000000

def layout(path,name):
    with path.open('rb') as stream:
        dwarf=ELFFile(stream).get_dwarf_info()
        for unit in dwarf.iter_CUs():
            for die in unit.iter_DIEs():
                if die.tag!='DW_TAG_structure_type' or die.attributes.get('DW_AT_name',None) is None:continue
                if die.attributes['DW_AT_name'].value.decode()!=name:continue
                members={child.attributes['DW_AT_name'].value.decode():child.attributes['DW_AT_data_member_location'].value
                    for child in die.iter_children() if child.tag=='DW_TAG_member'}
                return die.attributes['DW_AT_byte_size'].value,members
    raise ValueError('Missing compiled type '+name)

def verify(core,controller,gateways,out,cp=None):
    out.mkdir(exist_ok=False)
    cm=json.loads((core/'module.private.json').read_text());fm=json.loads((controller/'feature.private.json').read_text())
    typed=(gateways/'runtime-gateways.private.json').exists()
    gm=json.loads((gateways/('runtime-gateways.private.json' if typed else 'gateways.private.json')).read_text())
    mode_end_hook=any(w['name']=='native_mode_end_late_dispatch' for w in gm['windows'])
    with (controller/'precapture-control.elf').open('rb') as stream:
        e=ELFFile(stream)
        linked={s.name:CODE+s['st_value']-fm['ELF_code_origin'] for s in e.get_section_by_name('.symtab').iter_symbols()}
    record_start=linked.get('precapture_native_record_request_start',0xb22392)
    record_stop=linked.get('precapture_native_record_request_stop',0xb223ee)
    u=Uc(UC_ARCH_ARM,UC_MODE_ARM)
    if fm.get('flight_recorder'):
        u.mem_map(0x1a45000,4096);u.mem_map(0x171f000,0x2000)
        header=controller/'frame_watch_profile.h'
        if header.exists():
            u.mem_map(0x1a4f000,0x2000)
            table=[int(x.rstrip('u'),16) for x in re.search(r'stage_table\[\]=\{([^}]+)',header.read_text())[1].split(',')]
            u.mem_write(0x1a4fe38,struct.pack('<50I',*table))
            raw_header=(controller/'raw_watch_profile.h').read_text()
            raw_table=[int(x.rstrip('u'),16) for x in re.search(r'raw_stage_table\[\]=\{([^}]+)',raw_header)[1].split(',')]
            raw_address=int(re.search(r'PC_RAW_STAGE_TABLE (0x[0-9a-f]+)',raw_header)[1],16)
            u.mem_write(raw_address,struct.pack('<40I',*raw_table))
    source=cp.read_bytes() if cp else None
    for base,size in ((STATE,0x20000),(STACK,0x10000),(STOP,4096),(0x1209000,4096),
        (CODE,(fm['code_bytes']+4095)&~4095),(CORE_CODE,cm['code_page_bytes']),
        (0xb37000,4096),(0xb0e000,4096),(0x476000,4096),(0x4b5000,4096),
        (0xb22000,4096),(0x1a53000,4096)):
        u.mem_map(base,size)
    if source:
        u.mem_write(0x476000,source[0x476000-0x108000:0x477000-0x108000])
        for base in (0x458000,0x459000,0xae1000,0xae2000,0xae3000,0xbec000,0x473000,0xc1e000,0xb11000,0x5f1000,0x4b3000,0xe77000):
            u.mem_map(base,4096);u.mem_write(base,source[base-0x108000:base-0x108000+4096])
        u.mem_map(0x1a23000,4096)
        u.mem_map(0x1a52000,4096)
        if fm.get('flight_recorder'):
            u.mem_map(0x1a8c000,4096);u.mem_map(0xe75000,4096)
            u.mem_write(0xe75000,source[0xe75000-0x108000:0xe75000-0x108000+4096])
            u.mem_write(0x1a8c558,struct.pack('<I',0x22a4760));u.mem_write(0x1a8c554,struct.pack('<I',STATE+0x18000))
            u.mem_write(STATE+0x18000+20,struct.pack('<I',0xc1e20b))
    code=bytearray((controller/fm['code_file']).read_bytes())
    struct.pack_into('<I',code,fm['state_binding']['offset'],STATE)
    u.mem_write(CODE,bytes(code));u.mem_protect(CODE,(len(code)+4095)&~4095,UC_PROT_READ|UC_PROT_EXEC)
    u.mem_write(CORE_CODE,(core/'cp-data-resources.code.bin').read_bytes());u.mem_protect(CORE_CODE,cm['code_page_bytes'],UC_PROT_READ|UC_PROT_EXEC)
    for window in gm['windows']:
        first=window['address']&~4095;last=(window['address']+window['bytes']+4095)&~4095
        for page in range(first,last,4096):
            if not any(lo<=page<=hi for lo,hi,_ in u.mem_regions()):u.mem_map(page,4096)
        u.mem_write(window['address'],bytes.fromhex(window['after']))
    if typed:
        for page in (0x5f2000,0x5ee000):u.mem_map(page,4096)
    native_calls=[]
    def boundary(cpu,at,size,unused):
        if typed and at in (0x5f267c,0x5ee450,0x5ee8a8):
            cpu.reg_write(R.UC_ARM_REG_R0,0);cpu.reg_write(R.UC_ARM_REG_PC,cpu.reg_read(R.UC_ARM_REG_LR));return
        if at in (record_start,record_stop,0xae3cca,0x5f1f24,0x4b5fe4):
            native_calls.append((at,[cpu.reg_read(reg) for reg in (R.UC_ARM_REG_R0,R.UC_ARM_REG_R1,R.UC_ARM_REG_R2,R.UC_ARM_REG_R3)]));cpu.emu_stop()
    u.hook_add(UC_HOOK_CODE,boundary)
    def put(at,value):u.mem_write(at,struct.pack('<I',value))
    def get(at):return struct.unpack('<I',u.mem_read(at,4))[0]
    def run(entry,args=(),end=STOP,link=None):
        native_calls.clear()
        for reg,value in zip((R.UC_ARM_REG_R0,R.UC_ARM_REG_R1,R.UC_ARM_REG_R2,R.UC_ARM_REG_R3),args):u.reg_write(reg,value)
        u.reg_write(R.UC_ARM_REG_SP,STACK+0x8000);u.reg_write(R.UC_ARM_REG_LR,end if link is None else link)
        u.emu_start(entry,end,count=200000)
        assert u.reg_read(R.UC_ARM_REG_PC)==end or native_calls,'No observed return or native boundary'
        value=u.reg_read(R.UC_ARM_REG_R0)
        return value if value<0x80000000 else value-(1<<32)
    original_boot=bytearray(b'\xa5'*96);original_boot[60:64]=bytes(4);u.mem_write(0x1209fa0,bytes(original_boot))
    assert run(CODE+fm['exports']['cp_precapture_initialize'],(STATE,))==0
    assert run(CORE_CODE+cm['exports']['cp_runtime_initialize'],(CORE_STATE,))==0
    assert get(0x1209fdc)==0,'Native root must remain absent before controller admission'
    observed=bytearray(u.mem_read(0x1209fa0,96));observed[60:64]=bytes(4)
    assert observed==original_boot
    core_size,core_fields=layout(core/'cp-data-resources.elf','core_state')
    directory=CORE_STATE+core_fields['hooks']
    slot_size,slot_fields=layout(core/'cp-data-resources.elf','cp_feature_slot')
    _,region_fields=layout(core/'cp-data-resources.elf','cp_heap_region')
    _,publication_fields=layout(core/'cp-data-resources.elf','cp_code_publication')
    slots=CORE_STATE+core_fields['feature_slots']
    def model_slot(index,owner,nonce,code_base,state_base):
        slot=slots+index*slot_size
        for field,value in (('owner',owner),('nonce',nonce),('phase',4),('state_bytes',fm['state_bytes'])):
            put(slot+slot_fields[field],value)
        put(slot+slot_fields['code_region']+region_fields['base'],code_base)
        put(slot+slot_fields['state_region']+region_fields['base'],state_base)
        put(slot+slot_fields['publication']+publication_fields['payload_bytes'],len(code))
    model_slot(0,71,72,CODE,STATE)
    def bind(owner,nonce,slot,offset):
        u.mem_write(REQUEST,struct.pack('<8I',0,0,0,37,owner,nonce,slot,offset))
        return run(CORE_CODE+cm['exports']['cp_runtime_request'],(CORE_STATE,REQUEST,OUTPUT))
    assert bind(71,999,0,0)==-19
    assert bind(71,72,0,fm['state_bytes'])==-22 and get(directory+8)==0
    assert bind(71,72,1,3)==-22 and get(directory+12)==0
    prefix=get(STATE+96);put(STATE+96,0x31504350)
    assert bind(71,72,0,0)==-95 and get(0x1209fdc)==0
    put(STATE+96,prefix)
    put(STATE+96,0x32504350)
    assert bind(71,72,0,0)==-95 and get(0x1209fdc)==0
    put(STATE+96,prefix)
    callback=get(STATE+112);put(STATE+112,0)
    assert bind(71,72,0,0)==-95 and get(0x1209fdc)==0
    put(STATE+112,callback)
    assert bind(71,72,0,0)==0 and get(directory+8)==STATE
    assert get(0x1209fdc)==directory
    assert bind(71,72,1,fm['exports']['cp_precapture_reference_native'])==0
    assert get(directory+12)==CODE+fm['exports']['cp_precapture_reference_native']
    assert bind(71,72,0,0)==0
    alternative_state=STATE+0x1c000
    model_slot(1,81,82,CODE,alternative_state)
    if typed:u.mem_write(alternative_state+96,bytes(u.mem_read(STATE+96,20)))
    assert bind(81,82,0,0)==-16 and get(directory+8)==STATE
    frame=next(w for w in gm['windows'] if w['name']==('frame_parameter_dispatch' if typed else 'frame'))['address']
    reference=next(w for w in gm['windows'] if w['name']==('reference_parameter_dispatch' if typed else 'reference'))['address']
    cases=[]
    def frame_gate(subtype,context,generation,root=True,mode_caller=False,enabled=0):
        put(0x1209fdc,directory if root else 0);put(STATE+52,generation)
        if typed:put(STATE+16,enabled)
        put(PARAM+16,context);u.mem_write(PARAM+0xd9c,bytes([subtype]))
        u.reg_write(R.UC_ARM_REG_R4,0xffffffff if mode_caller else PARAM)
        end=0x476aae if mode_caller else 0xb0e12e
        return run(frame|1,(1,),end=end,link=end|1)
    if typed:
        for subtype,context,generation,root,enabled,expected in ((13,0,1,False,1,0),(13,0,1,True,0,0),
                (0,0,0,True,1,1),(13,1,1,True,1,0),(13,0,0,True,1,1),(13,0,9,True,1,1)):
            assert frame_gate(subtype,context,generation,root,enabled=enabled)==expected
            cases.append(dict(kind='parameter_owned_frame_gate',subtype=subtype,context=context,generation=generation,enabled=enabled,result=expected))
        assert frame_gate(13,0,0,mode_caller=True,enabled=1)==0
        cases.append(dict(kind='EndCapture_debug_wait_not_enabled_by_controller',result=0))
        if source and not mode_end_hook:
            u.reg_write(R.UC_ARM_REG_R4,1);u.reg_write(R.UC_ARM_REG_R9,0)
            run(0x476aa9,end=0x476aca,link=STOP|1)
            assert not native_calls
            cases.append(dict(kind='original_EndCapture_call_and_conditional_branch',
                enabled_controller_does_not_enter_debug_wait_with_zero_context=True))
        put(STATE+16,0)
    else:
        for subtype,context,generation,root,expected in ((13,0,1,False,0),(13,0,0,True,0),(0,0,1,True,0),(13,1,1,True,0),(13,0,1,True,1),(13,0,9,True,1)):
            assert frame_gate(subtype,context,generation,root)==expected
            cases.append(dict(kind='frame_gate',subtype=subtype,context=context,generation=generation,root=root,result=expected))
        assert frame_gate(13,0,1,mode_caller=True)==0
        cases.append(dict(kind='mode_caller_integer_r4_not_dereferenced',result=0))
    put(0x1209fdc,directory);put(CONTROL+12,CONTEXT)
    def reference_gate(enabled,pressed,recording,fault=0,root=True):
        put(0x1209fdc,directory if root else 0);put(STATE+16,enabled);put(STATE+60,fault)
        u.mem_write(CONTEXT+0x2d,bytes([recording]))
        u.reg_write(R.UC_ARM_REG_R5,CONTROL);u.reg_write(R.UC_ARM_REG_R6,pressed)
        u.reg_write(R.UC_ARM_REG_R8,123);u.reg_write(R.UC_ARM_REG_R10,456)
        if typed:u.reg_write(R.UC_ARM_REG_R9,0)
        values=(0x1a533a4,0x111,0x222,0x333)
        result=run(reference|1,values,end=0x4b5576,link=STOP|1)
        if not native_calls:
            assert [u.reg_read(reg) for reg in (R.UC_ARM_REG_R0,R.UC_ARM_REG_R1,R.UC_ARM_REG_R2,R.UC_ARM_REG_R3)]==list(values)
            assert u.reg_read(R.UC_ARM_REG_SP)==STACK+0x8000
        return list(native_calls)
    assert not reference_gate(0,1,0,root=False)
    assert not reference_gate(0,1,0)
    assert reference_gate(1,1,0)[0][0]==record_start and native_calls[0][1][:3]==[CONTEXT,123,456]
    assert reference_gate(0,0,1,fault=1)[0][:1]==(record_stop,)
    assert native_calls[0][1][:2]==[CONTEXT,123]
    cases.append(dict(kind='reference_gate',original_pressed_sequence_timestamp_forwarded=True,release_helper_boundary_reached=True,absent_or_disabled_preserves_registers=True))
    if source:
        assert bind(71,72,2,fm['exports']['cp_precapture_arbitration_native'])==0
        assert bind(71,72,3,fm['exports']['cp_precapture_release_native'])==0
        assert get(0x1209fe0)==CODE+fm['exports']['cp_precapture_release_native']
        assert get(0x1209fe4)==CODE+fm['exports']['cp_precapture_arbitration_native']
        # Every changed table entry retains its original native handler ABI.
        for handler in gm['handler_forwarding']:
            target=handler['native_target']
            u.reg_write(R.UC_ARM_REG_R8,0x1a2332c)
            run(handler['forwarding']|1,(0,0x1234,0x5678,handler['command']-0xd000),end=target)
            assert [u.reg_read(reg) for reg in (R.UC_ARM_REG_R0,R.UC_ARM_REG_R1,R.UC_ARM_REG_R2,R.UC_ARM_REG_R3)]==[0x1a2332c,0x1234,0x5678,handler['command']-0xd000]
            u.reg_write(R.UC_ARM_REG_LR,0x459384|1)
            # Separate post-handler branch, with no supplied handler result.
            run((handler['forwarding']+6)|1,end=0x459384)
        cases.append(dict(kind='native_D00F_D018_handlers',native_handler_arguments_preserved=10,native_free_rejoin_preserved=True))
        table,owner=STATE+0x9000,STATE+0xa000
        _,feature_fields=layout(controller/'precapture-control.elf','precapture_feature')
        arbitration=STATE+feature_fields['arbitration']
        put(table,0xe6cfcc);put(table+4,0x458559);put(owner+4,table)
        put(STATE+16,1);put(STATE+28,0);put(STATE+48,0);put(STATE+56,0);put(STATE+60,0)
        matrix=0
        for candidate in range(14):
            for current in range(14):
                mask=(1<<candidate) if candidate else 0
                for i in range(14):
                    u.mem_write(table+0x14+16*i,bytes([int(bool(mask&(1<<i)))]))
                    put(table+0x18+16*i,0x210000+16*i if mask&(1<<i) else 0)
                put(owner+16,current)
                u.mem_write(arbitration,struct.pack('<4I',owner,mask,0,0))
                u.reg_write(R.UC_ARM_REG_R5,owner)
                run(0xae22cc|1,end=0xae22d4)
                expected=current if ((candidate==13 and current) or (candidate and current==13)) else candidate
                assert u.reg_read(R.UC_ARM_REG_R4)==expected and not native_calls,(candidate,current,expected,u.reg_read(R.UC_ARM_REG_R4))
                matrix+=1
        # Existing edge state suppresses only the C2 duplicate call sites.
        for address,end in ((0xae235c,0xae2360),(0xae23da,0xae23de)):
            run(address|1,(1,13,0x2100d0,0),end=end)
            assert not native_calls
        cases.append(dict(kind='native_C2_selection_plus_donor_missing_decision',cases=matrix,
            original_selector_and_priority_instructions_executed=True,legacy_duplicate_notices_suppressed=True,
            reference_state_is_explicit_model_input=True))
        # A newly requested edge reaches the ORIGINAL notice boundary.
        u.mem_write(arbitration,bytes(16));put(owner+16,0)
        for i in range(14):u.mem_write(table+0x14+16*i,bytes([int(i==13)]));put(table+0x18+16*i,0x210000+16*i if i==13 else 0)
        u.reg_write(R.UC_ARM_REG_R5,owner)
        run(0xae22cc|1,end=0xae22d4)
        assert native_calls[0]==(0xae3cca,[1,13,0x2100d0,0])
        cases.append(dict(kind='new_reference_edge',original_notice_boundary_reached=True,native_notice_not_executed=True))
        # Absent module falls through to the original candidate selector.
        put(0x1209fe4,0)
        run(0xae235c|1,(1,13,0x2100d0,0),end=0xae2360)
        assert native_calls[0]==(0xae3cca,[1,13,0x2100d0,0])
        for i in range(14):u.mem_write(table+0x14+16*i,bytes([int(i==2)]))
        u.reg_write(R.UC_ARM_REG_R5,owner)
        run(0xae22cc|1,end=0xae22d4)
        assert u.reg_read(R.UC_ARM_REG_R4)==2 and not native_calls
        put(0x1209fe4,CODE+fm['exports']['cp_precapture_arbitration_native'])
        # Original CAP origin access and private-query consumption.
        message=STATE+0xb000;put(STACK+0x8000,message)
        u.mem_write(message-12,struct.pack('<3I',0x90030001,12,0)+struct.pack('<3I',0x40380005,0,13))
        for published in (False,True):
            put(0x1209fe0,CODE+fm['exports']['cp_precapture_release_native'] if published else 0)
            run(0x459138|1,end=0x45913e)
            assert u.reg_read(R.UC_ARM_REG_R0)==0x90030001 and not native_calls
        u.mem_write(message,struct.pack('<3I',0x40f00005,1,0))
        run(0x459138|1,end=0x459384)
        assert u.reg_read(R.UC_ARM_REG_SP)==STACK+0x8000 and not native_calls
        put(message-8,16);u.mem_write(message,struct.pack('<4I',0x40f00005,1,0,0x50435231))
        put(0x1a2361c,0x7425b9);put(0x1a2361c+8,0x4590f9);put(0x1a2361c+20,0x6f)
        run(0x459138|1,end=0x459384)
        assert native_calls[0][0]==0x5f1f24
        cases.append(dict(kind='native_CAP_private_query',ordinary_origin_accessor_preserved=True,
            malformed_private_query_reaches_native_free=True,valid_query_reaches_original_task_id_query=True,
            task_query_or_post_not_fabricated=True))
        # Independent publication/admission case; no native boundary above is
        # made to return successfully to continue this case.
        for offset in (16,28,48,52,56,60):put(STATE+offset,0)
        root=0x1a52b38;manager=root+0x98;controller_object=root+0xdc;native_context=root+0x108
        put(root+4,manager);put(root+8,root+12);put(manager,0xe77a94);put(root+12,0xe77ba0)
        for offset,value in ((4,root+0xac),(8,controller_object),(12,native_context),(16,root+0x34)):put(manager+offset,value)
        put(controller_object,0xe77b40)
        for offset,value in ((4,root+0x398),(8,root+0x34),(12,native_context),(28,root+0xac)):put(controller_object+offset,value)
        put(native_context,0xe77f08)
        def control_operation(operation,argument=0,context=12345):
            u.mem_write(REQUEST,struct.pack('<8I',0x41720005,context,0x31444c4d,36,71,72,operation,argument))
            return run(CODE+fm['exports']['cp_precapture_request'],(STATE,REQUEST,OUTPUT))
        assert control_operation(5)==-95
        assert control_operation(3,1)==0
        corrupted=gm['windows'][-1];address=corrupted['address']
        expected=bytes.fromhex(corrupted['after']);u.mem_write(address,bytes([expected[0]^1])+expected[1:])
        assert control_operation(5)==-116
        u.mem_write(address,expected)
        assert control_operation(5)==0
        assert control_operation(0)==0 and get(OUTPUT+15*4)==127
        assert control_operation(6,2)==-22
        assert control_operation(7)==0 and get(OUTPUT+11*4)==0 and get(OUTPUT+13*4)==0
        control_operation(6,1)
        assert native_calls[0][0]==0x4b5fe4
        assert native_calls[0][1][0:2]==[0x1a52b34,0x900302d9]
        packet=struct.unpack('<8I',u.mem_read(native_calls[0][1][2],32))
        assert packet[:6]==(0,0x8240,1,1,1,0x50435231)
        assert get(STATE+16)==0 and get(STATE+28)==1
        if fm.get('flight_start'):
            assert control_operation(9)==0 and get(OUTPUT+6*4)>=1
        cases.append(dict(kind='publication_and_enable_admission',unattached_and_changed_bytes_refused=True,
            published_only_after_owned_entries_and_live_windows_match=True,
            enable_reaches_original_native_post_boundary=True,enabled_stays_false_while_pending=True,
            no_completion_receipt_before_native_phases=True,native_post_not_executed=True))
    report=dict(camera_IO=False,compiled_platform_and_controller_executed=True,native_gateways_executed=True,
        recording_boundary='compiled native-queue adapter' if record_start!=0xb22392 else 'original native request helper',
        core_state_bytes=core_size,initializer_changes_only_declared_root_word=True,
        native_root_published_only_after_typed_controller_admission=True,
        feature_slots_are_explicit_model_inputs=True,bind_conflict_and_wrong_nonce_refused=True,cases=cases,
        native_recording_helpers_executed=False,physical_capture_or_release_verified=False)
    (out/'report.private.json').write_text(json.dumps(report,indent=2));return report

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('core','controller','gateways','output'):parser.add_argument('--'+name,type=Path,required=True)
    parser.add_argument('--cp',type=Path)
    args=parser.parse_args();print(json.dumps(verify(args.core,args.controller,args.gateways,args.output,args.cp),indent=2))
