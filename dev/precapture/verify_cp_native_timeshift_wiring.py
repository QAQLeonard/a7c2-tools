"""Run actual V4 native sites, full selector, initializer and descriptor invoke.

The typed root is an explicit fixture; its admission is independently tested.
Original property/trace/error/Drop code executes. Heap, property lookup, DSP
leaves, queue OS and wait-service dependencies are explicit actors. No actual
capture, pixel reference, file identity or card completion is fabricated.
"""
import argparse,itertools,json,struct
from collections import deque
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_ARM,UC_HOOK_CODE
from unicorn import arm_const as R
from verify_cp_native_hook_pipeline import layout
from support.flight_receipt import decode_flight

CODE,STATE,STACK,STOP=0x36000000,0x33000000,0x34000000,0x35000000
FRAME,PARENT,HOLDER,OUT,PROPERTY,HEAP,DIRECTORY=0x38000000,0x39000000,0x3a000000,0x3a001000,0x3a002000,0x3b000000,0x3c000000
REGS=tuple(getattr(R,'UC_ARM_REG_R'+str(i)) for i in range(13))
LEAVES=(0x487214,0x49a970,0x4875d0,0xb158ee,0x49ae14,0x487e60)

def verify(cp,controller,gateways,out):
    out.mkdir(exist_ok=False);fm=json.loads((controller/'feature.private.json').read_text())
    gm=json.loads((gateways/'runtime-gateways.private.json').read_text())
    assert fm['requires_controller_callback_ABI']==gm['callback_ABI']==0x34504350
    raw=cp.read_bytes();u=Uc(UC_ARCH_ARM,UC_MODE_ARM)
    u.mem_map(0x108000,(len(raw)+4095)&~4095);u.mem_write(0x108000,raw)
    for at,n in ((CODE,(fm['code_bytes']+4095)&~4095),(STATE,0x10000),(STACK,0x10000),
        (STOP,4096),(FRAME,0x7000),(PARENT,0x7000),(HOLDER,0x3000),(HEAP,0x10000),
        (DIRECTORY,4096),(0x1a4f000,0x3000),(0x1a53000,4096),
        (0x1a45000,4096),(0x1a52000,4096),(0x1a3a000,4096)):
        u.mem_map(at,n)
    code=bytearray((controller/fm['code_file']).read_bytes())
    struct.pack_into('<I',code,fm['state_binding']['offset'],STATE);u.mem_write(CODE,bytes(code))
    for w in gm['windows']:u.mem_write(w['address'],bytes.fromhex(w['after']))
    with (controller/'precapture-control.elf').open('rb') as f:
        e=ELFFile(f);symbols={s.name:CODE+s['st_value']-fm['ELF_code_origin'] for s in e.get_section_by_name('.symtab').iter_symbols()}
    _,fields=layout(controller/'precapture-control.elf','precapture_feature')
    _,binding=layout(controller/'precapture-control.elf','pc_parameter_bindings')
    required=('pc_native_timeshift_construct','pc_native_timeshift_store','pc_native_timeshift_select',
        'pc_timeshift_publish_auxiliary','pc_timeshift_special_wait','precapture_native_first_single_sequence',
        'precapture_native_first_multi_sequence','precapture_native_special_sequence','precapture_timeshift_C2_marker_route')
    assert all(n in symbols for n in required)
    s=dict(stop=STOP,depth=0,allocations={},allocated=0,freed=0,pools=0,fail=False,
        profile=1,calculated=0,traces=[],diagnostics=[],leaves=[],notices=[],annotation=[],checks=0,flags=0,
        release=False,queue=[])
    trace=deque(maxlen=18)
    def put(at,*v):u.mem_write(at,struct.pack('<'+'I'*len(v),*v))
    def word(at):return struct.unpack('<I',u.mem_read(at,4))[0]
    def words(at,n):return tuple(struct.unpack('<'+'I'*n,u.mem_read(at,n*4)))
    def actor(cpu,at,size,_):
        trace.append(hex(at))
        if at==s['stop']:cpu.emu_stop();return
        a=[cpu.reg_read(r) for r in REGS[:4]]
        if at==0xb0b1f6:value=int(s['profile']==1)
        elif at==0xb1ab90:value=int(s['profile']==3)
        elif at==0xb08b54:
            assert a[1]==0x9400;put(a[2],0,0,PROPERTY);value=0
        elif at==0xb4361c:s['traces'].append(tuple(a));value=0
        elif at==0xb4457a:s['diagnostics'].append(tuple(a));value=0
        elif at==0x5f267c:value=0
        elif at==0x5ee450:
            assert a[0]==0x36 and not s['depth'];s['depth']=1;value=0
        elif at==0x5ee8a8:
            assert a[0]==0x36 and s['depth']==1;s['depth']=0;value=0
        elif at==0x618aec:
            assert not s['depth']
            value=0 if s['fail'] else HEAP+s['allocated']*64
            if value:s['allocations'][value]=a[0];s['allocated']+=1
        elif at==0x618b8c:
            assert not s['depth'] and a[0] in s['allocations']
            del s['allocations'][a[0]];s['freed']+=1;value=0
        elif at==0xb0f356:
            assert not s['depth'] and a[0]==PARENT and word(PARENT+4)==0
            s['pools']+=1;value=0
        elif at==0x4a0264:
            assert a[0]==FRAME;value=s['calculated']
        elif at in LEAVES:
            assert a[0]==HOLDER;s['leaves'].append(at);value=0x700+LEAVES.index(at)
            if s['release']:cpu.mem_unmap(FRAME,0x7000);cpu.mem_unmap(HOLDER,0x3000)
        elif at==0x4b3c48:
            assert a[1:3]==[8,0x80020002]
            s['notices'].append(words(a[0],2));value=0
        elif at==0xb1e58a:
            assert a[0]==0xd3f;s['annotation'].append(tuple(a));value=0
        elif at==0xae2742:
            assert a[0]==0x400000;s['checks']+=1;value=1
        elif at==0x5ea9f0:
            assert a[0]==0x38;put(a[1],0,0x4000);s['flags']+=1;value=0
        elif at==0x5ecb84:
            assert a[0]==0x38 and a[2]==28
            s['queue'].append(words(a[1],7));value=0
        else:return
        cpu.reg_write(R.UC_ARM_REG_R0,value);cpu.reg_write(R.UC_ARM_REG_PC,cpu.reg_read(R.UC_ARM_REG_LR))
    u.hook_add(UC_HOOK_CODE,actor)
    def run(at,args=(),extra=(),end=STOP):
        s['stop']=end
        for i,r in enumerate(REGS):u.reg_write(r,0x10203000+i*4)
        for r,v in zip(REGS,args):u.reg_write(r,v)
        for r,v in extra:u.reg_write(r,v)
        u.reg_write(R.UC_ARM_REG_SP,STACK+0x8000);u.reg_write(R.UC_ARM_REG_LR,STOP|1)
        try:u.emu_start(at,end,count=40000)
        except Exception:
            print(dict(entry=hex(at),PC=hex(u.reg_read(R.UC_ARM_REG_PC)),trace=list(trace)));raise
        assert u.reg_read(R.UC_ARM_REG_PC)==end,(hex(at),hex(u.reg_read(R.UC_ARM_REG_PC)),list(trace))
        assert u.reg_read(R.UC_ARM_REG_SP)==STACK+0x8000 and not s['depth']
        return u.reg_read(R.UC_ARM_REG_R0)
    # Actual native initializer creates the20-byte descriptors, no copied fixture.
    run(0xb1446b)
    assert words(0x1a4f334+20*6,5)==(0xb0dd6f,0,0x4835f5,0,0)
    def reset(loaded=True):
        assert not s['allocations']
        u.mem_write(FRAME,bytes(0x7000));u.mem_write(PARENT,bytes(0x7000));u.mem_write(HOLDER,bytes(0x3000))
        u.mem_write(STATE,bytes(fm['state_bytes']))
        s.update(depth=0,allocated=0,freed=0,pools=0,fail=False,traces=[],diagnostics=[],leaves=[],notices=[],annotation=[],checks=0,flags=0,release=False,queue=[])
        assert run(symbols['cp_precapture_initialize'],(STATE,))==0
        assert word(STATE+96)==0x34504350
        put(STATE+fields['flight_armed'],1);put(0x1209fdc,DIRECTORY if loaded else 0)
        put(DIRECTORY+8,STATE);put(PARENT,0xe756b8);put(PARENT+4,2)
        put(FRAME+0x66e8,2);put(FRAME+0x5aa0,PARENT);put(FRAME+0x210,1)
        put(HOLDER,FRAME)
    def ctor():
        value=run(0xb0c507,extra=((R.UC_ARM_REG_R4,FRAME),),end=0xb0c50a)
        assert [u.reg_read(r) for r in REGS[1:]]==[
            FRAME if i==4 else 0x10203000+i*4 for i in range(1,13)]
        return value
    def final_parent():
        run(0x473df5,(PARENT,));assert word(PARENT+4)==1 and s['freed']==0
        run(0x473df5,(PARENT,));assert s['pools']==1 and s['allocated']==s['freed'] and not s['allocations']
        assert word(STATE+fields['parameters']+binding['headers'])==0
    def decoded_events(name):
        # Actual compiled CP rows; AP header/timestamps are explicit fixtures.
        boot='00000000-0000-0000-0000-000000000000';nonce=7
        data=bytearray(struct.pack('<8sIIQq40s',b'PCLOG003',1,256,nonce,123,boot.encode()+b'\n\0\0\0'))
        for i in range(word(STATE+fields['flight_reserved'])):
            row=words(STATE+fields['flight']+40*i,10)
            data+=struct.pack('<IIQ16I',3,80,0,*row,*([0]*6))
        (out/(name+'.private.bin')).write_bytes(data)
        return decode_flight(bytes(data),nonce=nonce,boot=boot)['CP_events']
    # Actual producer method -> typed store bridge -> parent metadata -> ctor.
    ownership=0
    for enabled,value in itertools.product((0,1),(0,1,16,17,33,0xffffffff)):
        reset();put(STATE+16,enabled);put(FRAME+0x208,0xffffffff);u.mem_write(FRAME+0xbca,b'\1')
        assert ctor()==0 and word(FRAME+0x208)==0xffffffff
        s['calculated']=value;assert run(0xb19bf9,(FRAME,))==0x6064
        assert word(FRAME+0x9c0)==value and u.mem_read(FRAME+0x6064,1)==b'\0'
        put(FRAME+0x208,0);put(FRAME+0x9c0,0xa5a5a5a5);u.mem_write(FRAME+0xbca,b'\0')
        assert ctor()==1 and word(FRAME+0x208)==0 and word(FRAME+0x9c0)==value
        s['calculated']=value;run(0xb19bf9,(FRAME,));assert word(FRAME+0x9c0)==value
        assert not s['queue']
        rows=[words(STATE+fields['flight']+40*i,10) for i in range(word(STATE+fields['flight_reserved']))]
        assert [r[1] for r in rows]==[35,36,35,36],(enabled,value,[r[1] for r in rows])
        final_parent();ownership+=1
    # Missing metadata and OOM reach ORIGINAL resource error classifier.
    reset();put(FRAME+0x208,0x1234);assert ctor()==1
    assert word(FRAME+0x617c)==1 and run(0xb19b91,(FRAME,))==1
    assert decoded_events('missing-parent-log')[0]['auxiliary_constructor']['status']==-19
    reset();s['fail']=True;u.mem_write(FRAME+0xbca,b'\1');s['calculated']=16
    run(0xb19bf9,(FRAME,));assert word(FRAME+0x617c)==1 and word(FRAME+0x9c0)==16
    assert run(0xb19b91,(FRAME,))==1 and s['allocated']==0
    assert decoded_events('allocation-failure-log')[0]['auxiliary_store']['status']==-12
    selections=invocations=0
    index_for_route={0:0,1:6,2:8,3:11,4:13,5:8}
    callback_for_route={1:'precapture_native_first_single_sequence',3:'precapture_native_first_multi_sequence',5:'precapture_native_special_sequence'}
    leaf_paths={0:(0x487e60,),1:(*LEAVES[:3],None,*LEAVES[4:]),
        2:(*LEAVES[:3],*LEAVES[4:]),3:(*LEAVES[:4],None,*LEAVES[4:]),
        4:LEAVES,5:('wait',*LEAVES[:3],*LEAVES[4:])}
    for loaded,enabled,profile,counter,aux in itertools.product((False,True),(0,1),(1,2,3),(0,1,0xffffffff),(0,1,16,17,32,33,0xffffffff)):
        reset(loaded);s['profile']=profile;put(STATE+16,enabled)
        put(FRAME+0x208,counter);put(FRAME+0x9c0,aux)
        run(0x48335d,(OUT,HOLDER))
        if loaded:
            route=(1 if profile==1 else 3) if not counter else ((5 if profile==3 else 0) if 1<=aux<=16 else (2 if profile==1 else 4))
        else:route=1 if profile==1 else 3
        index=index_for_route[route]
        original=words(0x1a4f334+20*index,5);actual=words(OUT,5)
        expected=list(original)
        if loaded and route in callback_for_route:expected[2]=symbols[callback_for_route[route]]
        assert actual==tuple(expected),(loaded,profile,counter,aux,actual,expected)
        assert u.mem_read(PROPERTY+0x4f,1)==bytes([index])
        assert len(s['diagnostics'])==int(loaded and route==0)
        if loaded:
            assert word(STATE+fields['flight_reserved'])==1
            row=words(STATE+fields['flight'],10)
            assert row[1:6]==(37,FRAME,profile,route,index)
            if route==5:
                decoded=decoded_events('special-sequence-log')[0]['timeshift_sequence']
                assert decoded['route_name']=='special' and decoded['native_base_descriptor']==8
        else:assert word(STATE+fields['flight_reserved'])==0
        path=leaf_paths[route]
        if not loaded:path=tuple(x for x in path if x is not None)
        for phase in range(len(path)+1):
            u.mem_write(HOLDER+0x27,bytes([phase]));s.update(leaves=[],notices=[],annotation=[],checks=0,flags=0)
            value=run(actual[0],(OUT,HOLDER))
            if phase==len(path):assert value==5 and not s['leaves'] and not s['notices']
            elif path[phase] is None:
                assert value==0 and s['notices']==[((0x101f<<16)|4,0)]
            elif path[phase]=='wait':
                assert value==0 and s['checks']==s['flags']==1
                assert word(FRAME+0x6758)==0xd3f and len(s['annotation'])==1
            else:assert s['leaves']==[path[phase]] and value==0x700+LEAVES.index(path[phase])
            invocations+=1
        selections+=1
    # Invoke through real native function objects, then destroy input objects
    # inside their processing leaf; compiled adapters must not reread them.
    destroy_cases=0
    for route in (1,3,5):
        for phase,leaf in enumerate(leaf_paths[route]):
            if leaf is None or leaf=='wait':continue
            reset();s['profile']=1 if route==1 else 3
            put(FRAME+0x208,1 if route==5 else 0);put(FRAME+0x9c0,1 if route==5 else 0)
            run(0x48335d,(OUT,HOLDER));callback=words(OUT,5)
            u.mem_write(HOLDER+0x27,bytes([phase]));s['release']=True
            assert run(callback[0],(OUT,HOLDER))==0x700+LEAVES.index(leaf)
            u.mem_map(FRAME,0x7000);u.mem_map(HOLDER,0x3000);s['release']=False;destroy_cases+=1
    result=dict(camera_IO=False,installed=False,actual_V4_owned_dispatch_and_controller_executed=True,
        constructor_parent_store_inheritance_lifecycles=ownership,resource_error_cases=2,
        original_native_initializer_and_full_selector_cases=selections,original_descriptor_invoke_cases=invocations,
        original_property_setter_and_trace_instructions_executed=True,native_descriptor_stride=20,
        module_and_stock_callbacks_keep_original_base_descriptor_properties=True,
        special_wait_native_annotation_field_write_executed=True,
        original_final_parent_Drop_and_module_metadata_cleanup_executed=True,
        processing_leaf_unmaps_before_callback_return_cases=destroy_cases,
        host_decoder_handles_actual_constructor_store_selection_and_signed_errors=True,
        typed_root_and_service_dependencies_are_explicit_fixtures=True,
        heap_property_lookup_DSP_queue_OS_and_wait_services_are_actors=True,
        actual_RAW_file_card_and_pixel_reference_acceptance_not_validated=True)
    (out/'report.private.json').write_text(json.dumps(result,indent=2));return result

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('cp','controller','gateways','output'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();print(json.dumps(verify(a.cp,a.controller,a.gateways,a.output),indent=2))
