"""Execute typed installed windows and compiled controller adapters together.

The native copy/processing helpers stop at explicit argument boundaries;
the original type tail and original DropReference execute. Heap/locks/pool
and diagnostics are actors, not physical capture or image-processing proof.
"""
import argparse,itertools,json,struct
from collections import deque
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_ARM,UC_HOOK_CODE
from unicorn import arm_const as R
from verify_cp_native_hook_pipeline import layout

CODE,STATE,STACK,STOP,FRAME,HEAP,DIRECTORY=0x36000000,0x33000000,0x34000000,0x35000000,0x38000000,0x39000000,0x3a000000
REGS=tuple(getattr(R,'UC_ARM_REG_R'+str(i)) for i in range(13))

def verify(cp,controller,gateways,out):
    out.mkdir(exist_ok=False)
    fm=json.loads((controller/'feature.private.json').read_text())
    gm=json.loads((gateways/'gateways.private.json').read_text())
    raw=cp.read_bytes();u=Uc(UC_ARCH_ARM,UC_MODE_ARM)
    u.mem_map(0x108000,(len(raw)+4095)&~4095);u.mem_write(0x108000,raw)
    for at,n in ((CODE,(fm['code_bytes']+4095)&~4095),(STATE,0x10000),(STACK,0x10000),
            (STOP,4096),(FRAME,0x7000),(HEAP,0x10000),(DIRECTORY,4096),
            (0x1209000,4096),(0x171f000,0x2000),(0x1a53000,4096),(0x1aa4000,4096),(0x1ad4000,4096)):
        for page in range(at,at+n,4096):
            if not any(lo<=page<=hi for lo,hi,_ in u.mem_regions()):u.mem_map(page,4096)
    code=bytearray((controller/fm['code_file']).read_bytes())
    struct.pack_into('<I',code,fm['state_binding']['offset'],STATE);u.mem_write(CODE,bytes(code))
    for w in gm['windows']:u.mem_write(w['address'],bytes.fromhex(w['after']))
    with (controller/'precapture-control.elf').open('rb') as f:
        e=ELFFile(f);symbols={s.name:CODE+s['st_value']-fm['ELF_code_origin'] for s in e.get_section_by_name('.symtab').iter_symbols()}
    record_start=symbols.get('precapture_native_record_request_start',0xb22392)
    record_stop=symbols.get('precapture_native_record_request_stop',0xb223ee)
    _,fields=layout(controller/'precapture-control.elf','precapture_feature')
    _,binding=layout(controller/'precapture-control.elf','pc_parameter_bindings')
    observed=dict(stop=STOP,boundary=None,args=None,depth=0,allocated=0,freed=0,pool=0,fail=False,references=[],diagnostics=[])
    def put(at,v):u.mem_write(at,struct.pack('<I',v))
    def word(at):return struct.unpack('<I',u.mem_read(at,4))[0]
    trace=deque(maxlen=20)
    def actor(cpu,at,size,_):
        trace.append(hex(at))
        if at==observed['stop']:cpu.emu_stop();return
        if at in (0x4714ac,0x8b5586) or at==observed['boundary']:
            observed['args']=([cpu.reg_read(x) for x in REGS],cpu.reg_read(R.UC_ARM_REG_SP),bytes(cpu.mem_read(cpu.reg_read(R.UC_ARM_REG_SP),20)))
            cpu.emu_stop();return
        if at==0x5f267c:value=0
        elif at==0x5ee450:
            assert cpu.reg_read(R.UC_ARM_REG_R0)==0x36 and observed['depth']==0
            observed['depth']=1;value=0
        elif at==0x5ee8a8:
            assert cpu.reg_read(R.UC_ARM_REG_R0)==0x36 and observed['depth']==1
            observed['depth']=0;value=0
        elif at==0x618aec:
            assert not observed['depth']
            value=0 if observed['fail'] else HEAP+observed['allocated']*64
            if value:observed['allocated']+=1
        elif at==0x618b8c:
            assert not observed['depth'];observed['freed']+=1;value=0
        elif at==0xb0f356:
            assert not observed['depth'] and cpu.reg_read(R.UC_ARM_REG_R0)==FRAME
            assert word(FRAME+4)==0
            observed['pool']+=1;value=0
        elif at in (record_start,record_stop):
            observed['references'].append((at,[cpu.reg_read(x) for x in REGS[:3]]));value=0
        elif at in (0x627a2c,0x61f068,0x877b0c):
            observed['diagnostics'].append(at);value=0
        else:return
        cpu.reg_write(R.UC_ARM_REG_R0,value);cpu.reg_write(R.UC_ARM_REG_PC,cpu.reg_read(R.UC_ARM_REG_LR))
    u.hook_add(UC_HOOK_CODE,actor)
    def run(at,args=(),link=STOP,stack=(),extra=(),end=STOP):
        observed.update(args=None,stop=end,boundary=None)
        for i,r in enumerate(REGS):u.reg_write(r,0xabc00000+i)
        for r,v in zip(REGS,args):u.reg_write(r,v)
        for r,v in extra:u.reg_write(r,v)
        sp=STACK+0x8000;u.mem_write(sp,bytes(128))
        for i,v in enumerate(stack):put(sp+4*i,v)
        u.reg_write(R.UC_ARM_REG_SP,sp);u.reg_write(R.UC_ARM_REG_LR,link)
        try:u.emu_start(at,end,count=30000)
        except Exception:
            print(dict(entry=hex(at),PC=hex(u.reg_read(R.UC_ARM_REG_PC)),LR=hex(u.reg_read(R.UC_ARM_REG_LR)),trace=list(trace)))
            raise
        assert u.reg_read(R.UC_ARM_REG_PC)==end or observed['args'],hex(u.reg_read(R.UC_ARM_REG_PC))
        assert observed['depth']==0
        return u.reg_read(R.UC_ARM_REG_R0)
    assert run(symbols['cp_precapture_initialize'],(STATE,))==0
    assert word(STATE+96)==fm['requires_controller_callback_ABI']
    assert tuple(word(STATE+x) for x in (100,104,108,112))==tuple(symbols[x] for x in
        ('cp_precapture_frame_parameter_native','cp_precapture_parameter_dispatch_native','cp_precapture_reference_native','cp_precapture_queue_configure_native'))
    def publish(on):put(0x1209fdc,DIRECTORY if on else 0);put(DIRECTORY+8,STATE if on else 0)
    def routed(call,args,stack=(),extra=()):
        return run(call|1,args,call+5,stack,extra,end=call+4)
    fallback=0
    for root,state in ((0,0),(DIRECTORY,0)):
        put(0x1209fdc,root);put(DIRECTORY+8,state)
        for call,args,target in ((0x8b5544,(0,1,2,3),0x8b5586),
                (0x8b5fc6,(1,1,2,3),0x8b5586),(0xb0c468,(FRAME+0x20,0x171f500,2,3),0x4714ac)):
            stack=(11,12,13,14,15);routed(call,args,stack)
            regs,sp,data=observed['args'];assert u.reg_read(R.UC_ARM_REG_PC)==target
            assert tuple(regs[:4])==args and sp==STACK+0x8000 and data==struct.pack('<5I',*stack)
            assert regs[4:12]==[0xabc00000+i for i in range(4,12)]
            fallback+=1
        # Native type fallback executes the original prologue/tail.
        for primary in (0,1):
            result=routed(0x8b803e,(primary,0,0,1),(0,0,0))
            assert result==(2 if primary else 0)
            assert u.reg_read(R.UC_ARM_REG_SP)==STACK+0x8000;fallback+=1
    publish(True)
    producer=0;cache=0x171f4d8;header=FRAME+0x20
    for enabled,context,mode,debug,selection in itertools.product((0,1),(0,1),(0,1,0x1a,0x21,3),(0,0x10),(0,255)):
        put(STATE+16,enabled);put(cache,17);put(cache+0x10,context)
        u.mem_write(0x1a53494,bytes([debug,selection]))
        # Stop at the real producer continuation, before its store.
        result=run(0xb370fb,(mode,),STOP,extra=((R.UC_ARM_REG_R4,cache),))
        # STOP is an unqualified caller: the ordinary mode leaf has no cache access.
        expected=int((mode in (1,0x1a,0x21) and selection!=255) if debug&0x10 else enabled==1)
        assert result==(expected if debug&0x10 else 0)
        # The real BL executes; hook its continuation as the explicit boundary.
        observed.update(args=None,stop=0xb0e12e,boundary=None)
        u.reg_write(R.UC_ARM_REG_R0,mode);u.reg_write(R.UC_ARM_REG_R4,cache)
        u.reg_write(R.UC_ARM_REG_SP,STACK+0x8000);u.reg_write(R.UC_ARM_REG_LR,0xb0e12f)
        u.emu_start(0xb370fb,0xb0e12e,count=30000)
        assert u.reg_read(R.UC_ARM_REG_PC)==0xb0e12e
        assert u.reg_read(R.UC_ARM_REG_R0)==(expected if not context else 0)
        assert word(STATE+fields['parameters']+binding['cache_enabled'])==enabled
        producer+=1
    u.mem_write(0x1a53494,b'\0\0');put(cache+0x10,0)
    processing=types=lifetime=0
    getter_exception=any(w['name']=='native_parameter_cache_ID_exception' for w in gm['windows'])
    for enabled in (0,1):
        put(STATE+16,enabled);put(cache,23)
        observed.update(args=None,stop=0xb0e12e,boundary=None)
        u.reg_write(R.UC_ARM_REG_R0,1);u.reg_write(R.UC_ARM_REG_R4,cache)
        u.reg_write(R.UC_ARM_REG_SP,STACK+0x8000);u.reg_write(R.UC_ARM_REG_LR,0xb0e12f)
        u.emu_start(0xb370fb,0xb0e12e,count=30000)
        requested=12 if enabled and getter_exception else 23
        source=cache+0x28
        if getter_exception:
            # Execute the original producer's actual flag store and native
            # cache getter before the existing header bridge.
            observed['stop']=0xb0e132
            u.emu_start(0xb0e12f,0xb0e132,count=1)
            private=run(0xb0e1a5,(requested,))
            assert private==cache+8 and word(cache)==23
            source=private+0x20
        u.mem_write(FRAME,bytes(0x7000));put(FRAME+4,1);put(header+0x1f0,1);put(FRAME+0x5c04,requested)
        args=(header,source,2,3);stack=(11,12,13,14,15)
        routed(0xb0c468,args,stack)
        regs,sp,data=observed['args'];assert tuple(regs[:4])==args and data==struct.pack('<5I',*stack)
        assert sp==STACK+0x8000
        assert word(FRAME+0x5c04)==requested and word(cache)==23
        # A later global OFF must not change this already-associated header.
        put(STATE+16,0)
        for call,guard in itertools.product((0x8b5544,0x8b5fc6),(0,1)):
            args=(int(call==0x8b5fc6),guard,1,9);stack=(0,header+0x1e8,13,14,15)
            routed(call,args,stack);regs,sp,data=observed['args']
            assert tuple(regs[:4])==(args[0],0 if enabled else guard,1,9)
            assert sp==STACK+0x8000 and data==struct.pack('<5I',*stack)
            assert regs[4:12]==[0xabc00000+i for i in range(4,12)];processing+=1
        for primary,secondary,context,special,half,override,debug in itertools.product(
                (0,1),(0,1),(0,1),(0,1),(0,1),(None,0,1,2,3,4,5),(0,0x80,0x81,0x84)):
            u.mem_write(0x1aa4b4e,struct.pack('<H',half));u.mem_write(0x1ad46c1,b'\xa5')
            u.mem_write(0x1ad4270,bytes([debug]))
            stack=(int(override is not None),override or 0,special)
            observed['diagnostics'].clear()
            baseline=run(0x351a49,(primary,0,secondary,context),STOP,stack)
            diagnostics=list(observed['diagnostics']);observed['diagnostics'].clear()
            result=routed(0x8b803e,(primary,0,secondary,context),stack,((R.UC_ARM_REG_R6,header),))
            missing=not special and not primary and not secondary and context and enabled
            expected=baseline
            if missing and override is None and not debug&0x80:expected=2 if half else 1
            assert result==expected,(enabled,primary,secondary,context,special,half,override,result,expected)
            assert observed['diagnostics']==diagnostics,(override,special,diagnostics,observed['diagnostics'])
            assert bytes(u.mem_read(0x1ad46c1,1))==(b'\0' if missing else b'\xa5')
            assert u.reg_read(R.UC_ARM_REG_SP)==STACK+0x8000
            assert u.reg_read(R.UC_ARM_REG_R6)==header;types+=1
        run(0x473df5,(FRAME,));assert observed['pool']==lifetime+1
        assert word(STATE+fields['parameters']+binding['headers'])==0
        assert observed['allocated']==observed['freed'];lifetime+=1
    u.mem_write(0x1ad4270,b'\0')
    references=0
    for loaded,subtype,enabled,pressed in itertools.product((False,True),(0,13),(0,1),(0,1)):
        publish(loaded);put(STATE+16,enabled);put(FRAME+0xc,FRAME+0x100)
        u.mem_write(FRAME+0x12d,b'\0');u.mem_write(0x1a53495,b'\0')
        observed['references'].clear()
        args=(0x12345678,11,12,13)
        run(0x4b554d,args,STOP,extra=((R.UC_ARM_REG_R5,FRAME),(R.UC_ARM_REG_R6,pressed),
            (R.UC_ARM_REG_R8,123),(R.UC_ARM_REG_R9,subtype),(R.UC_ARM_REG_R10,456)),end=0x4b5576)
        assert tuple(u.reg_read(r) for r in REGS[:4])==args
        assert u.reg_read(R.UC_ARM_REG_SP)==STACK+0x8000
        expected=loaded and subtype!=13 and enabled
        assert bool(observed['references'])==bool(expected)
        if expected:
            at,values=observed['references'][0]
            assert at==(record_start if pressed else record_stop)
            assert values[:2]==[FRAME+0x100,123]
            if pressed:assert values[2]==456
        references+=1
    report=dict(camera_IO=False,installed=False,absent_module_fallback_cases=fallback,
        compiled_producer_cases=producer,processing_call_cases=processing,type_prefix_and_original_tail_cases=types,
        original_final_Drop_cases=lifetime,native_reference_gateway_cases=references,
        original_copy_and_processing_are_argument_boundaries=True,
        old_header_keeps_its_enable_after_global_OFF=True,heap_allocations=observed['allocated'],heap_releases=observed['freed'],
        native_getter_to_header_executed_without_rewriting_old_Frame_ID=getter_exception,
        physical_corruption_cause_unconfirmed=True)
    (out/'report.private.json').write_text(json.dumps(report,indent=2));return report

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('cp','controller','gateways','output'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();print(json.dumps(verify(a.cp,a.controller,a.gateways,a.output),indent=2))
