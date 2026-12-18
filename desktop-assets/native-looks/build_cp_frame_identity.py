"""Function-scoped4.11 Frame identity overlay; preserve resident code and data."""
from pathlib import Path
import json,os,subprocess,sys,struct
from types import SimpleNamespace
ROOT=Path(__file__).resolve().parent


def build(zig,source,output,custom_slots=6,*,_reference_only=False):
    args=SimpleNamespace(zig=Path(zig),cp=Path(source),output=Path(output),slots=custom_slots)
    OUT=args.output
    sys.path.insert(0,str(ROOT))
    from support.build import compile_shared
    from support.elf import codegen_flags,check_integer_isa
    from elftools.elf.elffile import ELFFile
    from keystone import Ks,KS_ARCH_ARM,KS_MODE_ARM
    
    OUT.mkdir(exist_ok=False)
    zig=args.zig
    contract=json.loads((ROOT/'fixed-sections/layout.json').read_text())
    bias=0x2700400-0x10000
    from looktool.fixedbank import startup_copies
    cp=args.cp.read_bytes()
    copies=startup_copies(cp)
    program=[r for r in copies if r['destination']==0x2700000]
    if len(program)!=1:raise ValueError('Expected the existing4.11 program copy')
    original_length=program[0]['bytes']
    if original_length<0x152d6:raise ValueError('The required4.11 resident functions are not in the copied source')
    append_start=(original_length+255)&~255
    # The existing header bridge tail-branches to its owned appended function.
    # Reuse that declaration when updating a previously installed ID overlay.
    header=bias+contract['legacy_functions']['pc_native_header_parameter']['address']
    header_at=0xa400+header-0x2700000
    instruction=struct.unpack_from('<I',cp,header_at)[0]
    reused=False
    if instruction&0xff000000==0xea000000:
        displacement=instruction&0xffffff
        if displacement&0x800000:displacement-=0x1000000
        target=header+8+4*displacement
        append_start=target-0x2700000-0x300
        if append_start&255 or not 0x152d6<=append_start<original_length:
            raise ValueError('Existing Frame ID bridge is outside its code-copy extent')
        reused=True
    append_shift=append_start-0x15300
    sources=[ROOT/'cp_parameter_bindings.c',ROOT/'cp_native_parameter_bridge.c']
    objects=[]
    for source in sources:
        obj=OUT/(source.stem+'.o')
        cmd=[str(zig),'cc','-target','arm-linux-gnueabi',*codegen_flags('arm'),'-O2','-g',
             '-fvisibility=hidden','-ffunction-sections','-fdata-sections','-fPIC','-ffreestanding',
             '-fno-builtin','-fno-stack-protector','-fno-unwind-tables','-fno-asynchronous-unwind-tables',
             '-DA7LOOK_CUSTOM_SLOTS='+str(args.slots),
             '-I'+str(ROOT),'-c',str(source),'-o',str(obj)]
        done=subprocess.run(cmd,capture_output=True,text=True)
        if done.returncode:raise RuntimeError(done.stderr)
        objects.append(obj)
    slots=[dict(r,address=r['address']+bias) for r in contract['legacy_code']
           if r['object'] in [p.name for p in objects]]
    new=[('bind_object',0x24f00,0x300),('pc_native_header_look_parameter',0x25200,0x180),
         ('pc_parameter_bind_look_id',0x25380,0x20),('pc_parameter_read_look_id',0x253a0,0xa0)]
    new=[(name,at+append_shift,size)for name,at,size in new]
    slots += [dict(section='.text.'+name,address=bias+at,capacity=size,kind='code')for name,at,size in new]
    script=OUT/'overlay.ld'
    lines=['PHDRS { code PT_LOAD FLAGS(5); meta PT_LOAD FLAGS(4); dynamic PT_DYNAMIC; }','SECTIONS {']
    for n,row in enumerate(sorted(slots,key=lambda r:r['address'])):
        name='.text.id_'+str(n)
        lines += [f'{name} {row["address"]:#x} : {{ KEEP(*({row["section"]})) }} :code',
                  f'ASSERT(SIZEOF({name}) <= {row["capacity"]}, "Capacity: {row["section"]}")']
        row['output_section']=name
    lines += ['.text.unassigned 0x2800000 : { *(.text*) } :code',
              '.rodata.unassigned : { *(.rodata*) } :code',
              'ASSERT(SIZEOF(.text.unassigned) == 0, "Unassigned identity code")',
              'ASSERT(SIZEOF(.rodata.unassigned) == 0, "Unassigned identity data")',
              '.dynsym : { *(.dynsym) } :meta', '.gnu.hash : { *(.gnu.hash) } :meta',
              '.hash : { *(.hash) } :meta', '.dynstr : { *(.dynstr) } :meta',
              '.ARM.exidx : { *(.ARM.exidx*) } :meta', '.dynamic : { *(.dynamic) } :meta :dynamic','}']
    for name,row in contract['legacy_functions'].items():
        if name not in [r['section'].removeprefix('.text.') for r in slots]:
            lines.append(f'PROVIDE_HIDDEN({name} = {bias+row["address"]:#x});')
    script.write_text('\n'.join(lines))
    elf=OUT/'frame-id.elf'
    compile_shared(zig,'arm',elf,objects,optimization='-O2',extra_flags=['-Wl,-T,'+str(script),'-Wl,-z,max-page-size=4096'])
    selected={'pc_parameter_bind_header','pc_parameter_bind_auxiliary','pc_parameter_bind_display',
              'pc_native_header_parameter',*[r[0]for r in new]}
    target=bytearray(cp);patches=[];symbols={}
    if _reference_only:return dict(elf=str(elf),append_start=append_start)
    previous=None
    if reused:
        from looktool.fixedbank import parse,extract_cp
        prior_slots=parse(extract_cp(cp))['count']
        prior=build(zig,args.cp,OUT/'previous',prior_slots,_reference_only=True)
        previous=ELFFile(__import__('io').BytesIO(Path(prior['elf']).read_bytes()))
    with elf.open('rb') as stream:
        e=ELFFile(stream);check_integer_isa(e,'arm')
        symbols={s.name:s['st_value'] for s in e.get_section_by_name('.symtab').iter_symbols() if s['st_info']['type']=='STT_FUNC'}
        for row in slots:
            name=row['section'].removeprefix('.text.')
            if name not in selected:continue
            section=e.get_section_by_name(row['output_section']);payload=section.data();at=row['address']
            assert payload and len(payload)<=row['capacity']
            if reused:
                pos=0xa400+at-0x2700000
                old=previous.get_section_by_name(row['output_section']).data()
                if cp[pos:pos+len(old)]!=old:
                    raise ValueError('Existing Frame ID function differs: '+name)
                if len(payload)>len(old)and any(cp[pos+len(old):pos+len(payload)]):
                    raise ValueError('Larger Frame ID function overlaps an occupied remainder')
                if len(payload)<len(old):payload+=bytes(len(old)-len(payload))
            elif name in [r[0]for r in new]:
                assert at>=0x2700000+original_length
                assert 0xa400+at-0x2700000+len(payload)<=0x20000
                pos=0xa400+at-0x2700000
                assert not any(cp[pos:pos+len(payload)]),'Declared source remainder has another occupant'
            else:pos=0xa400+at-0x2700000
            patches.append(dict(function=name,runtime=at,offset=pos,before=cp[pos:pos+len(payload)].hex(),after=payload.hex()))
            target[pos:pos+len(payload)]=payload
    new_length=max(original_length,max(bias+at+size-0x2700000 for name,at,size in new))
    assert new_length<=0x20000-0xa400
    ks=Ks(KS_ARCH_ARM,KS_MODE_ARM)
    length=program[0]['length_words']
    for key,half,mnemonic in [('low',new_length&65535,'movw'),('high',new_length>>16,'movt')]:
        offset=length[key]
        payload=bytes(ks.asm(f'{mnemonic} r2,#{half}',addr=0x108000+offset)[0])
        old=cp[offset:offset+4];target[offset:offset+4]=payload
        patches.append(dict(function='existing_code_copy_length',offset=offset,before=old.hex(),after=payload.hex()))
    inverse=bytearray(target)
    for p in reversed(patches):inverse[p['offset']:p['offset']+len(bytes.fromhex(p['before']))]=bytes.fromhex(p['before'])
    assert inverse==cp
    (OUT/'cpapp-b.frame-id.bin').write_bytes(target)
    report=dict(status='BUILT',source=str(args.cp),camera_io=False,
                custom_slots=args.slots,
                original_code_copy_bytes=original_length,new_code_copy_bytes=new_length,
                existing_Frame_ID_functions_replaced_in_place=reused,
                fixed_data_and_state_copies_unchanged=True,source_code_limit=0x20000,
                unchanged_functions_not_overwritten=True,exact_inverse=True,
                symbols={name:symbols[name]for name in selected},patches=patches)
    (OUT/'overlay.json').write_text(json.dumps(report,indent=2))
    return report


if __name__=='__main__':
    import argparse
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--zig',type=Path,required=True)
    parser.add_argument('--cp',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--slots',type=int,choices=range(6,19),default=6)
    a=parser.parse_args();report=build(a.zig,a.cp,a.output,a.slots)
    print(json.dumps({k:v for k,v in report.items()if k not in ('symbols','patches')},indent=2))
