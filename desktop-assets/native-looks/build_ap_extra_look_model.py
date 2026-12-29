"""Build the seventh-look native model component, without installing it."""
import argparse,json,subprocess,struct
from pathlib import Path
from io import BytesIO
from elftools.elf.elffile import ELFFile


def compiler_layout(command,output,source,elf,config):
    """Read compiler-owned offsets and linked symbols without executing code."""
    members=dict(operations='operations',notices='notices',flag_table='flag_table',
        current_look_flags='current_look_flags',current_look_range='current_look_range',
        journal_formats='journal_formats',journal_count='journal_count',
        live_fields='live',setting_fields='setting',exclusion_storage='exclusion_rows',
        range_fields='range_fields',full_fields='full_shadow',alternate_fields='alternate_shadow',
        codec_fields='codec_fields',temporary_setting='temporary_setting',menu_items='menu_items',
        values='values',descriptors='descriptors',unavailable_descriptor='unavailable_descriptor')
    native_enums='-DA7LOOK_NATIVE_ENUMS=1'in command
    if native_enums:
        members.update(enum_ranges='enum_ranges',enum_vectors='enum_vectors')
    probe=output/'layout.c';obj=output/'layout.o'
    expressions=['__builtin_offsetof(__typeof__(model),'+name+')'for name in members.values()]
    if native_enums:expressions.append('sizeof(model.enum_vectors[0])')
    expressions+=['sizeof(model)','sizeof(model.values[0])','sizeof(model.descriptors[0])']
    probe.write_text('#include "'+source.as_posix()+'"\n'+
        'const u64 a7look_compiler_layout[]={'+','.join(expressions)+'};\n')
    arguments=[str(command[0]),'cc','-target','aarch64-linux-gnu','-ffreestanding','-Oz',
        '-DA7LOOK_CUSTOM_SLOTS='+str(config.slots),'-c',str(probe),'-o',str(obj)]
    arguments.append(next(a for a in command if a.startswith('-DA7LOOK_NATIVE_ENUMS=')))
    done=subprocess.run(arguments,capture_output=True,text=True)
    (output/'layout-compile.log').write_text(done.stdout+done.stderr)
    if done.returncode:raise RuntimeError(done.stderr)
    layout_elf=ELFFile(BytesIO(obj.read_bytes()))
    table=layout_elf.get_section_by_name('.symtab')
    symbol=next(s for s in table.iter_symbols()if s.name=='a7look_compiler_layout')
    section=layout_elf.get_section(symbol['st_shndx'])
    values=struct.unpack_from('<'+str(len(expressions))+'Q',section.data(),symbol['st_value'])
    debug_file=output/'symbols.elf';arguments=list(command)
    arguments[arguments.index('-o')+1]=str(debug_file);arguments.append('-g')
    done=subprocess.run(arguments,capture_output=True,text=True)
    (output/'symbols-compile.log').write_text(done.stdout+done.stderr)
    if done.returncode:raise RuntimeError(done.stderr)
    debug=ELFFile(BytesIO(debug_file.read_bytes()))
    # Debug line information can change scheduling, but only addresses are
    # consumed here. The executable model remains the original stripped ELF.
    for name in ('.text','.rodata','.data','.bss'):
        before=elf.get_section_by_name(name);after=debug.get_section_by_name(name)
        if before is None and after is None:continue
        if before['sh_addr']!=after['sh_addr']or before['sh_size']!=after['sh_size']:
            raise ValueError('Compiler symbol probe changed native data addresses')
    symbols={s.name:(s['st_value'],s['st_size'])for s in debug.get_section_by_name('.symtab').iter_symbols()}
    for symbol in elf.get_section_by_name('.dynsym').iter_symbols():
        if symbol['st_info']['type']=='STT_FUNC' and symbol['st_value']:
            if symbols.get(symbol.name)!=(symbol['st_value'],symbol['st_size']):
                raise ValueError('Compiler symbol probe changed function addresses')
    base,size=symbols['model']
    if values[-3]!=size:raise ValueError('Compiler model size differs')
    fields={name:base+value for name,value in zip(members,values)}
    if native_enums:
        fields['enum_vector_bytes']=values[-4]
        fields['enum_sources']=symbols['enum_sources'][0]
        fields['enum_source_count']=symbols['enum_sources'][1]//16
    fields['values']=[fields['values']+f*values[-2]for f in range(config.fields)]
    fields['descriptors']=[fields['descriptors']+f*values[-1]for f in range(config.fields)]
    fields['attributes']=[config.attribute(f)for f in range(config.fields)]
    fields['current_look_callback']=symbols['a7look_model_current_look_option19'][0]
    if config.slots>7:
        fields['current_look_callbacks']=[symbols['extra_option'+str(n)][0]for n in range(config.extras)]
    return fields


def native_dispatch_windows(raw,operations,maximum=0x37a8,notices=None,flags=None,*,_inverse_plan=False):
    """Exact native table/limit changes; caller owns component initialization."""
    from keystone import Ks,KS_ARCH_ARM64,KS_MODE_LITTLE_ENDIAN
    ks=Ks(KS_ARCH_ARM64,KS_MODE_LITTLE_ENDIAN)
    elf=ELFFile(BytesIO(raw));loads=[p for p in elf.iter_segments()if p['p_type']=='PT_LOAD']
    def offset(va):
        p=next(p for p in loads if p['p_vaddr']<=va<p['p_vaddr']+p['p_filesz'])
        return p['p_offset']+va-p['p_vaddr']
    windows=[]
    def instruction(at,before,after):
        old=bytes(ks.asm(before,at)[0]);new=bytes(ks.asm(after,at)[0]);pos=offset(at)
        if len(old)!=len(new) or not _inverse_plan and raw[pos:pos+len(old)]!=old:
            raise ValueError('Native model dispatch differs at '+hex(at))
        windows.append(dict(address=at,offset=pos,before=old.hex(),after=new.hex()))
    for at,use,reg in [(0x2ae0044,0x2ae0048,'x1'),(0x2ae005c,0x2ae0060,'x1'),
                       (0x2ae0078,0x2ae007c,'x1'),(0x2ae0094,0x2ae0098,'x1'),
                       (0x2ae00b0,0x2ae00b4,'x2'),(0x2ae00e0,0x2ae00e8,'x22')]:
        instruction(at,f'adrp {reg},0x571a000',f'adrp {reg},{operations&~4095}')
        instruction(use,f'add {reg},{reg},#0x560',f'add {reg},{reg},#{operations&4095}')
    instruction(0x2f3a26c,'mov w0,#0x379c',f'mov w0,#{maximum}')
    if notices is not None:
        for at,use,reg in [(0x28bb09c,0x28bb0a0,'x1'),(0x28bb0b4,0x28bb0b8,'x1'),
                           (0x28bb0d0,0x28bb0d4,'x1'),(0x28bb0ec,0x28bb0f0,'x1'),
                           (0x28bb108,0x28bb10c,'x2'),(0x28bb128,0x28bb12c,'x2')]:
            instruction(at,f'adrp {reg},0x5584000',f'adrp {reg},{notices&~4095}')
            instruction(use,f'add {reg},{reg},#0xc38',f'add {reg},{reg},#{notices&4095}')
    if flags is not None:
        for at,use in [(0x28bb154,0x28bb158),(0x28bb1a8,0x28bb1b0),
                       (0x28bb424,0x28bb428),(0x28bb470,0x28bb474),
                       (0x28bb638,0x28bb63c)]:
            instruction(at,'adrp x0,0x562c000',f'adrp x0,{flags&~4095}')
            instruction(use,'add x0,x0,#0x50',f'add x0,x0,#{flags&4095}')
        for at in [0x28bb144,0x28bb180]:
            instruction(at,'mov x3,#0x379c',f'mov x3,#{maximum}')
        for at,reg in [(0x28bb418,'x2'),(0x28bb464,'x3'),(0x28bb62c,'x2')]:
            instruction(at,f'mov {reg},#0x379c',f'mov {reg},#{maximum}')
    return windows


def build(zig,output,address,slots=7,*,native_enums=True):
    from ap_extra_look_layout import LookLayout
    config=LookLayout(slots)
    output=Path(output);output.mkdir(parents=True,exist_ok=False)
    source=Path(__file__).with_name('ap_extra_look_model.c')
    script=output/'model.ld'
    data_alignment='. = ALIGN(65536); 'if slots==7 else'. = ALIGN(. + 65536,65536); '
    script.write_text('PHDRS { code PT_LOAD FLAGS(5); data PT_LOAD FLAGS(6); '
        'dynamic PT_DYNAMIC FLAGS(6); } SECTIONS { . = '+hex(address)+'; '
        '.text : { *(.text*) } :code .rodata : { *(.rodata*) } :code '
        '.dynsym : { *(.dynsym) } :code .gnu.hash : { *(.gnu.hash) } :code '
        '.hash : { *(.hash) } :code .dynstr : { *(.dynstr) } :code '+
        data_alignment+'.data : { *(.data*) } :data '
        '.dynamic : { *(.dynamic) } :data :dynamic .got : { *(.got*) } :data '
        '.bss : { *(.bss*) *(COMMON) } :data }\n')
    destination=output/'model.elf'
    cmd=[str(zig),'cc','-target','aarch64-linux-gnu','-shared','-fPIC',
        '-ffreestanding','-fno-builtin','-fno-stack-protector','-fvisibility=hidden',
        '-fno-unwind-tables','-fno-asynchronous-unwind-tables','-Oz','-nostdlib',
        '-Wl,-T,'+str(script),'-Wl,-Bsymbolic','-Wl,--no-undefined',
        '-Wl,-z,max-page-size=65536','-o',str(destination),str(source)]
    cmd.insert(4,'-DA7LOOK_CUSTOM_SLOTS='+str(slots))
    cmd.insert(4,'-DA7LOOK_NATIVE_ENUMS='+str(int(native_enums)))
    if slots>7:cmd.insert(4,'-fno-jump-tables')
    done=subprocess.run(cmd,capture_output=True,text=True)
    (output/'compile.log').write_text(done.stdout+done.stderr)
    if done.returncode:raise RuntimeError(done.stderr)
    blob=destination.read_bytes();elf=ELFFile(BytesIO(blob))
    symbol_table=elf.get_section_by_name('.symtab') or elf.get_section_by_name('.dynsym')
    symbols={s.name:int(s['st_value'])for s in symbol_table.iter_symbols()
             if s['st_value'] and s.name.startswith('a7look_model_')}
    undefined=[s.name for s in elf.get_section_by_name('.dynsym').iter_symbols()
               if s.name and s['st_shndx']=='SHN_UNDEF']
    if undefined:raise ValueError('Unexpected external symbols: '+repr(undefined))
    layout=compiler_layout(cmd,output,source,elf,config)
    report=dict(status='COMPONENT_BUILT',camera_io=False,AP_ELF_integration=False,
        slots=slots,native_enums=native_enums,native_prefix_model_items=18,new_model_items=config.models,
        original_model_arrays_retained=True,component_fields_per_family=config.extras,family_count=11,
        original_attribute_count=0x379d,undefined_attribute=0x379e,
        extra_attributes=layout['attributes'],
        symbols=symbols,layout=layout,bytes=len(blob),loads=[{k:int(p[k])for k in
            ['p_offset','p_vaddr','p_filesz','p_memsz','p_flags']}for p in elf.iter_segments()if p['p_type']=='PT_LOAD'])
    (output/'model.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report,indent=2))
    return report


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--zig',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    p.add_argument('--address',type=lambda s:int(s,0),default=0xb000000)
    p.add_argument('--slots',type=int,default=7,choices=range(7,19))
    a=p.parse_args();build(a.zig,a.output,a.address,a.slots)
