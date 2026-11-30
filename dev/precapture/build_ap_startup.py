"""Use AP DT_INIT to chain original init then load the resident companion.

Only existing RX padding is extended. No new ELF dependency/string table,
RW/BSS relocation, rootfs init change, WBI change or device operation.
"""
import io,struct
from elftools.elf.elffile import ELFFile
from keystone import Ks,KS_ARCH_ARM64,KS_MODE_LITTLE_ENDIAN

def patch(raw,layout):
    e=ELFFile(io.BytesIO(raw));segments=list(e.iter_segments())
    ri,rx=next((i,s)for i,s in enumerate(segments)if s['p_type']=='PT_LOAD'and s['p_flags']==5)
    dynamic=e.get_section_by_name('.dynamic');init=None
    for i,tag in enumerate(dynamic.iter_tags()):
        if tag.entry.d_tag=='DT_INIT':init=(dynamic['sh_offset']+16*i+8,tag.entry.d_val)
    if init is None:raise ValueError('AP native initialization entry absent')
    plt=e.get_section_by_name('.plt');rp=e.get_section_by_name('.rela.plt');sy=e.get_section(rp['sh_link'])
    imports={sy.get_symbol(r['r_info_sym']).name:plt['sh_addr']+32+16*i for i,r in enumerate(rp.iter_relocations())}
    start=(rx['p_filesz']+15)&~15;name=start+64
    path=b'/usr/lib/a7c2-tools/precapture/binding.so\0'
    k=Ks(KS_ARCH_ARM64,KS_MODE_LITTLE_ENDIAN)
    asm=lambda text,at:bytes(k.asm(text,addr=at)[0])
    code=asm(';'.join(('stp x29,x30,[sp,#-16]!','mov x29,sp',f'bl {init[1]:#x}',
        f'adrp x0,{name&~4095:#x}',f'add x0,x0,#{name&4095}','mov x1,#2',
        f'bl {imports["dlopen"]:#x}','ldp x29,x30,[sp],#16','ret')),start)
    payload=code+bytes(name-start-len(code))+path;end=start+len(payload)
    if any(raw[start:end]):raise ValueError('AP initialization extension occupied')
    for pagesize in(4096,65536):
        if (end+pagesize-1)//pagesize!=(rx['p_filesz']+pagesize-1)//pagesize:
            raise ValueError('AP initialization extension crosses mapping-page extent')
    writes=[(start,payload),(init[0],struct.pack('<Q',start))]
    for extra in(32,40):writes.append((e['e_phoff']+ri*e['e_phentsize']+extra,struct.pack('<Q',end)))
    target=bytearray(raw)
    for at,data in writes:target[at:at+len(data)]=data
    result=dict(layout)
    result['windows']=[dict(w)for w in layout['windows']]
    for at,data in writes:
        existing=next((w for w in result['windows']if w['offset']==at),None)
        if existing:existing['after']=data.hex()
        else:result['windows'].append(dict(offset=at,before=raw[at:at+len(data)].hex(),after=data.hex()))
    result['ordinary_startup']=dict(original_init=init[1],entry=start,dlopen_PLT=imports['dlopen'],
        library=path[:-1].decode(),constructor_wait=False,original_init_first=True,
        rootfs_or_WBI_changed=False,RAM_restore_retains_process_binding=True)
    return bytes(target),result
