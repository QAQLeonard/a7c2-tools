"""Carry B020's captured short text through the existing style model word."""
import struct
from keystone import Ks,KS_ARCH_ARM64,KS_MODE_LITTLE_ENDIAN

HOOK=0x274c30


def build(raw):
    from io import BytesIO
    from elftools.elf.elffile import ELFFile
    raw=bytes(raw);elf=ELFFile(BytesIO(raw))
    loads=[p for p in elf.iter_segments()if p['p_type']=='PT_LOAD']
    text=next(p for p in loads if p['p_flags']==5)
    at=(text['p_vaddr']+text['p_filesz']+3)&~3
    file=text['p_offset']+at-text['p_vaddr']
    limit=min(p['p_offset']for p in loads if p['p_offset']>text['p_offset'])
    ks=Ks(KS_ARCH_ARM64,KS_MODE_LITTLE_ENDIAN)
    lines=['stp x29,x30,[sp,#-0x40]!','mov x29,sp','stp x1,x2,[sp,#16]','str x3,[sp,#32]',
        'mov x0,x20','mov w1,#0xb020','mov w2,#0','add x3,sp,#56','bl 0xc7674',
        'cbz x0,finish','mov w4,#0','mov w5,#0','loop:',
        'ldrb w2,[x0,x4]','cbz w2,complete','sub w6,w2,#65','cmp w6,#25','b.ls accepted',
        'sub w6,w2,#48','cmp w6,#9','b.hi finish','accepted:',
        'lsl w6,w4,#3','lsl w2,w2,w6','orr w5,w5,w2','add w4,w4,#1',
        'cmp w4,#4','b.lo loop','ldrb w2,[x0,#4]','cbnz w2,finish','complete:',
        'cbz w4,finish',
        'ldr w6,[x19,#0x1e4]','cbnz w6,native_names',
        'ldrb w6,[x19,#0x1e0]','cbnz w6,store_id','native_names:']
    # Original CP custom-slot metadata has a present B029=0. Its captured
    # short ID may itself be BW/FL/etc. Native short names have nonzero B029;
    # missing B029 also retains their old native path. No new marker is needed.
    for native in ['BW','FL','IN','SH','VV2','FL2','FL3']:
        value=int.from_bytes(native.encode().ljust(4,b'\0'),'little')
        lines += [f'mov w6,#{value&65535}']
        if value>>16:lines += [f'movk w6,#{value>>16},lsl #16']
        lines += ['cmp w5,w6','b.eq finish']
    lines += ['store_id:str w5,[x19,#0x1e4]','mov w2,#1','strb w2,[x19,#0x1e0]',
        'finish:ldp x1,x2,[sp,#16]','ldr x3,[sp,#32]','mov x0,x20',
        'ldp x29,x30,[sp],#0x40','ret']
    code=bytes(ks.asm(';'.join(lines),at)[0])
    if file+len(code)>limit:raise ValueError('MPR ELF alignment gap is too small')
    for s in elf.iter_sections():
        if s['sh_type']!='SHT_NOBITS' and s['sh_size'] and s['sh_offset']<file+len(code) and s['sh_offset']+s['sh_size']>file:
            raise ValueError('MPR extension overlaps '+s.name)
    if any(raw[file:file+len(code)]):raise ValueError('MPR declared ELF alignment gap is occupied')
    offset=next(p['p_offset']for p in loads if p['p_vaddr']<=HOOK<p['p_vaddr']+p['p_filesz'])+HOOK-text['p_vaddr']
    old=bytes(ks.asm('mov x0,x20',HOOK)[0])
    if raw[offset:offset+4]!=old:raise ValueError('MPR converter continuation differs')
    out=bytearray(raw);out[file:file+len(code)]=code
    out[offset:offset+4]=bytes(ks.asm(f'bl {at}',HOOK)[0])
    ph_index=next(i for i,p in enumerate(elf.iter_segments())if p['p_type']=='PT_LOAD'and p['p_flags']==5)
    ph=elf['e_phoff']+ph_index*elf['e_phentsize']
    size=file+len(code)-text['p_offset'];struct.pack_into('<2Q',out,ph+32,size,size)
    report=dict(helper=at,helper_offset=file,helper_bytes=len(code),hook=HOOK,
        elf_program_header=ph,existing_rx_extent=[text['p_filesz'],size],
        caminfo_word=0x1e4,valid_byte=0x1e0,caminfo_size_unchanged=True,
        native_strings_preserved=['BW','FL','IN','SH','VV2','FL2','FL3'],
        native_name_ids_supported_with_original_custom_B029_zero=True,
        bytes_added_to_file=0,new_PT_LOAD=False,camera_io=False)
    return bytes(out),report
