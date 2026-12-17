"""Captured photo IDs through original native playback text widgets.

All fourteen known creative-style converters keep their original icon control.
A separate native view_string is appended by the existing screen factory.
"""
import struct
from io import BytesIO
from elftools.elf.elffile import ELFFile
from keystone import Ks,KS_ARCH_ARM64,KS_MODE_LITTLE_ENDIAN

TEXT_TEMPLATE=0x02006005
TEXT_STYLE=0x0207a02e
ORIGINAL_CONVERTER=0x23d1cec
# Native Univers advance bounds, in 0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ order.
# The 34px face uses the measured 44px bounds so existing per-ID fallback
# choices stay consistent while the displayed face becomes smaller.
FONT_STYLES=[
    (0x0207a02e,34,[25,25,25,25,25,25,25,25,25,25,31,28,29,31,25,24,32,31,12,25,27,24,39,32,33,27,33,28,27,26,32,28,43,27,28,25]),
    (0x0207a012,32,[18,18,18,18,18,18,18,18,18,18,23,21,21,23,18,17,23,23,9,18,19,17,29,23,24,19,24,20,20,19,23,20,31,20,20,18]),
    (0x0207a03c,26,[15,15,15,15,15,15,15,15,15,15,18,17,17,19,15,14,19,18,7,15,16,14,23,19,19,16,20,17,16,15,19,16,25,16,17,15]),
    (0x0207a01a,24,[14,14,14,14,14,14,14,14,14,14,17,16,16,17,14,13,18,17,7,13,15,13,21,17,18,15,18,15,15,13,17,15,23,15,15,14]),
    (0x0207a03e,18,[10,10,10,10,10,10,10,10,10,10,13,12,12,13,10,10,13,13,5,10,11,10,16,13,13,11,14,11,11,10,13,11,17,11,12,10]),
]
FONT_MARKER=b'A7LFONT1'+struct.pack('<II',72,48)
# converter call, constructor, screen-create call, original count, parameter
# member, icon index, two layout GOT slots, names GOT, name-offsets GOT.
SCENES=[
    (0x1d4afdc,0x1d4aa30,0x1d4ab7c,87,0x78,29,0x5b6d9f0,0x5baa2d8,0x5b98b78,0x5b59758),
    (0x1d6446c,0x1d640e8,0x1d6422c,49,0x58,10,0x5b76868,0x5b6a7e0,0x5b7f5e8,0x5ba5ac0),
    (0x1d691b0,0x1d68e2c,0x1d68f70,43,0x50,10,0x5b4f698,0x5b82498,0x5b9b7c8,0x5bba238),
    (0x1d6f6e8,0x1d6f324,0x1d6f468,48,0x58,12,0x5b8cc38,0x5bbb000,0x5ba8d10,0x5b847e0),
    (0x1d75694,0x1d7514c,0x1d75294,78,0x70,26,0x5b74af0,0x5ba1a90,0x5ba2460,0x5ba3c40),
    (0x1d7d3d4,0x1d7cec4,0x1d7d014,77,0x70,27,0x5b967b8,0x5ba6d58,0x5b70ca8,0x5b6fc68),
    (0x1d82558,0x1d82028,0x1d82178,74,0x70,26,0x5ba1738,0x5b8c068,0x5b4fa28,0x5b8a690),
    (0x1d89628,0x1d890d8,0x1d89228,74,0x70,27,0x5ba6d30,0x5ba6068,0x5b926f0,0x5b8e410),
    (0x1d8de3c,0x1d8d90c,0x1d8da5c,74,0x70,26,0x5bb3c98,0x5ba9840,0x5ba9948,0x5b8ebb8),
    (0x1dac3b8,0x1dabe48,0x1dabf98,85,0x78,27,0x5b62a50,0x5bb1b58,0x5baf4e8,0x5b99400),
    (0x1e18994,0x1e1840c,0x1e18554,86,0x78,28,0x5b54808,0x5b76688,0x5b86e30,0x5b706b0),
    (0x1e197e8,0x1e192b8,0x1e19408,76,0x70,25,0x5b70e40,0x5b9d450,0x5bafc38,0x5b6d990),
    (0x1e1a560,0x1e1a030,0x1e1a180,76,0x70,25,0x5b77680,0x5bacab0,0x5b50118,0x5b88208),
    (0x1e45290,0x1e44d48,0x1e44e90,78,0x70,26,0x5b6ab10,0x5b5acc0,0x5b84350,0x5b4d658),
]


def font_instructions(font_table):
    return [
        f'adrp x10,{font_table&~4095}',f'add x10,x10,#{font_table&4095}',
        'font:ldr w13,[x10]','mov w11,w6','mov w14,#0',
        'glyph:and w12,w11,#255','sub w15,w12,#48','cmp w15,#9','b.ls digit',
        'sub w15,w12,#55','digit:add w15,w15,#4','ldrb w15,[x10,x15]',
        'add w14,w14,w15','lsr w11,w11,#8','cbnz w11,glyph',
        # Three pixels cover per-character advance rounding across four glyphs.
        'cmp w14,#69','b.ls chosen','add x10,x10,#40','b font',
        'chosen:str w13,[x20,#0x44]',
    ]


def identity_instructions(font_table=None):
    lines=[
        'mov w5,#-1','str w5,[x9,#0x30]',
        'add x4,x3,#4,lsl #12','ldr w4,[x4,#0x360]','cbz w4,still',
        'cmp w4,#1','b.ne native','add x4,x3,#2,lsl #12','ldrb w5,[x4,#0xf10]',
        'ldr w6,[x3,#0x2f14]','b check','still:ldrb w5,[x3,#0xd60]',
        'ldr w6,[x3,#0xd64]','check:cbz w5,native',
        'mov w4,w6','mov w7,#0','loop:and w5,w4,#255','cbz w5,complete',
        'sub w8,w5,#65','cmp w8,#25','b.ls accepted','sub w8,w5,#48','cmp w8,#9','b.hi native',
        'accepted:add w7,w7,#1','lsr w4,w4,#8','cbnz w4,loop',
        'complete:cbnz w4,native','cbz w7,native',
        'stp x29,x30,[sp,#-0x30]!','mov x29,sp','stp x19,x20,[sp,#16]',
        'mov x20,x9','str w6,[sp,#32]','str wzr,[sp,#36]',
    ]
    if font_table is not None:
        lines += font_instructions(font_table)
    return lines+[
        'mov w0,#-1','str w0,[x1,#0x3c]',
        f'mov w0,#{TEXT_TEMPLATE&65535}',f'movk w0,#{TEXT_TEMPLATE>>16},lsl #16',
        'str w0,[x20,#0x30]','add x0,x20,#0x58','mov w1,#0','bl 0x183bc74',
        'add x1,sp,#32','bl 0x17aff40',
        'ldp x19,x20,[sp,#16]','ldp x29,x30,[sp],#0x30','ret',
        f'native:b {ORIGINAL_CONVERTER}',
    ]


def append_identity(append,emit):
    table=append(b''.join(struct.pack('<I',rid)+bytes(widths)for rid,_,widths in FONT_STYLES))
    append(FONT_MARKER)
    return emit(identity_instructions(table))


def refresh_font_table(raw):
    """Refresh the declared six-slot playback font table in place."""
    raw=bytes(raw)
    if raw.count(FONT_MARKER)!=1:raise ValueError('Captured-ID font table marker differs')
    table=b''.join(struct.pack('<I',rid)+bytes(widths)for rid,_,widths in FONT_STYLES)
    offset=raw.index(FONT_MARKER)-len(table)
    first=struct.unpack_from('<I',raw,offset)[0]
    if first not in (0x0207a01c,0x0207a02c,0x0207a00c,0x0207a02e):
        raise ValueError('Captured-ID font style differs')
    if raw[offset+4:offset+len(table)]!=table[4:]:
        raise ValueError('Captured-ID font bounds differ')
    target=raw[:offset]+table+raw[offset+len(table):]
    return target,dict(font_table_offset=offset,changed_bytes=sum(a!=b for a,b in zip(raw[offset:offset+4],table[:4])),camera_io=False)


def font_hook(raw,append):
    """Place font selection in the existing model's declared RX extension."""
    raw=bytes(raw);elf=ELFFile(BytesIO(raw));ks=Ks(KS_ARCH_ARM64,KS_MODE_LITTLE_ENDIAN)
    loads=[p for p in elf.iter_segments()if p['p_type']=='PT_LOAD']
    text=next(p for p in loads if p['p_flags']==5)
    def offset(address,size=4):
        p=next(p for p in loads if p['p_vaddr']<=address and address+size<=p['p_vaddr']+p['p_filesz'])
        return p['p_offset']+address-p['p_vaddr']
    def read(address,size):
        at=offset(address,size);return raw[at:at+size]
    def branch(address,kind):
        word=struct.unpack('<I',read(address,4))[0]
        if word&0xfc000000!=kind:raise ValueError('Playback branch differs at '+hex(address))
        delta=word&0x3ffffff
        if delta&0x2000000:delta-=0x4000000
        return address+delta*4
    shared=set()
    for call,_,_,count,member,_,_,_,_,_ in SCENES:
        helper=branch(call,0x94000000)
        expected=bytes(ks.asm(f'ldr x9,[x19,#{member}];ldr x9,[x9,#{count*16+8}]',helper)[0])
        if read(helper,8)!=expected:raise ValueError('Playback scene reader differs')
        shared.add(branch(helper+8,0x14000000))
    if len(shared)!=1:raise ValueError('Playback scenes do not share one captured-ID reader')
    common=shared.pop()
    if read(common-len(FONT_MARKER),len(FONT_MARKER))==FONT_MARKER:return None
    legacy=identity_instructions()
    expected=bytes(ks.asm(';'.join(legacy),common)[0])
    if read(common,len(expected))!=expected:raise ValueError('Legacy captured-ID reader differs')
    site=common+4*legacy.index('mov w0,#-1')
    begin=append(b'',8)
    table=append(b''.join(struct.pack('<I',rid)+bytes(widths)for rid,_,widths in FONT_STYLES))
    wrapper=append(b'',4)
    if not -(1<<27)<=wrapper-site<(1<<27):raise ValueError('Playback font branch exceeds native range')
    lines=font_instructions(table)+['mov w0,#-1',f'b {site+4}']
    code=bytes(ks.asm(';'.join(lines),wrapper)[0]);append(code,4)
    return dict(site=site,wrapper=wrapper,before=read(site,4).hex(),
        section_address=begin,section_bytes=wrapper+len(code)-begin,
        scene_count=len(SCENES),native_rectangle=[72,48],
        font_pixels=[size for _,size,_ in FONT_STYLES],camera_io=False)


def build(raw,*,adaptive_fonts=True):
    raw=bytes(raw);elf=ELFFile(BytesIO(raw))
    loads=[p for p in elf.iter_segments()if p['p_type']=='PT_LOAD']
    text=next(p for p in loads if p['p_flags']==5)
    rw=next(p for p in loads if p['p_flags']==6)
    start=(text['p_vaddr']+text['p_filesz']+7)&~7
    bss_start=(rw['p_vaddr']+rw['p_memsz']+7)&~7
    bss_end=bss_start;payload=bytearray();pointers={};profiles=[]
    ks=Ks(KS_ARCH_ARM64,KS_MODE_LITTLE_ENDIAN)
    def offset(va):
        p=next(p for p in loads if p['p_vaddr']<=va<p['p_vaddr']+p['p_filesz'])
        return p['p_offset']+va-p['p_vaddr']
    def read(va,n):return raw[offset(va):offset(va)+n]
    def reserve(n):
        nonlocal bss_end
        va=bss_end;bss_end=(va+n+7)&~7;return va
    def append(data,alignment=8):
        payload.extend(bytes((-(start+len(payload)))%alignment))
        va=start+len(payload);payload.extend(data);return va
    def emit(lines):return append(bytes(ks.asm(';'.join(lines),(start+len(payload)+3)&~3)[0]),4)
    def pointer(got,value):
        if got in pointers and pointers[got]!=value:raise ValueError('Shared AP layout pointer has conflicting ownership')
        pointers[got]=value
    config_table=append(bytes(48*len(SCENES)))
    suffix=b'A7LookPhotoID\0';suffix_address=append(suffix)
    for index,(call,ctor,create,n,member,icon,g1,g2,gn,gi)in enumerate(SCENES):
        sources=[struct.unpack('<Q',read(g,8))[0]for g in [g1,g2]]
        names_source=struct.unpack('<Q',read(gn,8))[0]
        indices_source=struct.unpack('<Q',read(gi,8))[0]
        indices=struct.unpack('<'+'I'*n,read(indices_source,n*4))
        control=read(names_source+indices[icon],256).split(b'\0')[0]
        if b'Creativestyle'not in control:raise ValueError('AP creative-style control differs')
        for src in sources:
            rows=read(src,n*52)
            if len(rows)!=n*52 or any(struct.unpack_from('<H',rows,j*52+0x26)[0]!=j for j in range(n)):
                raise ValueError('AP native layout indices differ')
            if struct.unpack_from('<I',rows,icon*52)[0]!=0:raise ValueError('AP creative-style control is not an icon')
        length=max(k+len(read(names_source+k,256).split(b'\0')[0])+1 for k in indices)
        tables=[reserve((n+1)*52)for _ in sources]
        names=reserve(length+len(suffix));name_indices=reserve((n+1)*4)
        for got,va in zip([g1,g2,gn,gi],tables+[names,name_indices]):pointer(got,va)
        config=config_table+index*48
        struct.pack_into('<12I',payload,config-start,n,icon,sources[0],tables[0],sources[1],tables[1],
            names_source,names,length,indices_source,name_indices,ctor+4)
        profiles.append(dict(call=call,constructor=ctor,screen_creation_call=create,
            original_count=n,count=n+1,text_index=n,param_member=member,icon_index=icon,
            original_layouts=sources,layouts=tables,names=names,name_indices=name_indices,
            original_names=names_source,original_name_indices=indices_source,names_length=length,config=config,
            text_resource=TEXT_TEMPLATE,text_style=TEXT_STYLE,
            native_text_factory=0x17cb094,text_parameter_bytes=0x628,text_widget_aligned_pool_bytes=0xa80))
    common_id=append_identity(append,emit)if adaptive_fonts else emit(identity_instructions())
    canonical=0x40638d8+30*52
    initializer_page=((start+len(payload)+3)&~3)&~4095
    initialize=emit([
        'stp x29,x30,[sp,#-0x90]!','mov x29,sp','stp x19,x20,[sp,#16]','stp x21,x22,[sp,#32]',
        'stp x23,x24,[sp,#48]','stp x0,x1,[sp,#64]','stp x2,x3,[sp,#80]','stp x4,x5,[sp,#96]','stp x6,x7,[sp,#112]',
        f'adrp x23,{initializer_page}',f'mov w9,#{initializer_page&65535}',f'movk w9,#{initializer_page>>16},lsl #16','sub x23,x23,x9',
        'mov x19,x8','ldr w21,[x19]','mov w9,#52','mul w21,w21,w9','mov x20,#8',
        'table: add x22,x19,x20','ldp w1,w0,[x22]','add x1,x1,x23','add x0,x0,x23','mov x2,x21','bl 0x165d3e0',
        'add x22,x0,x21','mov x0,x22',f'mov w1,#{canonical&65535}',f'movk w1,#{canonical>>16},lsl #16',
        'add x1,x1,x23','mov w2,#52','bl 0x165d3e0','mov w9,#-1','str w9,[x22,#4]',
        f'mov w9,#{TEXT_STYLE&65535}',f'movk w9,#{TEXT_STYLE>>16},lsl #16','str w9,[x22,#0x10]',
        'ldr w9,[x19]','strh w9,[x22,#0x26]','ldr w10,[x19,#4]','mov w11,#52','mul w10,w10,w11',
        'ldr w11,[x19,x20]','add x11,x11,x23','add x11,x11,x10','ldr x10,[x11,#0x28]','str x10,[x22,#0x28]',
        'ldrh w10,[x11,#0x30]','strh w10,[x22,#0x30]','add x20,x20,#8','cmp x20,#24','b.ne table',
        'ldp w1,w0,[x19,#24]','add x1,x1,x23','add x0,x0,x23','ldr w2,[x19,#32]','bl 0x165d3e0',
        'ldr w2,[x19,#32]','add x0,x0,x2',f'adrp x1,{suffix_address&~4095}',f'add x1,x1,#{suffix_address&4095}',f'mov w2,#{len(suffix)}','bl 0x165d3e0',
        'ldr w1,[x19,#36]','ldr w0,[x19,#40]','add x1,x1,x23','add x0,x0,x23','ldr w2,[x19]','lsl x2,x2,#2','bl 0x165d3e0',
        'ldr w9,[x19]','ldr w10,[x19,#32]','str w10,[x0,x9,lsl #2]',
        'ldr w8,[x19,#44]','add x8,x8,x23','ldp x0,x1,[sp,#64]','ldp x2,x3,[sp,#80]','ldp x4,x5,[sp,#96]','ldp x6,x7,[sp,#112]',
        'ldp x19,x20,[sp,#16]','ldp x21,x22,[sp,#32]','ldp x23,x24,[sp,#48]','ldp x29,x30,[sp],#0x90',
        'stp x29,x30,[sp,#-0x40]!','br x8'])
    creation=emit([
        'stp x29,x30,[sp,#-0x60]!','mov x29,sp',
        'stp x0,x1,[x29,#16]','stp x2,x3,[x29,#32]',
        'stp x4,x5,[x29,#48]','stp x6,x7,[x29,#64]','str x8,[x29,#80]',
        'add x9,x3,#16','and x9,x9,#0xfffffffffffffff0','sub sp,sp,x9',
        'mov x0,sp','mov x1,x5','mov x2,x3','bl 0x165d3e0',
        'ldr x3,[x29,#40]','strb wzr,[sp,x3]',
        'ldp x0,x1,[x29,#16]','ldp x2,x3,[x29,#32]',
        'ldp x4,x5,[x29,#48]','ldp x6,x7,[x29,#64]',
        'mov x5,sp','add x3,x3,#1','ldr x8,[x29,#80]','blr x8',
        'mov sp,x29','ldp x29,x30,[sp],#0x60','ret'])
    for p in profiles:
        p['helper']=emit([f'ldr x9,[x19,#{p["param_member"]}]',f'ldr x9,[x9,#{p["text_index"]*16+8}]',f'b {common_id}'])
        p['initialize']=emit([f'adrp x8,{p["config"]&~4095}',f'add x8,x8,#{p["config"]&4095}',f'b {initialize}'])
    file=text['p_offset']+start-text['p_vaddr']
    limit=min(p['p_offset']for p in loads if p['p_offset']>text['p_offset'])
    if file+len(payload)>limit:raise ValueError('AP original RX alignment gap is too small')
    for s in elf.iter_sections():
        if s['sh_type']!='SHT_NOBITS'and s['sh_size']and s['sh_offset']<file+len(payload)and s['sh_offset']+s['sh_size']>file:
            raise ValueError('AP extension overlaps '+s.name)
    if any(raw[file:file+len(payload)]):raise ValueError('AP original alignment gap is occupied')
    out=bytearray(raw);out[file:file+len(payload)]=payload
    def replace_instruction(va,before,after):
        old=bytes(ks.asm(before,va)[0]);new=bytes(ks.asm(after,va)[0]);off=offset(va)
        if raw[off:off+len(old)]!=old:raise ValueError('AP original instruction differs at '+hex(va))
        out[off:off+len(old)]=new
    for p in profiles:
        replace_instruction(p['call'],f'bl {ORIGINAL_CONVERTER}',f'bl {p["helper"]}')
        replace_instruction(p['constructor'],'stp x29,x30,[sp,#-0x40]!',f'b {p["initialize"]}')
        replace_instruction(p['screen_creation_call'],'blr x8',f'bl {creation}')
    found=set()
    for sec in elf.iter_sections():
        if sec['sh_type']!='SHT_RELA':continue
        for i,(va,info_word,_) in enumerate(struct.iter_unpack('<QQq',sec.data())):
            if va in pointers:
                if info_word&0xffffffff!=1027:raise ValueError('AP layout pointer is not relative')
                value=pointers[va]
                struct.pack_into('<Q',out,offset(va),value)
                struct.pack_into('<q',out,sec['sh_offset']+i*sec['sh_entsize']+16,value)
                found.add(va)
    if found!=set(pointers):raise ValueError('AP layout pointer relocation missing')
    ti=next(i for i,p in enumerate(elf.iter_segments())if p['p_type']=='PT_LOAD'and p['p_flags']==5)
    ri=next(i for i,p in enumerate(elf.iter_segments())if p['p_type']=='PT_LOAD'and p['p_flags']==6)
    size=file+len(payload)-text['p_offset']
    struct.pack_into('<2Q',out,elf['e_phoff']+ti*elf['e_phentsize']+32,size,size)
    struct.pack_into('<Q',out,elf['e_phoff']+ri*elf['e_phentsize']+40,bss_end-rw['p_vaddr'])
    return bytes(out),dict(status='NATIVE_TEXT_SCENES_BUILT',camera_io=False,scene_count=len(profiles),scenes=profiles,
        common_ID_helper=common_id,common_initializer=initialize,screen_creation_wrapper=creation,
        extension_bytes=len(payload),declared_BSS_extension=[bss_start,bss_end],new_BSS_bytes=bss_end-bss_start,
        original_icon_logic_for_factory_photos=True,text_resource=TEXT_TEMPLATE,text_style=TEXT_STYLE,
        presenter_count_unchanged=True,presenter_flags_unchanged=True,
        temporary_flags_lifetime='native create_screen call only',original_file_size_preserved=len(out)==len(raw),
        new_PT_LOAD=False)
