"""Read the native seventh-look model and its ELF-owned entry wrappers."""
from io import BytesIO
import struct

MENU_COUNT=0x5a2fe34
CONVERTER=0x35287f0


def inspect(ap):
    if not ap.startswith(b'\x7fELF'):
        return None
    from elftools.elf.elffile import ELFFile
    from .fixedlookscode import asm
    elf=ELFFile(BytesIO(ap))
    hooks=elf.get_section_by_name('.a7look.hooks')
    data=elf.get_section_by_name('.a7look.bss')
    if hooks is None and data is None:return None
    if hooks is None or data is None or hooks['sh_flags']&6!=6:
        raise ValueError('Native extra-look ELF sections missing')
    def read(address,count):
        for segment in elf.iter_segments():
            if segment['p_type']=='PT_LOAD' and segment['p_vaddr']<=address and address+count<=segment['p_vaddr']+segment['p_filesz']:
                at=segment['p_offset']+address-segment['p_vaddr']
                return ap[at:at+count]
        raise ValueError('Native extra-look instruction outside file LOAD')
    slots=struct.unpack('<I',read(MENU_COUNT,4))[0]-13
    if not 7<=slots<=18:
        raise ValueError('Native extra-look menu count differs')
    extras=slots-6
    shared_label=read(0x1b5cd7c,4)
    legacy_label=asm(['b 0x3528840'],0x1b5cd7c)
    connected_label=asm(['b 0x352883c'],0x1b5cd7c)
    if shared_label not in (legacy_label,connected_label):
        raise ValueError('Native extra-look shared label entry differs')
    def branch(site,link=False):
        word=struct.unpack('<I',read(site,4))[0]
        if word&0xfc000000!=(0x94000000 if link else 0x14000000):
            raise ValueError('Native extra-look entry differs at '+hex(site))
        offset=word&0x3ffffff
        if offset&0x2000000:offset-=0x4000000
        target=site+4*offset
        if not hooks['sh_addr']<=target<hooks['sh_addr']+hooks['sh_size']:
            raise ValueError('Native extra-look entry leaves its code section')
        return target
    def verify(site,lines,link=False):
        target=branch(site,link);expected=asm(lines,target)
        if read(target,len(expected))!=expected:
            raise ValueError('Native extra-look wrapper differs at '+hex(site))
        return target
    if slots>7:
        verify(0x2d508c0,['stp x16,x17,[sp,#-0x10]!',
            'sub w17,w0,#19',f'cmp w17,#{extras-1}','b.hi old',
            'sub w0,w0,#1','cmp w0,w0','ldp x16,x17,[sp],#0x10','ret',
            'old:ldp x16,x17,[sp],#0x10','cmp w0,#18','b 0x2d508c4'])
        verify(CONVERTER,['stp x16,x17,[sp,#-0x10]!',
            'sub w17,w0,#19',f'cmp w17,#{extras-1}','b.hi old',
            'mov w16,#248','sub w0,w16,w17','strb w0,[x2]',
            'ldp x16,x17,[sp],#0x10','ret',
            'old:ldp x16,x17,[sp],#0x10','cmp w0,#16','b 0x35287f4'])
        verify(0x352883c,['mov w2,#0x1532','sub w2,w1,w2',f'cmp w2,#{extras-1}',
            'b.hi old','mov w0,#0xab32','add w0,w0,w2','movk w0,#0x200,lsl #16',
            'ldp x29,x30,[sp],#0x10','ret','old:b 0x3528840'])
        verify(0x23e3210,['mov x21,x30','mov w0,#0x1d8','bl 0x1b6bb2c',
            'mov w2,#0x1532','sub w2,w0,w2',f'cmp w2,#{extras-1}','b.hi old',
            'add w1,w2,w2,lsl #1','mov w0,#0x1ea6','add w1,w0,w1',
            'mov w0,#0x3ec8','add w0,w0,w2','ldr w2,[x19,#0x50]',
            'cmp w2,#0x5e4','csel w0,w1,w0,eq','movk w0,#0x200,lsl #16',
            'ret x21','old:b 0x23e321c'])
    else:
        verify(0x2d508c0,['cmp w0,#19','b.ne old','mov w0,#18','ret',
                      'old:cmp w0,#18','b 0x2d508c4'])
        verify(CONVERTER,['cmp w0,#19','b.ne old','mov w0,#248','strb w0,[x2]','ret',
                      'old:cmp w0,#16','b 0x35287f4'])
        verify(0x352883c,['mov w2,#0x1532','cmp w1,w2','b.ne old',
        'mov w0,#0xab32','movk w0,#0x200,lsl #16',
        'ldp x29,x30,[sp],#0x10','ret','old:b 0x3528840'])
        verify(0x23e3210,['mov x21,x30','mov w0,#0x1d8','bl 0x1b6bb2c',
        'mov w2,#0x1532','cmp w0,w2','b.ne old',
        'ldr w2,[x19,#0x50]','cmp w2,#0x5e4',
        'mov w0,#0x3ec8','mov w1,#0x1ea6','csel w0,w1,w0,eq',
        'movk w0,#0x200,lsl #16','ret x21','old:b 0x23e321c'])
    editor=branch(0x2614ca4,True)
    def pointer(at,reg,size):
        word,add=struct.unpack('<II',read(at,8))
        if word&0x9f00001f!=0x90000000|reg or add&0xffc003ff!=0x91000000|(reg<<5)|reg:
            raise ValueError('Native extra-look data pointer differs')
        delta=((word>>29)&3)|(((word>>5)&0x7ffff)<<2)
        if delta&0x100000:delta-=0x200000
        address=(at&~4095)+(delta<<12)+((add>>10)&4095)
        if not data['sh_addr']<=address or address+size>data['sh_addr']+data['sh_size']:
            raise ValueError('Native extra-look pointer leaves owned data')
        return address
    if slots>7:
        value=pointer(editor+40,20,extras*44);descriptor=pointer(editor+52,16,extras*440)
        expected=asm(['stp x16,x17,[sp,#-0x20]!','mrs x16,nzcv','str x16,[sp,#16]',
            'sub w17,w19,#18',f'cmp w17,#{extras-1}','b.hi old',
            'mov w16,#11','mul w17,w17,w16','add w17,w17,#0','str w17,[sp,#24]',
            f'adrp x20,{value&~4095}',f'add x20,x20,#{value&4095}',
            'add x20,x20,w17,uxtw #2',f'adrp x16,{descriptor&~4095}',f'add x16,x16,#{descriptor&4095}',
            'mov x25,#40','madd x17,x17,x25,x16','ldr x25,[x17,#8]',
            'str wzr,[x17,#16]','mov w22,#0','ldr w17,[sp,#24]',
            'mov w16,#0x379d','cmp w17,#0','cinc w16,w16,ne','add w19,w16,w17',
            'mov x2,x25','cmp x2,#0','csel x2,x20,x2,eq','mov x0,x21','mov w1,w19',
            'add x3,x29,#0x5c','str w22,[x3]','mov x4,#4',
            'ldr x16,[sp,#16]','msr nzcv,x16','ldp x16,x17,[sp],#0x20','b 0x2614d04',
            'old:ldr x16,[sp,#16]','msr nzcv,x16','ldp x16,x17,[sp],#0x20','b 0x287ee10'],editor)
    else:
        value=pointer(editor+36,20,4);descriptor=pointer(editor+44,17,40)
        expected=asm(['stp x16,x17,[sp,#-0x20]!','mrs x16,nzcv','str x16,[sp,#16]',
        'cmp w19,#18',f'b.eq {editor+36}',
        'ldr x16,[sp,#16]','msr nzcv,x16','ldp x16,x17,[sp],#0x20','b 0x287ee10',
        f'adrp x20,{value&~4095}',f'add x20,x20,#{value&4095}',
        f'adrp x17,{descriptor&~4095}',f'add x17,x17,#{descriptor&4095}',
        'ldr x25,[x17,#8]','str wzr,[x17,#16]','mov w22,#0','mov w19,#0x379d',
        'mov x2,x25','cmp x2,#0','csel x2,x20,x2,eq','mov x0,x21','mov w1,w19',
        'add x3,x29,#0x5c','str w22,[x3]','mov x4,#4',
        'ldr x16,[sp,#16]','msr nzcv,x16','ldp x16,x17,[sp],#0x20','b 0x2614d04'],editor)
    if read(editor,len(expected))!=expected:
        raise ValueError('Native extra-look base editor differs')
    return dict(count=slots,extra_mask=((1<<slots)-1)^63,label_ids=list(range(0x0200ab2c,0x0200ab2c+slots)),
        shared_label_entry_connected=shared_label==connected_label,
        words={CONVERTER:asm(['cmp w0,#16'],CONVERTER),
               0x2614ca4:asm(['bl 0x287ee10'],0x2614ca4),
               0x23e3210:asm(['mov x21,x30'],0x23e3210)})


def window(ap,at,size,model):
    raw=bytearray(ap[at:at+size])
    if model:
        for site,word in model['words'].items():
            if at<=site and site+4<=at+size:raw[site-at:site-at+4]=word
    return bytes(raw)
