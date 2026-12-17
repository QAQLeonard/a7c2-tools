"""Write captured look text at the original CP B020/SR2 buffers.

This composes an offline CP component; it never opens USB or publishes it.
The snapshot reader is the linked Frame-binding function, not a bank/menu read.
"""
import struct
from keystone import Ks,KS_ARCH_ARM,KS_MODE_THUMB

BASE=0x108000
CODE=0x2700000
SOURCE=0xa400
SOURCE_END=0x20000


def build(cp,code_bytes,read_id,parameters=0x2700424):
    from looktool.fixedbank import copy_length_edits,startup_copies
    cp=bytes(cp);target=bytearray(cp)
    thumb=Ks(KS_ARCH_ARM,KS_MODE_THUMB)
    def asm(text,at):return bytes(thumb.asm(text,at)[0])
    def call(at):return f'movw r12,#{at&65535};movt r12,#{at>>16};blx r12;'
    def jump(at,label):return f'ldr.w pc,{label};.align 2;{label}:.word {at|1};'
    patches=[];helpers={};cursor=(code_bytes+3)&~3
    for name,entry,continuation,native_return,native,frame_source,destination in (
        ('B020',0x250e56,0x250ef2,0x250e60,'ldr r0,[r5];ldrb.w r2,[r0,#0x3f];ldr r0,[sp,#16];cmp r2,#0x14',
         'ldr r0,[r5];ldr r4,[r0,#8];sub.w r4,r4,#0x20;', 'ldr r1,[sp,#56];'),
        ('SR2',0x251e0c,0x251e8a,0x251e14,'ldrb.w r2,[r1,#0x3f];add.w r0,r0,#0xff0',
         'ldr r4,[r1,#8];sub.w r4,r4,#0x20;', 'ldr r1,[sp,#8];addw r1,r1,#0xff0;')):
        at=CODE+cursor
        helper=asm('push.w {r0,r1,r2,r3,r4,r5,r6,lr};mrs r6,apsr;sub sp,#8;'+
           frame_source+call(parameters)+'mov r1,r4;mov r2,sp;'+call(read_id)+
           'cmp r0,#0;beq native;ldr r0,[sp];'+destination+
           'str r0,[r1];movs r2,#0;str r2,[r1,#4];str r2,[r1,#8];str r2,[r1,#12];'+
           'msr APSR_nzcvq,r6;add sp,#8;pop.w {r0,r1,r2,r3,r4,r5,r6,lr};'+
           jump(continuation,'custom_return')+'native:msr APSR_nzcvq,r6;add sp,#8;'+
           'pop.w {r0,r1,r2,r3,r4,r5,r6,lr};'+native+';'+jump(native_return,'native_return'),at)
        old=asm(native,entry)
        assert cp[entry-BASE:entry-BASE+len(old)]==old,'Native '+name+' writer changed'
        branch=asm(('ldr.w pc,[pc,#4];nop;.word ' if entry&3 else 'ldr.w pc,[pc,#0];.word ')+str(at|1),entry)
        assert len(branch)==len(old)
        file=SOURCE+cursor
        if file+len(helper)>SOURCE_END:raise ValueError('ID writer exceeds retained source-code extent')
        # Ownership is the named fixed-code source remainder after its actual
        # boot-copy extent. Do not search the firmware for arbitrary zero holes.
        if any(cp[file:file+len(helper)]):raise ValueError('Retained code remainder has another occupant')
        for pos,after,label in [(file,helper,name+'_text'),(entry-BASE,branch,name+'_entry')]:
            patches.append(dict(name=label,offset=pos,before=cp[pos:pos+len(after)].hex(),after=after.hex()))
            target[pos:pos+len(after)]=after
        helpers[name]=dict(address=at,bytes=len(helper),native_entry=entry)
        cursor=(cursor+len(helper)+3)&~3
    copies=[row for row in startup_copies(cp)if row['destination']==CODE]
    assert len(copies)==1 and copies[0]['bytes']==code_bytes
    for pos,after in copy_length_edits(copies[0],cursor):
        patches.append(dict(name='code_copy_length',offset=pos,before=cp[pos:pos+4].hex(),after=after.hex()))
        target[pos:pos+4]=after
    inverse=bytearray(target)
    for p in reversed(patches):inverse[p['offset']:p['offset']+len(bytes.fromhex(p['before']))]=bytes.fromhex(p['before'])
    assert inverse==cp
    return bytes(target),dict(code_bytes=cursor,helpers=helpers,patches=patches,
        camera_io=False,captured_frame_reader=read_id,source_file_size_unchanged=len(target)==len(cp),
        native_factory_path_preserved=True,exact_inverse=True)
