"""The two native Frame constructor copies, with fixed extension targets."""
from keystone import Ks, KS_ARCH_ARM, KS_MODE_THUMB

SITES=((0x473b80,0x02712200,'r11',False),
       (0x473cae,0x02712280,'r4',True))

def windows(cp):
    ks=Ks(KS_ARCH_ARM,KS_MODE_THUMB)
    asm=lambda text,at:bytes(ks.asm(text,addr=at)[0])
    result=[]
    for at,target,frame_register,store in SITES:
        original='add.w r0,'+frame_register+',#8;ldm.w r9,{r1,r2,r3,r5,r6}'
        if store:original+=';stm r0!,{r1,r2,r3,r5,r6}'
        before=asm(original,at)
        if cp[at-0x108000:at-0x108000+len(before)]!=before:
            raise ValueError('Original Frame delegate copy differs: '+hex(at))
        hook=('ldr.w pc,[pc,#4];nop;.word ' if store else 'ldr.w pc,[pc,#0];.word ')+hex(target|1)
        after=asm(hook,at)
        if len(after)!=len(before):raise ValueError('Frame delegate copy width differs')
        result.append(dict(name='resident_Frame_delegate_copy_'+hex(at),address=at,
            offset=at-0x108000,bytes=len(before),before=before.hex(),after=after.hex()))
    return result
