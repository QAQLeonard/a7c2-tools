"""One original primary-producer call and its ordinary-text forwarder."""
from keystone import Ks, KS_ARCH_ARM, KS_MODE_THUMB

CALL=0x8b7fb2
RELAY=0xc2f858
ENTRY=0x02711600


def windows(cp):
    ks=Ks(KS_ARCH_ARM,KS_MODE_THUMB)
    asm=lambda text,at:bytes(ks.asm(text,addr=at)[0])
    original=asm('bl 0x8cabd4',CALL)
    if cp[CALL-0x108000:CALL-0x108000+4]!=original:
        raise ValueError('Original primary parameter call differs')
    relay_before=b'\x00\xbf'*4
    if cp[RELAY-0x108000:RELAY-0x108000+8]!=relay_before:
        raise ValueError('Primary parameter text slot is occupied')
    relay=asm('ldr.w pc,[pc,#0];.word '+hex(ENTRY|1),RELAY)
    if len(relay)!=8:
        raise ValueError('Primary parameter text slot width differs')
    return [dict(name=name,address=at,offset=at-0x108000,bytes=len(before),
                 before=before.hex(),after=after.hex())
            for name,at,before,after in (
                ('resident_primary_parameter_call',CALL,original,asm('bl '+hex(RELAY),CALL)),
                ('resident_primary_parameter_forwarder',RELAY,relay_before,relay))]
