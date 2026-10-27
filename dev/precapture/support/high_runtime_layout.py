"""Offline full-code copy experiment with unchanged CP file/BSS bounds.

This layout does not install queue/button/frame hooks. The aligned gap is a
candidate reservation,not established physical ownership. The data slot is
used only before native startup clears it. A boot mismatch leaves status OFF.
"""
import hashlib,struct
from keystone import Ks,KS_ARCH_ARM,KS_MODE_ARM,KS_MODE_THUMB
from .raw_probe_layout import BASE,ALIGN,BRANCH,DEFAULT,MAPPER
from .cp_pool_probe import windows as cache_windows
from .cp_metadata_probe import windows as callback_guard
from .cp_mapping import layout

SOURCE_SHA='583898558fa993f6d9041ce7cd083da5f3291d33b879e2a6af94e3c751382c97'
HIGH_BEGIN,HIGH_END,READY=0x1b86000,0x1b88000,0x10c6ffc
LIFETIME_BASE,LIFETIME_BYTES=0x1b87da0,608
BLOB_FILE,BLOB_VA=0x113e000,0x1246000
HEADER_BYTES,RUNTIME_ABI=176,4


def manifest(payload,exports):
    if len(exports)!=13:raise ValueError('Exact v4 ABI4 export table required')
    table=b''.join(struct.pack('<2I',i+1,entry-HIGH_BEGIN) for i,entry in enumerate(exports))
    words=(0x31435048,4,HEADER_BYTES,0x58389855,RUNTIME_ABI,len(payload),8192,96,
           13,digest(payload),digest(table),1,0x1b87da0,608,1,0)
    return struct.pack('<16I',*words)+table+bytes(8)


def digest(raw):
    value=2166136261
    for b in raw:value=((value^b)*16777619)&0xffffffff
    return value


def build(original,current,payload,resident,build):
    if hashlib.sha256(current).hexdigest()!=SOURCE_SHA:raise ValueError('Exact accepted CP source required')
    callback_guard(original,current)
    before=layout(current)
    if (before['bss']['virtual'],before['bss']['length'])!=(0x120a000,0x97bf5c):raise ValueError('BSS differs')
    if (before['bss']['virtual']+before['bss']['length']+4095)&~4095!=HIGH_BEGIN:
        raise ValueError('High-code candidate gap does not follow original BSS')
    if struct.unpack_from('<I',current,0x2015c)[0]!=HIGH_END:raise ValueError('Original table placement differs')
    if not 0<len(payload)<=HIGH_END-HIGH_BEGIN or build['high_digest']!=digest(payload):
        raise ValueError('High module exceeds candidate gap or digest differs')
    ro_end=before['rodata']['virtual']+before['rodata']['length']
    text_end=before['text']['virtual']+before['text']['length']
    if ro_end!=0x10c6b84 or before['data']['virtual']!=READY+4:raise ValueError('Resident bounds differ')
    if len(resident)>READY-ro_end:raise ValueError('Resident helper too large')
    if build['resident_entry']&1!=1 or build['status_entry']&1!=1:raise ValueError('Resident Thumb entry required')
    blob=manifest(payload,build['exports'])+payload
    if BLOB_FILE+len(blob)>len(current) or BLOB_VA!=BASE+BLOB_FILE:raise ValueError('Source blob outside unchanged file')
    arm=Ks(KS_ARCH_ARM,KS_MODE_ARM);thumb=Ks(KS_ARCH_ARM,KS_MODE_THUMB)
    asm=lambda engine,t,at:bytes(engine.asm(t,addr=at)[0])
    # Original BSS mapping first. Only then the resident page gets its native
    # mapping and a Thumb BLX copies/checks the separate full-code payload.
    wrapper=asm(arm,';'.join(('push {r4,lr}',f'bl {MAPPER:#x}',
        'mrs r4,apsr','push {r0,r1,r2,r3,r4,r12}',
        'movw r0,#0x6000','movt r0,#0x10c','mov r1,#4096','mov r2,r0','mov r3,#14',
        f'bl {MAPPER:#x}',f"blx {build['resident_entry']&~1:#x}",
        'pop {r0,r1,r2,r3,r4,r12}','msr APSR_nzcvq,r4','pop {r4,pc}')),text_end)
    if text_end+len(wrapper)>before['rodata']['virtual']:raise ValueError('Boot wrapper exceeds text gap')
    compact=cache_windows(original,current)[1][1][:32]
    probe=ALIGN+32
    query=asm(thumb,';'.join(('subs r1,#0xe1','cmp r1,#2',f'bhi {BASE+DEFAULT:#x}',
        'mov r0,r4',f"bl {build['status_entry']&~1:#x}",f'b {BASE+0x45e7b8:#x}')),BASE+probe)
    if len(query)>24:raise ValueError('Read-only query exceeds cache window')
    query+=asm(thumb,'nop',BASE+probe+len(query))*((24-len(query))//2)
    ro_image=resident+bytes(READY-ro_end-len(resident)+4)
    windows=[(0x520,asm(arm,f'bl {text_end:#x}',BASE+0x520)),
        (0x20128,struct.pack('<I',before['text']['length']+len(wrapper))),
        (0x20134,struct.pack('<I',before['rodata']['length']+len(ro_image))),
        (0x20140,struct.pack('<I',before['data']['length']+96)),
        (text_end-BASE,wrapper),(ro_end-BASE,ro_image),(BLOB_FILE,blob),
        (BRANCH,asm(thumb,f'bhi {BASE+probe:#x}',BASE+BRANCH)),(ALIGN,compact+query),
        (0x51208c,asm(arm,f"blx {build['unmap_entry']&~1:#x}",BASE+0x51208c))]
    if current[0x51208c:0x512090]!=asm(arm,'bl 0x61a1f4',BASE+0x51208c):
        raise ValueError('Original high-gap cleanup call differs')
    for at,data in windows:
        if at in (text_end-BASE,ro_end-BASE,BLOB_FILE) and any(current[at:at+len(data)]):
            raise ValueError('Candidate source slot contains existing bytes')
    result=bytearray(current)
    for at,data in windows:result[at:at+len(data)]=data
    if len(result)!=len(current):raise ValueError('CP file length changed')
    if result[0x20148:0x20178]!=current[0x20148:0x20178]:raise ValueError('BSS/table header changed')
    inverse=bytearray(result)
    for at,data in windows:inverse[at:at+len(data)]=current[at:at+len(data)]
    if inverse!=current:raise ValueError('Exact inverse failed')
    return bytes(result),windows,dict(high_begin=HIGH_BEGIN,high_end=HIGH_END,ready=READY,
        blob_file=BLOB_FILE,blob_VA=BLOB_VA,blob_bytes=len(blob),module_bytes=len(payload),
        resident=ro_end,resident_bytes=len(resident),mapper_wrapper=text_end,wrapper_bytes=len(wrapper),
        source_file_bytes=len(current),target_file_bytes=len(result),payload_digest=digest(payload),
        native_frame_button_queue_hooks_installed=False,control_default_OFF=True,
        hardware_reserved_or_loaded=False,BSS_and_tables_unchanged=True)
