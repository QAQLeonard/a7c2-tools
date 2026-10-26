"""Source-bound layout for an uninstalled ordinary-RAW test candidate.

Only emulator/candidate construction is supplied. Extending declared segments
and changing one rodata-page execution permission are new boot behavior,not
admitted by previous fixed-word diagnostic experiments.
"""
import io,struct,hashlib
from elftools.elf.elffile import ELFFile
from keystone import Ks,KS_ARCH_ARM,KS_MODE_ARM,KS_MODE_THUMB
from .cp_mapping import layout
from .cp_metadata_probe import windows as callback_guard,BASE,ALIGN,BRANCH,DEFAULT,CALL
from .cp_pool_probe import windows as cache_prefix
from .reference import SPECS

STATE,STATUS=0x1209fa0,0x5f
FORMAT,TAIL,END=0x45e7c8,0x45e7d0,0x45e7f8
RAW_CALL,RAW_GET=0x392e92,0xa04f28
BOOT_CALL,MAPPER=0x520,BASE+0x768


def build(original,current,component,*,profile='retired-lease'):
    if profile=='retired-lease':
        call_site,callee=RAW_CALL,RAW_GET
        entry_name=prepare_name='precapture_raw_probe_frame'
        magic,status=0x31545250,STATUS
    elif profile=='selector-trace':
        call_site,callee=0x392e78,0xa12b90
        entry_name,prepare_name='precapture_ingress_record','precapture_ingress_prepare'
        magic,status=0x32545250,0x60
    elif profile=='buffer-type-trace':
        call_site,callee=0x392eb2,0xa04e24
        entry_name,prepare_name='precapture_type_record','precapture_type_prepare'
        magic,status=0x33545250,0x61
    elif profile=='roundtrip-stack':
        call_site,callee=0x392eb2,0xa04e24
        entry_name,prepare_name='precapture_roundtrip_record','precapture_roundtrip_prepare'
        magic,status=0x34545250,0x62
    elif profile=='roundtrip-init':
        call_site,callee=0x392eb2,0xa04e24
        entry_name,prepare_name='precapture_roundtrip_record','precapture_roundtrip_prepare'
        magic,status=0x35545250,0x63
        # Source task table: CAM_CAP_INIT/134,8KiB at2c12000. Keep the
        # admission specific;do not turn the guard into an arbitrary task list.
        row=0xdab5bc
        if current[row:row+40]!=original[row:row+40] or struct.unpack_from('<10I',original,row)!=(0,0,0xb435a3,14,0x2000,0x2c12000,0,0,3,4):
            raise ValueError('Task134 source descriptor differs')
    elif profile=='frame-identity':
        call_site,callee=0x38fbe6,0xa12082
        entry_name,prepare_name='precapture_identity_record','precapture_identity_prepare'
        magic,status=0x36545250,0x64
        # Original caller keeps the full Frame in R4 here;the bridge reads
        # that R4 from the existing wrapper's outer save slot. Qualify both
        # the entry and actual immediate metadata writer call on this source.
        if current[0x38f814:0x38f82a]!=original[0x38f814:0x38f82a] or current[0x38fbd8:0x38fbf8]!=original[0x38fbd8:0x38fbf8]:
            raise ValueError('Original CP-Liro handoff caller differs')
    elif profile=='frame-ingress-identity':
        call_site,callee=0x392eb2,0xa04e24
        entry_name,prepare_name='precapture_identity_record','precapture_identity_prepare'
        magic,status=0x37545250,0x65
        # R0=Frame,R4=the same Frame at the original selector0 getter call.
        if current[0x392e70:0x392eba]!=original[0x392e70:0x392eba]:
            raise ValueError('Original ingress Frame/getter caller differs')
    else:raise ValueError('Unknown bounded offline layout profile')
    if (hashlib.sha256(original).hexdigest()!=SPECS['a7c2-2.01']['sha256'] or
        hashlib.sha256(current).hexdigest()!='583898558fa993f6d9041ce7cd083da5f3291d33b879e2a6af94e3c751382c97'):
        raise ValueError('Exact original/current accepted CP source required')
    callback_guard(original,current)
    if current[FORMAT:END]!=original[FORMAT:END] or current[FORMAT:END]!=b'[ulogio] ulogio_read_backup:0x%x error:0x%x\n\0\0\0\0':
        raise ValueError('Callback diagnostic-format source differs')
    old=layout(current)
    text_end=old['text']['virtual']+old['text']['length']
    ro_end=old['rodata']['virtual']+old['rodata']['length']
    data_end=old['data']['virtual']+old['data']['length']
    if (text_end,ro_end,data_end)!=(0xc2ffb0,0x10c6b84,STATE):
        raise ValueError('Unqualified source segment boundaries')
    elf=ELFFile(io.BytesIO(component));section=elf.get_section_by_name('.text')
    if elf['e_type']!='ET_DYN' or elf['e_machine']!='EM_ARM':raise ValueError('Thumb test component required')
    for sec in elf.iter_sections():
        if sec['sh_type'] in ('SHT_REL','SHT_RELA') and sec['sh_flags']&2 and sec.num_relocations():
            raise ValueError('Test component has unresolved dynamic relocations')
    tags=list(elf.get_section_by_name('.dynamic').iter_tags())
    if any(t.entry.d_tag in ('DT_INIT','DT_INIT_ARRAY','DT_NEEDED') for t in tags):
        raise ValueError('Test component has runtime initialization/dependencies')
    def relocated(name):
        symbol=next(s for s in elf.get_section_by_name('.symtab').iter_symbols() if s.name==name)
        if symbol['st_info']['type']!='STT_FUNC' or not symbol['st_value']&1:
            raise ValueError('Exact Thumb test entry required')
        return ro_end+((symbol['st_value']&~1)-section['sh_addr'])
    payload=section.data();entry=relocated(entry_name);prepare=relocated(prepare_name)
    if ro_end+len(payload)>old['data']['virtual'] or STATE+24>old['bss']['virtual']:
        raise ValueError('Test component/state exceeds qualified inter-segment extent')
    arm=Ks(KS_ARCH_ARM,KS_MODE_ARM);thumb=Ks(KS_ARCH_ARM,KS_MODE_THUMB)
    asm=lambda engine,text,at:bytes(engine.asm(text,addr=at)[0])
    page=ro_end&~4095
    mapping=asm(arm,';'.join(('push {r4,lr}',f'bl {MAPPER:#x}',
        'mrs r4,apsr','push {r0,r1,r2,r3,r4,r12}',
        f'movw r0,#{page&65535}',f'movt r0,#{page>>16}',
        'mov r1,#4096','mov r2,r0','mov r3,#15',f'bl {MAPPER:#x}',
        'pop {r0,r1,r2,r3,r4,r12}','msr APSR_nzcvq,r4','pop {r4,pc}')),text_end)
    hook=text_end+len(mapping)
    wrapper=asm(thumb,';'.join(('push {r4,lr}',f'bl {BASE+callee:#x}',
        'mrs r4,apsr','push {r0,r1,r2,r3,r12,lr}',f'bl {entry:#x}',
        'pop {r0,r1,r2,r3,r12,lr}','msr APSR_nzcvq,r4','pop {r4,pc}')),hook)
    if len(mapping)!=52 or len(wrapper)!=28 or hook+len(wrapper)!=old['rodata']['virtual']:
        raise ValueError('Mapping/capture wrappers exceed the exact text-tail extent')
    old_boot=asm(arm,f'bl {MAPPER:#x}',BASE+BOOT_CALL)
    old_raw=asm(thumb,f'bl {BASE+callee:#x}',BASE+call_site)
    if current[BOOT_CALL:BOOT_CALL+4]!=old_boot or current[call_site:call_site+4]!=old_raw:
        raise ValueError('Original bootstrap or RAW call differs')
    for va,n in ((text_end,80),(ro_end,len(payload)),(STATE,24)):
        if any(current[va-BASE:va-BASE+n]):raise ValueError('New declared extent contains existing data')
    # Cache prefix is the same fully compared32-byte original-equivalent form.
    compact=cache_prefix(original,current)[1][1][:32]
    probe=ALIGN+32;query=TAIL+28;refuse=TAIL+38
    # Execute the exact relocated OFF path before publishing ARMED. The nonce
    # is stored while still OFF;R5 is callee-saved and no caller-clobbered value
    # is carried across the readiness call. A failed execute never arms it.
    # Both arm/query branches execute the phase load before selecting the tail.
    body=asm(thumb,';'.join(('subs r1,#0xe1','cmp r1,#1',f'bhi {BASE+DEFAULT:#x}',
        f'movw r5,#{STATE&65535}',f'movt r5,#{STATE>>16}',
        'ldr r3,[r4,#20]','ldr r2,[r5,#4]','cmp r1,#0',
        f'beq {BASE+TAIL:#x}',f'b {BASE+query:#x}')),BASE+probe)
    tail=asm(thumb,';'.join((f'cbnz r2,{BASE+refuse:#x}',
        f'cbz r3,{BASE+refuse:#x}','str r3,[r5,#8]',f'bl {prepare:#x}',
        f'movw r2,#{magic&65535}',f'movt r2,#{magic>>16}',
        'str r2,[r5]','dmb sy','movs r2,#1','str r2,[r5,#4]',
        'ldr r2,[r5,#12]','ldr r3,[r5,#16]','ldr r0,[r5,#4]',
        f'movs r1,#{status}',f'b {BASE+0x45e7b0:#x}',f'b {BASE+DEFAULT:#x}')),BASE+TAIL)
    if len(body)!=24 or len(tail)!=40 or len(compact)!=32:
        raise ValueError('Fixed arm/query callback does not fit its exact extents')
    projected={k:dict(v) for k,v in old.items()}
    projected['text']['length']+=80
    projected['rodata']['length']+=len(payload)
    projected['data']['length']+=24
    windows=[(BOOT_CALL,asm(arm,f'bl {text_end:#x}',BASE+BOOT_CALL)),
        (0x20128,struct.pack('<I',projected['text']['length'])),
        (0x20134,struct.pack('<I',projected['rodata']['length'])),
        (0x20140,struct.pack('<I',projected['data']['length'])),
        (text_end-BASE,mapping+wrapper),(ro_end-BASE,payload),
        (call_site,asm(thumb,f'bl {hook:#x}',BASE+call_site)),
        (BRANCH,asm(thumb,f'bhi {BASE+probe:#x}',BASE+BRANCH)),
        (ALIGN,compact+body),(FORMAT,b'E%x:%x\n\0'+tail)]
    target=bytearray(current)
    for at,raw in windows:target[at:at+len(raw)]=raw
    reverse=bytearray(target)
    for at,raw in windows:reverse[at:at+len(raw)]=current[at:at+len(raw)]
    if bytes(reverse)!=current or layout(target)!=projected:raise ValueError('Exact candidate inverse/layout failed')
    return bytes(target),windows,dict(original=old,projected=projected,
        mapper_wrapper=text_end,raw_wrapper=hook,payload=ro_end,payload_entry=entry,
        payload_bytes=len(payload),state=STATE,state_bytes=24,
        execute_page=page,callback_status=status,installed=False,physical_boot_verified=False,
        profile=profile,call_site=call_site,callee=callee,payload_prepare=prepare,
        journal_magic=magic,live_installation_admitted=False)
