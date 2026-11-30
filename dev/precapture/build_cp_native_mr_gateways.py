"""Compose qualified MR call/store windows with the existing native ingress.

No device I/O, digest, extra arena, ABI expansion or capture completion is
supplied. Calls without a published controller retain their original target.
"""
import argparse
import json
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from keystone import Ks, KS_ARCH_ARM, KS_MODE_THUMB

BASE = 0x108000
SITES = (
    ('mr_parameter_latch', 0x32a830, 'bl', '#0x8cbb44'),
    ('mr_parameter_cycle', 0x8c7860, 'bl', '#0x8a0e7a'),
    ('retention_dmm_reply', 0xc1af5a, 'ldrh|ldr', 'r2, [r5, #0xc]|r1, [r5, #4]'),
    ('retention_allocate_count', 0x478278, 'bl', '#0x4a9940'),
    ('retention_take_prepared', 0x4781e6, 'bl', '#0x47878c'),
    ('retention_prepared_publish', 0x478b5e, 'strb|ldrb', 'r3, [r1, #8]|r3, [r6]'),
    ('retention_raw_extra', 0xb0cef4, 'bl', '#0x477df8'),
    ('retention_prune', 0x47a2fe, 'add|str', 'r7, sp, #0xc|fp, [sp, #-0x4]!'),
    ('retention_cap_snapshot', 0x4753c2, 'bl', '#0xb11ace'),
    ('retention_raw_snapshot', 0xb0cfcc, 'bl', '#0x477df8'),
    ('mr_request_reply', 0x359cac, 'bl', '#0x8daa14'),
    ('mr_parameter_applied', 0x329f40, 'bl', '#0x8a421a'),
    ('mr_work_commit', 0x877658, 'blx', '#0x61e60c'),
    ('mr_control_commit', 0x8776ec, 'blx', '#0x61e60c'),
    ('mr_work_reader', 0x8777b0, 'blx', '#0x61e60c'),
    ('mr_control_reader', 0x8777e6, 'blx', '#0x61e60c'),
    ('mr_first_result', 0x898244, 'strb.w', 'r6, [r8, #0x7a8]'),
    ('mr_first_complete', 0x898774, 'strb.w', 'r0, [r4, #0x7e6]'),
    ('mr_second_complete', 0x324834, 'strb.w', 'r1, [r0, #0xb69]'),
    ('mr_mode_clear', 0xb0da5a, 'add|movw', 'r7, sp, #8|r4, #0xab00'),
)


def build(cp, current, platform, out):
    raw = cp.read_bytes()
    prior = json.loads((current/'gateways.private.json').read_text())
    runtime = json.loads((current/'runtime-gateways.private.json').read_text())
    pm = json.loads((platform/'bootstrap.private.json').read_text())
    code = (platform/'bootstrap.code.bin').read_bytes()
    if not pm.get('native_MR_fallbacks') or pm['model_ports'] or len(code)>1148:
        raise ValueError('Need the bounded native MR fallback dispatcher')
    target = pm['native_dispatch_entry'] & ~1
    decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    assembler = Ks(KS_ARCH_ARM, KS_MODE_THUMB)
    # Allow a previous MR candidate to be extended without duplicate sites.
    site_names={s[0] for s in SITES}
    windows = [dict(w) for w in prior['windows'] if w['name'] not in site_names]
    platform_windows = [w for w in windows if w['name']=='native_owned_module_dispatch_platform']
    if len(platform_windows)!=1:
        raise ValueError('Expected one existing owned platform window')
    platform_windows[0].update(after=(code+bytes(1148-len(code))).hex(),bytes=1148)
    for name, address, mnemonic, operands in SITES:
        size=6 if name in ('mr_mode_clear','retention_prune') else 4
        original = raw[address-BASE:address-BASE+size]
        instructions = list(decoder.disasm(original, address))
        if [(i.mnemonic,i.op_str)for i in instructions]!=list(zip(mnemonic.split('|'),operands.split('|'))):
            raise ValueError('Native MR instruction differs: '+name)
        patch = bytes(assembler.asm('bl '+hex(target),addr=address)[0])
        decoded = list(decoder.disasm(patch,address))
        if len(patch)!=4 or len(decoded)!=1 or decoded[0].op_str!='#'+hex(target):
            raise ValueError('Native MR branch was not encoded as requested')
        patch+=b'\x00\xbf'*((size-len(patch))//2)
        windows.append(dict(name=name,address=address,offset=address-BASE,bytes=size,
                            before=original.hex(),after=patch.hex()))
    ordered=sorted(windows,key=lambda w:w['offset'])
    candidate=bytearray(raw)
    previous_end=0
    for window in ordered:
        offset=window['offset'];before=bytes.fromhex(window['before']);after=bytes.fromhex(window['after'])
        if offset<previous_end or len(before)!=len(after) or len(after)!=window['bytes']:
            raise ValueError('Native MR windows overlap or change the file layout')
        if raw[offset:offset+len(before)] not in (before,after):
            # A supplied earlier candidate may carry its earlier platform.
            old=next((w for w in prior['windows'] if w['name']==window['name']),None)
            if old is None or raw[offset:offset+len(before)]!=bytes.fromhex(old['after']):
                raise ValueError('Unknown source bytes: '+window['name'])
        candidate[offset:offset+len(after)]=after
        previous_end=offset+len(after)
    inverse=bytearray(candidate)
    for window in ordered:
        offset=window['offset'];inverse[offset:offset+window['bytes']]=raw[offset:offset+window['bytes']]
    if bytes(inverse)!=raw:
        raise ValueError('Native MR exact inverse differs')
    result=dict(prior,windows=windows,native_dispatch_entry=pm['native_dispatch_entry'],
                platform_bytes=len(code),native_MR_request_reply_hooked=True,
                native_MR_copy_sites_hooked=True,native_MR_producer_sites_hooked=True,
                native_MR_parameter_application_hooked=True,
                native_MR_parameter_loop_hooked=True,native_MR_latch_hooked=True,
                complete_precapture=False,installed=False,exact_inverse=True,
                retention_CapID_snapshot_hooked=True,retention_first_RAW_snapshot_hooked=True,
                retention_second_RAW_reserve_bound=True,retention_pressure_prune_hooked=True,
                retention_extra_descriptor_stack_bytes=0,
                retention_preexisting_unobserved_prepared_count_is_unknown=True)
    result.update(dispatch_only=pm.get('dispatch_only',False),
                  firmware_installable=pm.get('firmware_installable',False),
                  controller_publication_is_external=pm.get('controller_publication_is_external',True))
    runtime.update(windows=windows,native_MR_windows=True)
    out.mkdir(exist_ok=False)
    (out/'gateways.private.json').write_text(json.dumps(result,indent=2)+'\n')
    (out/'runtime-gateways.private.json').write_text(json.dumps(runtime,indent=2)+'\n')
    (out/'cp-candidate.private.bin').write_bytes(candidate)
    return result


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('cp','current','platform','output'):
        p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();result=build(a.cp,a.current,a.platform,a.output)
    print(len(SITES),'native MR windows;',result['platform_bytes'],'byte ingress; no installation')
