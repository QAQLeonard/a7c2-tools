"""Build an offline default-OFF CP integration candidate and exact inverse.

Uses supplied original/current firmware and a version5 module with13 exports.
No USB, installer or automatic enable. Real loader transfer, RAM ownership,
native completion ordering and full camera regression remain unqualified.
"""
import argparse
import hashlib
import json
import struct
import subprocess
from pathlib import Path

from elftools.elf.elffile import ELFFile
from keystone import Ks, KS_ARCH_ARM, KS_MODE_THUMB
from support.elf import check_integer_isa, codegen_flags
from support.high_runtime_layout import (BASE,HIGH_BEGIN,HIGH_END,READY,
    digest,build as load_layout)
from support.runtime_entry_veneers import guarded_veneers,veneer_bytes
from support.native_queue_window import window as clock_window
from support.reference import SPECS


EXPORTS=('precapture_target_runtime_initialize','precapture_target_runtime_resolve',
    'precapture_hook_queue','precapture_hook_replay','precapture_hook_button',
    'precapture_hook_frame','precapture_hook_reference','precapture_runtime_retention',
    'precapture_hook_release','precapture_high_probe','precapture_hook_capture_lifetime','precapture_hook_drop_lifetime',
    'precapture_hook_saved_lifetime')
HOOKS=((0x3ae6f4,'bl','queue','bl 0x4b3e90'),
    (0xa18122,'b.w','replay','ldr.w r0,[r8]'),
    (0x3ad304,'b.w','button','ldrb.w r2,[r10,#0xf1]'),
    (0xa0612a,'bl','frame','bl 0xb370fa'),
    (0x3ad55a,'b.w','reference','ldrb.w r0,[r0,#0xf1]'),
    (0x35113a,'bl','release','bl 0xbec02a'),
    (0xa09b78,'b.w','capture_lifetime','b.w 0x479fc8'),
    (0xb16bd6,'b.w','drop_lifetime','push {r4,r5,r6,r7,lr};add r7,sp,#12'),
    (0x3725c6,'bl','saved_lifetime','bl 0x485d28'))


def extract_module(path):
    with path.open('rb') as f:
        e=ELFFile(f);assert e['e_type']=='ET_DYN' and e['e_machine']=='EM_ARM'
        check_integer_isa(e,'thumb')
        assert not any(s['sh_size'] for s in e.iter_sections()
                       if s.name in ('.data','.bss','.got','.got.plt'))
        assert not any(s.num_relocations() for s in e.iter_sections()
            if s['sh_type'] in ('SHT_REL','SHT_RELA') and s['sh_flags']&2)
        tags=list(e.get_section_by_name('.dynamic').iter_tags())
        assert not any(t.entry.d_tag in ('DT_INIT','DT_INIT_ARRAY','DT_NEEDED') for t in tags)
        symbols={s.name:s['st_value'] for s in e.get_section_by_name('.symtab').iter_symbols()}
        end=symbols['precapture_payload_end'];assert HIGH_BEGIN<end<=0x1b87da0
        trace=e.get_section_by_name('.pc_lifetime')
        assert trace['sh_addr']==0x1b87da0 and trace['sh_size']==608 and trace['sh_type']=='SHT_NOBITS'
        payload=bytearray(end-HIGH_BEGIN)
        for s in e.iter_sections():
            if not s['sh_flags']&2 or not s['sh_size'] or s['sh_addr']<HIGH_BEGIN:continue
            if s.name=='.pc_lifetime':continue
            begin=s['sh_addr']-HIGH_BEGIN
            assert begin+s['sh_size']<=len(payload) and s['sh_type']!='SHT_NOBITS'
            payload[begin:begin+s['sh_size']]=s.data()
        exports=[symbols[name] for name in EXPORTS]
        assert all(at&1 and HIGH_BEGIN<=at&~1<end for at in exports)
        return bytes(payload),exports


def construct(cp,current,elf,zig,out):
    if hashlib.sha256(cp).hexdigest()!=SPECS['a7c2-2.01']['sha256']:
        raise ValueError('Exact original target CP required')
    payload,exports=extract_module(elf)
    h=digest(payload)
    table=b''.join(struct.pack('<2I',i+1,at-HIGH_BEGIN) for i,at in enumerate(exports))
    (out/'high_loader_inputs.private.h').write_text(
        '#define HIGH_BEGIN 0x1b86000u\n#define HIGH_SOURCE 0x1246000u\n'
        '#define HIGH_READY 0x10c6ffcu\n'+f'#define HIGH_BYTES {len(payload)}u\n'
        f'#define HIGH_RESOLVE 0x{exports[1]:x}u\n'
        f'#define HIGH_PROBE 0x{exports[9]:x}u\n'
        f'#define HIGH_DIGEST 0x{h:08x}u\n#define HIGH_EXPORT_DIGEST 0x{digest(table):08x}u\n')
    script=out/'resident.private.ld'
    script.write_text('SECTIONS { . = 0x10000; .dynsym : { *(.dynsym) } '
        '.gnu.hash : { *(.gnu.hash) } .hash : { *(.hash) } .dynstr : { *(.dynstr) } '
        '.ARM.exidx : { *(.ARM.exidx*) } .dynamic : { *(.dynamic) } '
        '. = 0x10c6b84; .text : { *(.text*) } .rodata : { *(.rodata*) } resident_end = .; }\n')
    roots=('precapture_high_load','precapture_high_status','precapture_high_unmap')
    here=Path(__file__).parent;resident_elf=out/'resident.private.elf'
    cmd=[str(zig),'cc','-target','thumb-linux-gnueabi',*codegen_flags('thumb'),'-Oz','-g',
        '-shared','-fPIC','-ffreestanding','-flto','-fvisibility=hidden',
        '-ffunction-sections','-fdata-sections','-Wl,--gc-sections,'+
        ','.join('-u,'+n for n in roots),'-fno-builtin','-fno-stack-protector',
        '-fno-unwind-tables','-fno-asynchronous-unwind-tables','-nostdlib',
        '-Wl,--no-undefined,-Bsymbolic,-T,'+str(script),'-I',str(out),'-I',str(here),
        str(here/'cp_high_loader.c'),'-o',str(resident_elf)]
    r=subprocess.run(cmd,capture_output=True,text=True,timeout=120)
    if r.returncode:raise RuntimeError(r.stderr[-3000:])
    with resident_elf.open('rb') as f:
        e=ELFFile(f);check_integer_isa(e,'thumb')
        s=e.get_section_by_name('.text');resident=s.data()
        syms={s.name:s['st_value'] for s in e.get_section_by_name('.symtab').iter_symbols()}
        assert s['sh_addr']==0x10c6b84
        assert not any(s['sh_size'] for s in e.iter_sections() if s.name in ('.data','.bss','.got','.got.plt'))
        assert not any(s.num_relocations() for s in e.iter_sections()
            if s['sh_type'] in ('SHT_REL','SHT_RELA') and s['sh_flags']&2)
    gate_bytes=veneer_bytes(9);gate_base=READY-gate_bytes
    targets={name:exports[EXPORTS.index('precapture_hook_'+name)]
        for name in ('queue','replay','button','frame','reference','release','capture_lifetime','drop_lifetime','saved_lifetime')}
    gates,rows=guarded_veneers(gate_base,targets,READY,h^0xa71c4e29)
    assert 0x10c6b84+len(resident)<=gate_base and gate_base+len(gates)<=READY
    resident+=bytes(gate_base-0x10c6b84-len(resident))+gates
    config=dict(exports=exports,high_digest=h,resident_entry=syms[roots[0]],
                status_entry=syms[roots[1]],unmap_entry=syms[roots[2]])
    target,windows,info=load_layout(cp,current,payload,resident,config)
    target=bytearray(target);ks=Ks(KS_ARCH_ARM,KS_MODE_THUMB)
    for at,opcode,name,original in HOOKS:
        expected=bytes(ks.asm(original,addr=BASE+at)[0])
        assert current[at:at+4]==expected
        destination=int(next(row['address'] for row in rows if row['symbol']=='precapture_hook_'+name),16)
        code=bytes(ks.asm(f'{opcode} {destination:#x}',addr=BASE+at)[0]);assert len(code)==4
        windows.append((at,code));target[at:at+4]=code
    at,before,after=clock_window(cp,current)
    windows.append((at,after));target[at:at+len(after)]=after
    ordered=sorted(windows)
    assert all(a+len(data)<=b for (a,data),(b,_) in zip(ordered,ordered[1:]))
    inverse=bytearray(target)
    for at,data in windows:inverse[at:at+len(data)]=current[at:at+len(data)]
    assert bytes(inverse)==current and len(target)==len(current)
    for name,data in (('candidate-cp.private.bin',target),('inverse-cp.private.bin',inverse),
        ('payload.private.bin',payload),('resident.private.bin',resident)):
        (out/name).write_bytes(data)
    (out/'resident-build.private.json').write_text(json.dumps(config,indent=2))
    report=dict(schema='OFFLINE_DEFAULT_OFF_CP_INTEGRATION_CANDIDATE/1',camera_IO=False,
        **info,entry_veneers=rows,native_frame_button_queue_hooks_installed_in_candidate=True,
        boot_copy_does_not_admit_hooks=True,explicit_admission_mode='native-S1-first-OFF',
        explicit_admission_request='4172/OFF/context_nonce/original_AP_origin',high_image_version=5,
        loaded_or_installed_on_camera=False,AP_menu_callback_and_visibility_installed=False,
        complete_camera_precapture=False,windows=[dict(offset=a,bytes=len(d),
            before=current[a:a+len(d)].hex(),after=d.hex()) for a,d in windows],
        source_sha256=hashlib.sha256(current).hexdigest(),target_sha256=hashlib.sha256(target).hexdigest(),
        exact_inverse=True,limits=['Native code and mappings are still offline candidate storage',
            'Boot file-tail transfer/cache/MMU and physical region lifetime need qualification',
            'The original pending capture/job, clock and terminal order are not replaced by fixtures',
            'No physical permission, power confirmation or installation follows from building this file'])
    # Replace the load-only metadata field from the reused layout builder.
    report['native_frame_button_queue_hooks_installed']=True
    (out/'candidate.private.json').write_text(json.dumps(report,indent=2)+'\n')
    return bytes(target),payload,info


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('cp','current-cp','runtime-elf','zig','output'):
        p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();a.output.mkdir(exist_ok=False)
    construct(a.cp.read_bytes(),a.current_cp.read_bytes(),a.runtime_elf,a.zig,a.output)
    print('Default-OFF CP integration candidate and exact inverse built offline;not installed')


if __name__=='__main__':main()
