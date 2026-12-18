"""Replace an ELF-declared look model while retaining its native predecessor."""
from pathlib import Path
from io import BytesIO
import json,struct
from elftools.elf.elffile import ELFFile
from build_ap_extra_look_model import build
from link_ap_extra_look_model import link,align


def remove(raw,zig,output):
    """Recover native tables and undo only the matching compiled model windows."""
    from looktool import extraap
    from ap_extra_look_ui_patch import remove_ui_fixes
    raw,ui_patch=remove_ui_fixes(raw);identity=extraap.inspect(raw)
    if identity is None:return raw,None
    elf=ELFFile(BytesIO(raw));sections=list(elf.iter_sections())
    owner=next(i for i,s in enumerate(sections)if s.name=='.a7look.phdr')
    owned=sections[owner:]
    names=elf.get_section(elf['e_shstrndx']).data()
    source_names=names[:owned[0]['sh_name']]
    if any(not s.name.startswith('.a7look.')for s in owned):
        raise ValueError('Look model does not own the final ELF sections')
    first=owned[0]['sh_offset'];native=sections[:owner]
    end=max(s['sh_offset']+s['sh_size']for i,s in enumerate(native)
        if i!=elf['e_shstrndx']and s['sh_type']!='SHT_NOBITS')
    names_at=raw.find(source_names,end,first)
    if names_at<0:raise ValueError('Retained native ELF names missing')
    native_shoff=align(names_at+len(source_names),8)
    headers=[bytearray(raw[elf['e_shoff']+i*64:elf['e_shoff']+(i+1)*64])for i in range(owner)]
    struct.pack_into('<QQ',headers[elf['e_shstrndx']],24,names_at,len(source_names))
    old_section_table=b''.join(headers)
    if raw[native_shoff:native_shoff+len(old_section_table)]!=old_section_table:
        raise ValueError('Retained native ELF section table differs')
    old_size=native_shoff+len(old_section_table)
    if any(raw[old_size:first]):raise ValueError('Nonempty data follows native ELF tables')
    phnum=elf['e_phnum']-2;phoff=elf['e_ehsize']
    actual=list(elf.iter_segments())
    for index,segment in enumerate(actual[:phnum]):
        source=list(struct.unpack_from('<II6Q',raw,phoff+56*index))
        current=list(struct.unpack_from('<II6Q',raw,elf['e_phoff']+56*index))
        if segment['p_type']=='PT_LOAD'and segment['p_flags']==5:
            current[5:7]=[elf.get_section_by_name('.a7look.veneers')['sh_addr']-segment['p_vaddr']]*2
        if source!=current:raise ValueError('Retained native ELF program table differs')
    if any(p['p_type']!='PT_LOAD'for p in actual[phnum:]):raise ValueError('Unexpected look-model program headers')
    if [p['p_vaddr']for p in actual[phnum:]]!=[owned[0]['sh_addr'],elf.get_section_by_name('.a7look.data')['sh_addr']]:
        raise ValueError('Look-model LOAD addresses differ')
    out=bytearray(raw[:old_size])
    struct.pack_into('<Q',out,0x20,phoff);struct.pack_into('<H',out,0x38,phnum)
    struct.pack_into('<Q',out,0x28,native_shoff);struct.pack_into('<H',out,0x3c,owner)
    def offset(va):
        p=next(p for p in actual if p['p_type']=='PT_LOAD'and p['p_vaddr']<=va<p['p_vaddr']+p['p_filesz'])
        return p['p_offset']+va-p['p_vaddr']
    dynamic=elf.get_section_by_name('.dynamic')
    init_index=next(i for i,t in enumerate(dynamic.iter_tags())if t.entry.d_tag=='DT_INIT')
    init_at=dynamic['sh_offset']+16*init_index+8
    boot=struct.unpack_from('<Q',raw,init_at)[0];call=boot+21*4
    word=struct.unpack_from('<I',raw,offset(call))[0]
    if word&0xfc000000!=0x94000000:raise ValueError('Look-model initializer call differs')
    delta=word&0x3ffffff
    if delta&0x2000000:delta-=0x4000000
    old_init=call+4*delta
    if any(s['sh_addr']<=old_init<s['sh_addr']+s['sh_size']for s in owned if s['sh_flags']&2):
        raise ValueError('Look initializer calls another extra model')
    struct.pack_into('<Q',out,init_at,old_init)
    veneers=elf.get_section_by_name('.a7look.veneers')
    out[veneers['sh_offset']:veneers['sh_offset']+veneers['sh_size']]=bytes(veneers['sh_size'])
    previous_relocations=[]
    originals={0x5b7fa90:0x502ba98,0x5b9cb10:0x50d8d80,0x5a2fe38:0x5998e48}
    enum_section=elf.get_section_by_name('.a7look.enums')
    if enum_section is not None:
        data=enum_section.data()
        if len(data)!=368 or struct.unpack_from('<4I',data)!=(0x4e453741,2,2135,identity['count']-6):
            raise ValueError('Native enum source declaration differs')
        originals.update(struct.iter_unpack('<2Q',data[16:]))
        originals[0x5b874a8]=0x421f1f8
    for section in elf.iter_sections():
        if section['sh_type']!='SHT_RELA':continue
        for i,row in enumerate(section.iter_relocations()):
            if row['r_offset']not in originals:continue
            if row['r_info_type']!=1027:raise ValueError('Look table relocation is not relative')
            position=section['sh_offset']+i*section['sh_entsize']+16
            previous_relocations.append((row['r_offset'],row['r_addend']))
            struct.pack_into('<q',out,position,originals[row['r_offset']])
    if len(previous_relocations)!=len(originals):raise ValueError('Look table relocations missing')
    struct.pack_into('<I',out,offset(extraap.MENU_COUNT),19)
    fields=(identity['count']-6)*11;keys=elf.get_section_by_name('.a7look.keys').data()
    live=struct.unpack_from(f'<{fields}I',keys);setting=struct.unpack_from(f'<{fields}I',keys,align(fields*4,8))
    defaults=dict(mapping=[dict(live=dict(key=a),setting=dict(key=b))for a,b in zip(live,setting)])
    output=Path(output);output.mkdir(parents=True,exist_ok=False)
    address=elf.get_section_by_name('.a7look.model.text')['sh_addr']
    build(zig,output/'previous-model',address,identity['count'],
          native_enums=elf.get_section_by_name('.a7look.enums')is not None)
    # This temporary linkage calculates the old model's expected bytes. It
    # is discarded; every actual installed window must match before undo.
    expected,plan=link(out,output/'previous-model',defaults,activate_slot7=True,_inverse_plan=True)
    reference=ELFFile(BytesIO(expected))
    for s in owned:
        if s['sh_type']=='SHT_NOBITS'or s.name=='.a7look.phdr':continue
        other=reference.get_section_by_name(s.name)
        if other is None or s['sh_addr']!=other['sh_addr']or s.data()!=other.data():
            raise ValueError('Existing compiled look component differs: '+s.name)
    if boot!=plan['new_DT_INIT']:raise ValueError('Existing look initializer differs')
    expected_relocations={r['pointer']:r['after']for r in
        plan['native_journal_relocations']+plan['native_menu_relocations']+plan.get('native_enum_relocations',[])}
    if dict(previous_relocations)!=expected_relocations:raise ValueError('Existing look table targets differ')
    for row in plan['native_windows']:
        at=row['offset'];before=bytes.fromhex(row['before']);after=bytes.fromhex(row['after'])
        # Earlier installed models declared the label hook but their retained
        # native entry still jumped past it. Both exact entry branches have
        # the same predecessor and identical model code/data sections.
        if row['address']==0x1b5cd7c and raw[at:at+len(before)]==before:
            continue
        current=raw[at:at+len(after)]
        # The first 18-slot linker only changed the low add immediate.
        legacy_journal=row['address']==0x36e8028 and current==before[:4]+after[4:]
        if current!=after and not legacy_journal:
            raise ValueError('Existing look window differs at '+hex(row['address']))
        out[at:at+len(before)]=before
    report=dict(status='NATIVE_MODEL_REMOVED',slots=identity['count'],camera_io=False,
        original_file_bytes=len(raw),predecessor_bytes=len(out),old_DT_INIT=boot,new_DT_INIT=old_init,
        native_windows=len(plan['native_windows']),native_sections=owner,native_program_headers=phnum,
        only_declared_model_removed=True,precapture_and_playback_retained=True,
        UI_patch_removed=ui_patch is not None)
    (output/'report.json').write_text(json.dumps(report,indent=2)+'\n')
    return bytes(out),report
