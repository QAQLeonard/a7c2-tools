"""Compose native custom-look slots and the available captured-photo identity."""
from io import BytesIO
from pathlib import Path
import importlib,json,struct,sys
from .paths import ROOT


def source_directory():
    for path in [ROOT/'desktop-assets/native-looks',ROOT.parent/'precapture/dev/precapture']:
        if (path/'build_cp_look_identity.py').is_file():return path
    raise ValueError('未找到原生外观构建源')


def resident(current):
    """Identify the existing4.11 code-copy profile, independently of its label."""
    from looktool import fixedbank,fixedbankcode
    cp=current['cpapp-b.bin']
    if not fixedbankcode.present(cp):return False
    return any(row['destination']==0x2700000 and row['bytes']>=0x152d6
        for row in fixedbank.startup_copies(cp))


def extend_defaults(raw,slots=7):
    sys.path.insert(0,str(source_directory()))
    return importlib.import_module('extend_look_defaults').extend(raw,slots)


def retain(current,out,documents,zig=None):
    """Refresh an existing extended profile and its native UI adapters."""
    from looktool import extraap,fixedbank,fixedbankcode,resources,nameworker,iconfile,device_layout
    from . import menuicons,cameraapi
    ap,cp,mpr=(current[name] for name in ('appFw.so','cpapp-b.bin','libmpr.so'))
    model=extraap.inspect(ap);consumers=fixedbankcode.inspect(cp)
    bank=fixedbank.extract_cp(cp)
    slots=fixedbank.parse(bank)['count']
    if consumers['count']!=slots or (slots>6 and (not model or model['count']!=slots)):
        raise ValueError('Existing custom-slot AP/CP wiring differs')
    image=fixedbank.update_documents(cp,bank,documents)if documents else bank
    cp,provision=fixedbank.provision_cp(cp,image)
    defaults,settings=extend_defaults(current['settings-ram.bin'],slots)
    sys.path.insert(0,str(source_directory()))
    if slots>6:
        ap,ui_patch=importlib.import_module('ap_extra_look_ui_patch').apply_ui_fixes(
            ap,playback_identity=b'A7LookPhotoID\0'in ap)
    else:
        ap,ui_patch=importlib.import_module('build_ap_playback_identity').refresh_font_table(ap)
    assets={}
    if documents:
        names={slot:doc['name'] for slot,doc in documents.items()}
        labels=device_layout.structural_ap(ap)['label_ids']
        for name in nameworker.filenames():
            assets[name]=resources.rename(current['resources/'+name],names,labels)[0]
        icons={slot:iconfile.for_document(doc)for slot,doc in documents.items()}
        for orientation in ('32','23'):
            for group in (0,1):
                name=f'image_{group:02d}_{orientation}_IPSX.uxc'
                assets[name]=menuicons.replace(current['images/'+name],icons,group=group,all_views=True,custom_slots=slots)[0]
    changes={'appFw.so':ap,'cpapp-b.bin':cp,'libmpr.so':mpr}
    for name,raw in changes.items():(out/name).write_bytes(raw)
    report=dict(slots=slots,id_bytes=4,existing_CP_MPR_retained=True,
        AP_ui_refreshed=True,AP_ui_patch=ui_patch,
        CP_provision=provision,
        CP_consumers=dict(code_copy_bytes=consumers['program_copy_bytes']),
        AP_model={k:v for k,v in model.items()if k!='words'}if model else None,defaults=settings,
        fixed_bank_bytes=len(fixedbank.extract_cp(cp)),camera_io=False)
    cameraapi.build(changes,out/'api',zig=zig)
    (out/'composition.private.json').write_text(json.dumps(report,indent=2)+'\n')
    return changes,assets,defaults,report


def prepare(current,output,*,slots=7,zig=None,documents=None):
    from looktool import fixedbank,fixedbankcode,photofull,photoformat,fixedlooks,fixedlookscode,iconfile,extraslots
    from looktool.nativebuild import zig_command
    from elftools.elf.elffile import ELFFile
    if type(slots)is not int or not 6<=slots<=18:raise ValueError('请选择6至18个自定义槽')
    out=Path(output);out.mkdir(parents=True,exist_ok=False)
    source=source_directory();sys.path.insert(0,str(source))
    frame_module=importlib.import_module('build_cp_frame_identity')
    cp_writer=importlib.import_module('build_cp_look_identity').build
    mpr_reader=importlib.import_module('build_mpr_look_identity').build
    ap_display=importlib.import_module('build_ap_playback_identity').build
    documents=documents or {}
    if not current.get('libmpr.so'):raise ValueError('照片回放需要原厂 libmpr.so')
    cp_source=current['cpapp-b.bin'];bank=fixedbank.parse(fixedbank.extract_cp(cp_source))
    playback=importlib.import_module('build_ap_playback_identity')
    has_playback=b'A7LookPhotoID\0' in current['appFw.so']
    if bank['count']>6 and not has_playback:
        raise ValueError('旧扩槽固件没有照片短名称，请使用官方 2.01 重新生成')
    if bank['count']>6:
        # Retaining the playback adapter also retains the entire old model.
        # Reject unsafe legacy inputs before either retain or expansion.
        declaration=ELFFile(BytesIO(current['appFw.so'])).get_section_by_name('.a7look.enums')
        importlib.import_module('ap_extra_look_layout').checked_enum_sources(
            declaration.data() if declaration is not None else b'',bank['count']-6)
    if slots==bank['count'] and has_playback:
        return retain(current,out,documents,zig)
    previous_slots=bank['count'];upgrading=previous_slots>6
    if previous_slots>slots:raise ValueError('当前入口保留已有自定义槽，不缩减槽数')
    compiler=Path(zig_command(zig)[0])
    predecessor=None
    if upgrading:
        cp_source,previous_consumers=extraslots.canonical(cp_source)
        predecessor=importlib.import_module('unhook_ap_extra_look_model').remove(
            current['appFw.so'],compiler,out/'previous-AP')
    (out/'source-cp.bin').write_bytes(cp_source)
    frame=None
    if resident(current):
        frame=frame_module.build(compiler,out/'source-cp.bin',out/'frame',slots)
        if upgrading:
            cp=(out/'frame/cpapp-b.frame-id.bin').read_bytes()
            writer=dict(code_bytes=frame['new_code_copy_bytes'],
                captured_frame_reader=frame['symbols']['pc_parameter_read_look_id'],
                existing_text_writers_retained=True,camera_io=False)
        else:
            cp,writer=cp_writer((out/'frame/cpapp-b.frame-id.bin').read_bytes(),
                frame['new_code_copy_bytes'],frame['symbols']['pc_parameter_read_look_id'])
    else:
        cp=cp_source
        copies=[row for row in fixedbank.startup_copies(cp)if row['destination']==0x2700000]
        if len(copies)!=1:raise ValueError('固定外观程序的原生复制范围不一致')
        if has_playback:
            writer=dict(code_bytes=copies[0]['bytes'],existing_text_writers_retained=True,camera_io=False)
        else:
            cp,writer=cp_writer(cp,copies[0]['bytes'])
    entries=list(bank['entries']);identities=list(bank['ids'])
    if slots>6:
        basis=photoformat.PhotoBank.unpack(bank['basis'])
        kind,record=photofull.entry(cp,basis,None)
        for _ in range(slots-previous_slots):
            entries.append((bytes(1215),record,kind));identities.append(None)
    image=fixedbank.build(bank['native'],bank['basis'],entries,
        bank['mask']|(((1<<slots)-1)^63),ids=identities)
    if documents:image=fixedbank.update_documents(cp,image,documents)
    cp,provision=fixedbank.provision_cp(cp,image)
    consumer=None
    if slots>6:cp,consumer=extraslots.build(cp,writer['code_bytes'])
    ap=predecessor[0]if upgrading else current['appFw.so']
    state=fixedlooks.inspect(ap)if fixedlooks.present(ap)else None
    if state and state['enabled']:
        normalized=bytearray(ap)
        for at,raw in fixedlookscode.status_icons(state['mask']).items():normalized[at:at+len(raw)]=raw
        name_entry=0x352883c
        retired=fixedlookscode.asm(['b 0x3528830'],name_entry)
        if normalized[name_entry:name_entry+4]==retired:
            normalized[name_entry:name_entry+4]=fixedlookscode.NOP
        ap=bytes(normalized)
    if upgrading or has_playback:
        display=dict(existing_playback_retained=True,camera_io=False)
        mpr=current['libmpr.so'];mpr_report=dict(existing_MPR_reader_retained=True,camera_io=False)
    else:
        ap,display=ap_display(ap,adaptive_fonts=slots==6)
        mpr,mpr_report=mpr_reader(current['libmpr.so'])
    resources={};defaults=None;settings=None;model=None
    if slots>6:
        defaults,settings=extend_defaults(current['settings-ram.bin'],slots)
        build_model=importlib.import_module('build_ap_extra_look_model').build
        link_model=importlib.import_module('link_ap_extra_look_model').link
        elf=ELFFile(BytesIO(ap))
        base=(max(p['p_vaddr']+p['p_memsz']for p in elf.iter_segments()if p['p_type']=='PT_LOAD')+65535)&~65535
        prefix=((elf['e_phnum']+2)*56+255)&~255
        build_model(compiler,out/'model',base+prefix,slots)
        ap,model=link_model(ap,out/'model',settings,activate_slot7=True)
        ap,model['ui_patch']=importlib.import_module('ap_extra_look_ui_patch').apply_ui_fixes(
            ap,playback_identity=b'A7LookPhotoID\0'in ap)
        sources={k.split('/',1)[1]:v for k,v in current.items()if k.startswith(('resources/','images/'))}
        document=documents.get(7,{})
        resources,resource_report=importlib.import_module('ap_extra_look_resources').build(
            sources,ROOT,document.get('name','ST'),iconfile.for_document(document),
            slots=slots,documents=documents if slots>7 else None)
        if upgrading and any(slot<=6 for slot in documents):
            from looktool import resources as names_module,nameworker
            from . import menuicons
            names={slot:doc['name']for slot,doc in documents.items()if slot<=6}
            labels=list(range(0x0200ab2c,0x0200ab2c+slots))
            for name in nameworker.filenames():resources[name]=names_module.rename(resources[name],names,labels)[0]
            icons={slot:iconfile.for_document(doc)for slot,doc in documents.items()if slot<=6}
            for orientation in ('32','23'):
                for group in (0,1):
                    name=f'image_{group:02d}_{orientation}_IPSX.uxc'
                    resources[name]=menuicons.replace(resources[name],icons,group=group,all_views=True,custom_slots=slots)[0]
        (out/'resources.json').write_text(json.dumps(resource_report,indent=2)+'\n')
    changes={'appFw.so':ap,'cpapp-b.bin':cp,'libmpr.so':mpr}
    for name,raw in changes.items():(out/name).write_bytes(raw)
    report=dict(slots=slots,id_bytes=4,frame=frame,CP_photo_writer=writer,
        upgraded_from_slots=previous_slots if upgrading else None,
        previous_AP_model=predecessor[1]if upgrading else None,
        CP_provision=provision,CP_consumers=consumer,AP_playback=display,MPR_reader=mpr_report,
        AP_model=model,defaults=settings,fixed_bank_bytes=len(image),
        original_six_records_preserved=not any(i in documents for i in range(1,7)),
        existing_records_preserved=not any(i in documents for i in range(1,previous_slots+1)),
        camera_io=False)
    if report['original_six_records_preserved']:
        actual=fixedbank.parse(fixedbank.extract_cp(cp))
        if actual['entries'][:6]!=bank['entries'][:6]or actual['ids'][:6]!=bank['ids'][:6]:
            raise ValueError('Original six records changed during extension')
    if report['existing_records_preserved']:
        actual=fixedbank.parse(fixedbank.extract_cp(cp))
        if actual['entries'][:previous_slots]!=bank['entries']or actual['ids'][:previous_slots]!=bank['ids']:
            raise ValueError('Existing records changed during extension')
    from . import cameraapi
    cameraapi.build(changes,out/'api',zig=compiler)
    (out/'composition.private.json').write_text(json.dumps(report,indent=2)+'\n')
    return changes,resources,defaults,report
