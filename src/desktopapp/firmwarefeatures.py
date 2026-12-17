"""Offline feature dependencies and byte ownership for the final firmware."""
import base64
import copy
from pathlib import Path


def options(args,*,existing_precapture=False):
    from .firmwaresound import selection
    from . import VERSION
    selection(args)
    custom=bool(args.get('custom_looks',bool(args.get('preset_pack') or args.get('looks'))))
    slots=args.get('custom_slots',12 if custom else 6)
    if type(slots)is not int or slots not in (6,12,18):
        raise ValueError('请选择6、12或18个自定义外观槽')
    if slots>6 and not custom:
        raise ValueError('扩展LUT槽位需要启用自定义外观')
    if args.get('voice_cleanup') is False:
        raise ValueError('本地固件必须删除无障碍音频并禁用无障碍功能')
    if (args.get('ssh') or args.get('preset_pack') or args.get('looks')) and not custom:
        raise ValueError('索尼云创接口和外观素材依赖启用自定义创意外观')
    group_version=str(args.get('update_version',VERSION)).startswith('4.')
    if args.get('precapture') and not (existing_precapture and group_version):
        raise ValueError('预拍摄仅用于已有4.x群内固件')
    fixed=bool(args.get('fixed_looks',custom))
    if fixed and not custom:raise ValueError('固定外观数据区依赖自定义创意外观')
    if slots>6 and not fixed:raise ValueError('扩展LUT槽位需要固定外观数据区')
    raw_screen=args.get('screen_color')
    if raw_screen is None or raw_screen is False:
        screen_color=None
    else:
        from looktool import screencolor
        screen_color=screencolor.normalize(raw_screen)
        if screen_color and screen_color.get('in_camera_menu') and not fixed:
            raise ValueError('机内实时屏幕色彩菜单依赖固定外观数据区（请启用自定义外观）')
    return dict(custom_looks=custom,custom_slots=slots,fixed_looks=fixed,vertical=bool(args.get('vertical')),voice_cleanup=True,precapture=bool(existing_precapture and group_version),
                ssh=bool(args.get('ssh')),sound=bool(args.get('sound')),fl23=bool(args.get('fl23',True)),
                whitebalance=bool(args.get('whitebalance')),histogram_level=bool(args.get('histogram_level')),
                screen_color=screen_color)


class Composition:
    """A later feature may not replace bytes already assigned to another feature."""
    def __init__(self,current):
        self.current=dict(current);self.owners={};self.rows=[]

    def apply(self,name,changes,*,replaces=(),grows=()):
        from looktool.checkpointworker import differences
        rows=[]
        for filename,after in changes.items():
            before=self.current[filename]
            if len(before)!=len(after) and (filename not in grows or len(after)<len(before)):
                raise ValueError('Feature resized a program: '+name)
            for at,old,new in differences(before,after[:len(before)]):
                # differences() coalesces nearby edits; ownership covers changed bytes only.
                for i,(a,b) in enumerate(zip(old,new)):
                    if a==b:continue
                    key=(filename,at+i)
                    if key in self.owners and self.owners[key]not in replaces:raise ValueError('功能写入冲突：'+name+' / '+self.owners[key]+' / '+filename+' / '+hex(at+i))
                    rows.append(key)
            rows.extend((filename,at)for at in range(len(before),len(after)))
        for key in rows:self.owners[key]=name
        self.current.update(changes);self.rows.append(dict(feature=name,changed_bytes=len(rows)))


def neutral_looks(current,records):
    from looktool import device_layout,lookfile,photoformat,photobasis
    cp=device_layout.replace(current['appFw.so'],current['cpapp-b.bin'],{1:bytes(1215)},hash_checks=False,transitions=False)[2]['cpapp-b.bin']
    bank=photoformat.extract_bank(cp,records[1][0x02a40001].data,records[1][0x02a4000d].data,
        gamma_table_va=0x1209480,regular_row=0,still_row=10,color_parameter=0)[0]
    stage=photobasis.pack(bank)[1]
    return [dict(slot=i,name='ST',document=dict(schema=lookfile.SCHEMA,target=lookfile.TARGET,base='ST',name='ST',
        table_format=lookfile.FORMAT,table_base64=base64.b64encode(bytes(1215)).decode(),native_photo=copy.deepcopy(stage))) for i in range(1,7)]


def resources(current,records,features,selected=(),*,existing_profile=False):
    from looktool import voicelock,verticalpersist,nativebuild
    import sys
    result={'appFw.so':voicelock.patch(current['appFw.so'])}
    wanted=[voicelock.settings(current['appFw.so'],records),{}]
    wanted[0].update(verticalpersist.field(current['appFw.so'],records,features['vertical']))
    files={}
    icons={row['slot']:row['document']['menu_icon'] for row in selected if row['document'].get('menu_icon') is not None}
    if existing_profile:
        from .menuicons import replace
        # Existing4.11 already carries its portrait banks. Replacing those
        # banks from stock templates would erase unselected custom artwork.
        for orientation in ('32','23'):
            for group in (0,1):
                name=f'image_{group:02d}_{orientation}_IPSX.uxc'
                if icons:
                    from looktool import device_layout
                    count=len(device_layout.structural_ap(current['appFw.so'])['label_ids'])
                    files['/share/app/'+name]=replace(current['images/'+name],icons,group=group,all_views=True,custom_slots=count)[0]
        if features['vertical'] and 'images/image_02_23_IPSX.uxc'not in current:
            from . import portraitresources
            files['/share/app/image_02_23_IPSX.uxc']=portraitresources.targets()[2]
        return result,wanted,files
    if icons:
        from .menuicons import replace
        current=dict(current)
        for group in (0,1):
            name=f'image_{group:02d}_32_IPSX.uxc'
            changed,_=replace(current['images/'+name],icons,group=group,all_views=True)
            current['images/'+name]=changed
            files['/share/app/'+name]=changed
    if features['vertical']:
        sys.path.insert(0,str(nativebuild.ROOT/'src/vertical'))
        from verticaltool import portraitlayout,portraitgauge
        from . import portraitresources
        # Starting from official bytes: no old compensated AP layout is accepted.
        if portraitlayout.active(current['appFw.so']):raise ValueError('旧竖屏补偿不能与独立竖屏资源组合')
        for at,expected in ((portraitgauge.OFFSET,portraitgauge.BEFORE),(portraitgauge.VERTICAL_OFFSET,portraitgauge.VERTICAL_BEFORE)):
            if current['appFw.so'][at:at+len(expected)]!=expected:raise ValueError('Native portrait gauge layout differs')
        for i,raw in enumerate(portraitresources.targets(icons)):
            files[f'/share/app/image_{i:02d}_23_IPSX.uxc']=raw
    elif features['custom_looks']:
        # The API updates all four icon banks even with portrait layout off.
        from . import portraitresources
        for group,raw in enumerate(portraitresources.targets(icons)[:2]):
            files[f'/share/app/image_{group:02d}_23_IPSX.uxc']=raw
    if features.get('screen_color') and features['screen_color'].get('in_camera_menu'):
        from looktool import screencolormenu
        # BK4 defaults: 0x7d2 (0x02cf0476) = 4 Standard temperature, 0x7d3
        # (0x02cf0477) = 8 boot-default profile. Screen Reader 0x7d1
        # (0x02cf0475) is left to the voice lock, which keeps it at 1 (Off).
        for key,value in ((screencolormenu.TEMP_KEY,screencolormenu.BOOT_TEMP_RAW),
                          (screencolormenu.PROFILE_KEY,screencolormenu.BOOT_PROFILE_RAW)):
            if key not in records[0] or len(records[0][key].data)!=1:
                raise ValueError('LCD color menu setting is missing: '+hex(key))
            wanted[0][key]=bytes((value,))
        for fname in screencolormenu.UXC_LABELS_BY_FILE:
            raw_uxc=current.get('strings/'+fname)
            if raw_uxc is None:raise ValueError('LCD color menu string resource is missing: '+fname)
            files['/share/app/'+fname],_=screencolormenu.relabel_uxc(raw_uxc,filename=fname)
    return result,wanted,files


def compose(current,records,args):
    from looktool import bundle,whitebalance,screencolor,device_layout,photoio,fixedbank,fixedbankcode
    from . import lookidentity,firmwareprecapture
    resident=lookidentity.resident(current)
    existing_profile=fixedbankcode.present(current['cpapp-b.bin'])
    features=options(args,existing_precapture=resident and firmwareprecapture.present(current['appFw.so']));looks=args.get('looks',[])
    if args.get('preset_pack'):
        from .presets import resolve
        looks=resolve(dict(preset_pack=args['preset_pack'],looks=looks))['looks']
    selection,selected=bundle.documents(dict(fl23=features['fl23'],sound=features['sound'],looks=looks),allow_menu_icons=True,
        custom_slots=features['custom_slots'])
    if existing_profile and selection['fl23']:
        from looktool.direct import MENU_FLAGS
        if all(current['appFw.so'][at:at+2]==b'\1\0'for at in MENU_FLAGS):
            # The existing profile already provides FL2/FL3. Its fixed color
            # converter must not be replaced by the legacy installer again.
            selection['fl23']=False
    if features['custom_looks'] and not selected and not existing_profile:selected=neutral_looks(current,records)
    existing_extended=existing_profile and fixedbank.parse(fixedbank.extract_cp(current['cpapp-b.bin']))['count']>6
    initial=[] if existing_extended else [row for row in selected if row['slot']<=6]
    target,wanted,_=bundle.plan(current,records,selection,initial)
    composition=Composition({n:current[n] for n in ('appFw.so','cpapp-b.bin','libmpr.so')if n in current})
    composition.apply('looks-and-native-sound',{n:target[n] for n in composition.current})
    fixed=None
    if features['custom_looks']:
        from looktool import fixedlooks
        mask=device_layout.structural_ap(target['appFw.so'])['mask']&63
        composition.apply('fixed-creative-looks',{'appFw.so':fixedlooks.patch(target['appFw.so'],mask)},replaces=('looks-and-native-sound',))
        target.update(composition.current)
        fixed=fixedlooks.inspect(target['appFw.so'])
    if features['whitebalance']:
        composition.apply('whitebalance',{'cpapp-b.bin':whitebalance.plan(target['cpapp-b.bin'],True)})
        target.update(composition.current)
    in_camera_menu=bool(features['screen_color'] and features['screen_color'].get('in_camera_menu'))
    if in_camera_menu and existing_profile:
        raise ValueError('机内实时屏幕色彩菜单需基于官方 2.01 固件构建，暂不支持叠加在已有 4.x 群内固件上')
    # Selected with stock values: an existing fixed adjustment is removed, not kept.
    raw_screen=args.get('screen_color')
    stock_color=existing_profile and isinstance(raw_screen,dict) and raw_screen.get('enabled') is not False and not features['screen_color']
    if (features['screen_color'] and not in_camera_menu) or stock_color:
        from looktool import screencolormenu
        if screencolormenu.live_hooks_present(target['cpapp-b.bin']):
            raise ValueError('当前固件已带机内屏幕色彩菜单，不能再叠加固定调色；请从官方 2.01 固件重新构建')
        composition.apply('screen-color',{'cpapp-b.bin':screencolor.plan(target['cpapp-b.bin'],features['screen_color'])})
        target.update(composition.current)
    if features['histogram_level']:
        from looktool import histlevel
        composition.apply('histogram-level',{'appFw.so':histlevel.patch(target['appFw.so'])})
        target.update(composition.current)
    if features['sound']:
        import boot_sound,targeted_sound
        composition.apply('sound-loader',{'appFw.so':targeted_sound.loader_plan(target['appFw.so'])[0]})
        target.update(composition.current)
    from .firmwaresound import prepare as prepare_sound
    sound_files,custom_sound=prepare_sound(args)
    if custom_sound:
        import targeted_sound
        sound_programs,_=targeted_sound.program_plan(target['appFw.so'],target['cpapp-b.bin'],custom_sound['selection'])
        composition.apply('custom-shutter-selection',sound_programs,replaces=('looks-and-native-sound','sound-loader'))
        target.update(composition.current)
    programs,fields,files=resources(target,records,features,initial,existing_profile=existing_profile)
    files.update(sound_files)
    composition.apply('voice-disable',programs);target.update(composition.current)
    if in_camera_menu:
        from looktool import screencolormenu
        composition.apply('screen-color-menu-ap',{'appFw.so':screencolormenu.patch_ap(target['appFw.so'])},replaces=('voice-disable',))
        target.update(composition.current)
    for chip in (0,1):
        for key,value in fields[chip].items():
            if key in wanted[chip] and wanted[chip][key]!=value:raise ValueError('功能设置冲突：'+hex(key))
        wanted[chip].update(fields[chip])
    device_layout.structural(target['appFw.so'],target['cpapp-b.bin'])
    if photoio.present(target['cpapp-b.bin']):photoio.inspect(target['cpapp-b.bin'])
    fixed_storage=None;identity=None
    if features['fixed_looks'] and not existing_profile:
        from .fixedruntime import prepare_source
        extra_code=None
        if in_camera_menu:
            from looktool import screencolormenu
            _,live_cp_code,_=screencolormenu.assemble_live_cp(features['screen_color'])
            extra_code=(screencolormenu.LIVE_CODE_OFFSET,live_cp_code)
        cp,image,fixed_storage=prepare_source(target,Path(args['workspace'])/'fixed-look-source',records,initial,extra_code=extra_code)
        composition.apply('fixed-look-source',{'cpapp-b.bin':cp},replaces=('looks-and-native-sound',))
        target.update(composition.current)
        device_layout.structural(target['appFw.so'],target['cpapp-b.bin'])
    if features['fixed_looks'] and (resident or features['custom_slots']>6):
        # Preserve existing4.11 code/state. The six-slot migration below owns
        # a different predecessor and must never clear this resident source.
        for path,raw in files.items():
            if path.startswith('/share/app/image_'):target['images/'+Path(path).name]=raw
        documents={row['slot']:dict(row['document'],name=row['name'])for row in selected if existing_extended or row['slot']>6}
        changes,assets,defaults,identity=lookidentity.prepare(target,Path(args['workspace'])/'look-identity',
            slots=features['custom_slots'],zig=args.get('zig'),documents=documents)
        composition.apply('look-identity',changes,grows=('appFw.so',),
            replaces=('looks-and-native-sound','fixed-creative-looks','fixed-look-source'))
        target.update(composition.current)
        for name,raw in assets.items():
            target[('images/'if name.startswith('image_')else'resources/')+name]=raw
            if name.startswith('image_'):files['/share/app/'+name]=raw
        if defaults is not None:target['settings-ram.bin']=target['settings-saved.bin']=defaults
        from looktool import fixedlooks
        fixed=fixedlooks.inspect(target['appFw.so'])
        if identity['CP_consumers'] is None:
            code_bytes=identity['CP_photo_writer']['code_bytes']
        else:
            code_bytes=identity['CP_consumers']['code_copy_bytes']
        fixed_storage=dict(slots=identity['slots'],image_bytes=identity['fixed_bank_bytes'],
            CP=identity['CP_provision'],code_bytes=code_bytes,camera_io=False)
        device_layout.structural(target['appFw.so'],target['cpapp-b.bin'])
    if features['fixed_looks'] and fixed_storage is None:
        bank=fixedbank.parse(fixedbank.extract_cp(target['cpapp-b.bin']))
        fixed_storage=dict(slots=bank['count'],image_bytes=bank['bytes'],
            code_bytes=fixedbankcode.inspect(target['cpapp-b.bin'])['program_copy_bytes'],camera_io=False)
    if in_camera_menu:
        from looktool import screencolormenu
        composition.apply('screen-color-menu-cp',{'cpapp-b.bin':screencolormenu.patch_cp_live(target['cpapp-b.bin'],features['screen_color'])})
        target.update(composition.current)
        device_layout.structural(target['appFw.so'],target['cpapp-b.bin'])
    if features['fixed_looks']or existing_profile:fixedbank.check_startup(target['cpapp-b.bin'])
    removal=None
    if resident and not features['precapture']:
        changes,removal=firmwareprecapture.remove(target)
        if changes:
            composition.apply('public-precapture-removal',changes)
            target.update(composition.current)
    screen_summary=None
    if features['screen_color']:
        if in_camera_menu:
            from looktool import screencolormenu
            screen_summary=screencolormenu.inspect_cp_live(target['cpapp-b.bin'])
        else:
            screen_summary=screencolor.inspect(target['cpapp-b.bin'])
    elif existing_profile:
        # An unselected option keeps what the source firmware already carries; report it.
        from looktool import screencolormenu
        from looktool.fixedregion import SOURCE_CODE_START
        cp=target['cpapp-b.bin'];at=SOURCE_CODE_START+screencolormenu.LIVE_CODE_OFFSET
        size=len(screencolormenu.assemble_live_cp(None)[1])
        if screencolormenu.live_hooks_present(cp) and cp[at:at+size]!=current['cpapp-b.bin'][at:at+size]:
            raise ValueError('重建会丢失机内屏幕色彩菜单的实时代码，请从官方 2.01 固件重新构建')
        try:screen_summary=screencolormenu.inspect_any(target['cpapp-b.bin'])
        except ValueError as error:screen_summary=dict(unrecognized=str(error))
    return target,wanted,selected,files,dict(features=features,stages=composition.rows,
        precapture_removal=removal,screen_color=screen_summary,
        fixed_creative_looks=fixed,fixed_look_storage=fixed_storage,look_identity=identity,custom_shutter_sound=custom_sound,
        menu_icon_slots=[row['slot'] for row in selected if row['document'].get('menu_icon') is not None],camera_io=False)
