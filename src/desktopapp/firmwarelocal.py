"""Build a C2 firmware candidate locally, optionally signed by its owner.

No USB, SSH, block device or device updater operation occurs here.
The FDAT model/header, auxiliary environment and unchanged TAR members retain
their original identities. Signing and stock-device trust are separate stages.
"""
import errno
import io
import json
import os
from pathlib import Path
import shutil
import stat
import struct
import sys
import tarfile
import tempfile
import zlib

from .paths import ROOT, write_json
from . import VERSION

MODEL = 0x20030014
CARD_FILE = 'BODYDATA.DAT'
UNSIGNED_FILE = 'candidate.FDAT.UNSIGNED.bin'
STAGE_PREFIX = '.a7c2-build-'


def _cleanup_output_error(_function, filename, error_info):
    error=error_info[1]
    if not (isinstance(error,FileNotFoundError) and Path(filename).name.startswith('._')):
        raise error


def _candidate_target(directory, name, inputs):
    target=directory/name
    if target.is_symlink() or (target.exists() and not target.is_file()):
        raise ValueError('构建产物目标必须是普通文件：'+str(target))
    if any(Path(value).resolve()==target for value in inputs if value):
        raise ValueError('来源文件与构建产物重名，请将来源文件移到保存目录之外：'+str(target))
    return target


def prepare_output(directory, *, inputs=(), candidate_name=CARD_FILE):
    """Reserve no existing file. The staged build owns a fresh subdirectory."""
    if not str(directory).strip():raise ValueError('请选择固件保存位置')
    out=Path(directory).resolve()
    if out.exists() and not out.is_dir():raise ValueError('固件保存位置必须是文件夹')
    _candidate_target(out,candidate_name,inputs)
    out.mkdir(parents=True,exist_ok=True)
    return out


def stage_output(directory, job, *, inputs=(), candidate_name=CARD_FILE):
    destination=prepare_output(directory,inputs=inputs,candidate_name=candidate_name)
    out=Path(tempfile.mkdtemp(prefix=STAGE_PREFIX,dir=destination))
    write_json(Path(job)/'backend-workspace.private.json',dict(workspace=str(out)))
    return out,destination


def finish_output(out, report, job, *, destination, inputs=()):
    """Publish the verified candidate as the last step on the output filesystem."""
    destination=Path(destination).resolve()
    if out.is_symlink() or out.parent!=destination or not out.name.startswith(STAGE_PREFIX):
        raise ValueError('构建暂存目录不属于当前输出目录：'+str(out))
    signed=bool(report.get('signed'))
    name=CARD_FILE if signed else UNSIGNED_FILE
    candidate=out/name
    if candidate.is_symlink() or not candidate.is_file() or Path(report['candidate'])!=candidate:
        raise ValueError('已校验的固件产物不在暂存目录')
    final=_candidate_target(destination,name,inputs)
    published=dict(report,candidate=str(final),workspace=str(destination))
    records=out
    if signed:
        job=Path(job).resolve()
        job.mkdir(parents=True,exist_ok=True)
        records=Path(tempfile.mkdtemp(prefix='firmware-output-',dir=job))
        for name in ('baseline','ssh','firmware-public.pem','composition.private.json','capacity.private.json'):
            source=out/name
            if source.exists():
                record_target=records/name
                try:source.rename(record_target)
                except OSError as error:
                    if error.errno!=errno.EXDEV:raise
                    if source.is_dir():
                        shutil.copytree(source,record_target,copy_function=shutil.copyfile,
                                        ignore=shutil.ignore_patterns('._*','.DS_Store'))
                    else:shutil.copyfile(source,record_target)
        if (records/'baseline').is_dir():
            published['baseline']=str(records/'baseline')
        if 'signature_validation' in report:
            published['signature_validation']=dict(report['signature_validation'],candidate=str(final))
            write_json(records/'signature.private.json',published['signature_validation'])
        for target in out.iterdir():
            if target in (candidate,out/'build.private.json'):continue
            if target.is_symlink() or not target.is_dir():target.unlink()
            else:shutil.rmtree(target,onerror=_cleanup_output_error)
        published['intermediate_files_removed']=True
    else:
        published['workspace']=str(out)
    published['build_record']=str(records/'build.private.json')
    write_json(Path(job)/'backend-workspace.private.json',dict(workspace=str(records)))
    write_json(records/'build.private.json',published)
    try:
        candidate.replace(_candidate_target(destination,final.name,inputs))
    except (OSError,ValueError) as exc:
        if signed:
            write_json(records/'build.private.json',dict(report,phase='FAILED',error=str(exc)))
        raise
    report.update(published)
    if signed:
        shutil.rmtree(out,ignore_errors=True)
    return records


IMAGE_NAMES = {'rootfs':'0700_part_image/dev/nflasha7',
               'cp':'0700_part_image/dev/nflasha8', 'usr':'0700_part_image/dev/nflasha15'}


def stream_bytes(stream):
    return b''.join(iter(lambda:stream.read(65536),b''))


def tools():
    sys.path.insert(0,str(ROOT/'src/desktopapp/vendor'))
    from fwtool.sony import fdat,dat
    from fwtool.archive import ext2,fat
    return fdat,dat,ext2,fat


def version_bytes(value):
    import re
    if not re.fullmatch(r'[0-9]\.[0-9]{2}',value):
        raise ValueError('固件头版本使用 Sony 格式，例如 3.10，而不是 3.1.0')
    major,minor=value.split('.')
    return int(major,16),int(minor,16)


def source_header(source):
    """Read only the source header for the offline firmware picker."""
    fdat,dat,_,_=tools()
    with Path(source).open('rb') as stream:
        magic=stream.read(8);stream.seek(0)
        if magic==fdat.fdatHeaderMagic:plain=stream
        else:
            chunks,_=dat.readChunks(stream)
            _,plain=fdat.decryptFdat(dict(chunks)[dat.fdatChunkType])
        prefix=plain.read(fdat.FdatHeader.size)
        header=fdat.readFdatHeader(io.BytesIO(prefix))
    version = '%x.%02x' % (header.versionMajor, header.versionMinor)
    if header.model!=MODEL or version!='2.01':
        raise ValueError('请选择官方 A7C II（ILCE-7CM2）2.01 BODYDATA.DAT')
    return dict(version=version,custom_slots=6)


def decode(source,destination,*,versions=('2.01',)):
    fdat,dat,_,_=tools()
    with Path(source).open('rb') as original,Path(destination).open('xb') as target:
        if original.read(8)==fdat.fdatHeaderMagic:
            original.seek(0);plain=original;cipher='plaintext-FDAT'
        else:
            original.seek(0);outer=dat.readDat(original)
            cipher,plain=fdat.decryptFdat(outer.firmwareData)
        plain.seek(0)
        while block:=plain.read(4<<20):target.write(block)
    with Path(destination).open('rb') as stream:
        contents=fdat.readFdat(stream)
        supported=contents.version in versions if versions is not None else (
            contents.version=='2.01' or contents.version.startswith(('3.','4.')))
        if contents.model!=MODEL or not supported:
            raise ValueError('请选择官方 ILCE-7CM2 2.01 固件'if versions==('2.01',)else'请选择 ILCE-7CM2 2.01／已有 3.x、4.x 固件')
    return cipher


def patch_defaults(raw,wanted,source_records,*,scalar_fields=()):
    """Edit only declared fields of official defaults, not body backups."""
    from pmca.backup import BackupFile
    matches=[];start=0
    while (at:=raw.find(b'BK4\0',start))>=0:
        start=at+4
        if at<12:continue
        try:
            stream=io.BytesIO(raw[at-12:]);backup=BackupFile(stream)
        except Exception:continue
        matches.append((at-12,stream,backup))
    if len(matches)!=2 or len(source_records)!=2:
        raise ValueError('Regional default must contain two valid BK4 banks')
    if matches[0][0]+matches[0][2].size>matches[1][0]:
        raise ValueError('Regional default BK4 banks overlap')
    maps=[dict(backup.listProperties())for _,_,backup in matches]
    for chip in (0,1):
        for key,value in wanted[chip].items():
            owners=[i for i,properties in enumerate(maps)if key in properties]
            if owners!=[chip] or key not in source_records[chip]:
                raise ValueError('Regional default target property missing or ambiguous: '+hex(key))
            if maps[chip][key].attr!=source_records[chip][key].attr:
                raise ValueError('Regional default target property attributes differ: '+hex(key))
    result=bytearray(raw)
    for chip,(at,stream,backup) in enumerate(matches):
        properties=maps[chip]
        for key,value in wanted[chip].items():
            original=source_records[chip][key].data;current=properties[key].data
            if len(current)!=len(original) or len(value)!=len(original):raise ValueError('Regional default property size differs')
            if key in scalar_fields:
                if current not in (b'\0',b'\1') or value not in (b'\0',b'\1'):raise ValueError('Feature switch is not a native boolean')
                backup.setProperty(key,value);continue
            patched=bytearray(current)
            for index,(before,after) in enumerate(zip(original,value)):
                if before!=after:
                    if current[index] not in (before,after):raise ValueError('Regional default edited-byte conflict')
                    patched[index]=after
            backup.setProperty(key,bytes(patched))
        backup.updateChecksum();changed=stream.getvalue()[:backup.size]
        if len(changed)!=backup.size or at+len(changed)>len(result):
            raise ValueError('Regional default BK4 bank size changed')
        result[at:at+len(changed)]=changed
    # Re-parse both updated BK4 banks to confirm structural and checksum integrity.
    final=bytes(result)
    for chip,(at,_,backup) in enumerate(matches):
        verified=BackupFile(io.BytesIO(final[at:at+backup.size]))
        if verified.size!=backup.size:raise ValueError('Patched regional default BK4 bank size differs')
    return final


def rewrite_sum(raw,replacements):
    lines=[];changed=[]
    for line in raw.decode('ascii').splitlines(keepends=True):
        tail='\r\n' if line.endswith('\r\n') else '\n' if line.endswith('\n') else ''
        parts=line.rstrip('\r\n').split(',')
        if len(parts)>10 and parts[0]=='0':
            relative=parts[10]
            matches=[(name,path) for name,path in replacements.items() if name.endswith('/'+relative)]
            if len(matches)>1:raise ValueError('Ambiguous checksum target: '+relative)
            if matches:
                name,path=matches[0];crc=0
                if name in changed:raise ValueError('Duplicate checksum target: '+relative)
                if len(parts[1])!=8 or len(parts[2])!=8:
                    raise ValueError('Checksum target CRC or length is malformed: '+relative)
                int(parts[1],16);int(parts[2],16)
                crc=size=0
                with Path(path).open('rb') as source:
                    while block:=source.read(4<<20):
                        crc=zlib.crc32(block,crc);size+=len(block)
                if size>0xffffffff:raise ValueError('Checksum target exceeds 32-bit size field: '+relative)
                parts[1]=f'{crc&0xffffffff:08x}';parts[2]=f'{size:08x}'
                line=','.join(parts)+tail;changed.append(name)
        lines.append(line)
    if set(changed)!=set(replacements):
        raise ValueError('Checksum list is missing replacement targets')
    encoded=''.join(lines).encode('ascii')
    if len(encoded)!=len(raw):raise ValueError('Rewritten checksum list length changed')
    return encoded,changed


def expected_archive_size(overlay,original):
    """Firmware archive bytes after replacement: only extended PP defaults may grow it."""
    if overlay['method']=='R5_SAME_LENGTH_MEMBER_OVERLAY':return original
    if overlay['source_bytes']!=original:raise ValueError('Original firmware archive length differs from its header')
    padded=lambda size:(size+511)&~511
    return original+sum(padded(row['after_bytes'])-padded(row['before_bytes']) for row in overlay['resized_members'])


def default_template_names(members):
    names=[m.name for m in members if m.isfile()and m.name.startswith('0110_backup/')and m.name.endswith('.bin')]
    if len(names)!=12 or len(set(names))!=12 or not all(n.startswith('0110_backup/SYSIPSX-DSLR/PP/')for n in names):
        raise ValueError('Expected all twelve C2 PP default templates')
    if sum(n.endswith('/CX89700_ALLLANG.bin')for n in names)!=1:
        raise ValueError('C2 default reference template is missing or ambiguous')
    return set(names)


def build(args,job):
    """Produce components, edited images, TAR and plaintext FDAT for VM review."""
    from .worker import setup_runtime
    setup_runtime()
    sys.path.insert(0,str(ROOT/'src/shutter_sound'))
    from looktool.devicesession import modules
    from .imageedit import edit_images,check_environment
    from .firmwarewbi import IMAGE_NAME as WBI_IMAGE_NAME, invalidate_packaged_wbi, audit_packaged_wbi
    from . import firmwarefeatures
    features=firmwarefeatures.options(args)
    source_header(args['sony_firmware'])
    update_version=args.get('update_version',VERSION)
    major,minor=version_bytes(update_version)
    if args.get('looks'):
        from looktool import bundle
        bundle.documents(dict(looks=args['looks']),allow_menu_icons=True,custom_slots=18)
    if args.get('preset_pack'):
        from .presets import resolve
        resolve(args)
    if args.get('automatic_identity'):
        container=args.get('signing_container') or args['sony_firmware']
        with Path(container).open('rb') as source:
            if source.read(8)==tools()[0].fdatHeaderMagic:
                raise ValueError('请选择原始官方 BODYDATA.DAT；应用会自动签名，不需要手动选择密钥')
    signing_private=args.get('signing_private_key')
    signing_public=args.get('signing_public_key')
    if bool(signing_private)!=bool(signing_public):
        raise ValueError('签名时请同时选择配对的 RSA 私钥和公钥')
    check_environment()
    inputs=(args.get('sony_firmware'),args.get('signing_container'),
        args.get('signing_private_key'),args.get('signing_public_key'),(args.get('custom_sound')or{}).get('source'),
        *(row.get('path') for row in args.get('looks',[])))
    candidate_name=CARD_FILE if signing_private or args.get('automatic_identity') else UNSIGNED_FILE
    out,destination=stage_output(args['workspace'],job,inputs=inputs,candidate_name=candidate_name)
    args=dict(args,workspace=str(out))
    report=dict(schema='a7c2-local-firmware/1',phase='PREPARING',camera_io=False,
                signed=False,card_flash_ready=False,physical_tested=False,
                model='ILCE-7CM2',base_version='2.01',update_header_version=update_version,
                workspace=str(out),
                version_rollback_implemented=True,version_rollback_verified=False,
                source=str(Path(args['sony_firmware']).resolve()))
    status=out/'build.private.json';write_json(status,report)
    try:
        if args.get('preset_pack'):
            from .presets import menu_examples
            report['preset_pack']=args['preset_pack']
            args=dict(args,looks=menu_examples(out/'default-menu-icons'),preset_pack=None)
        decoded=out/'original.FDAT.private.bin'
        report['decoder']=decode(args['sony_firmware'],decoded)
        fdat,_,ext2,fat=tools()
        originals=out/'original-images';originals.mkdir()
        overlays=out/'overlays';overlays.mkdir()
        replacements={};current={};default_members={};voice_sources={}
        with decoded.open('rb') as stream:
            header=fdat.FdatHeader.unpack(stream);contents=fdat.readFdat(stream)
            report['source_header_version']=contents.version
            with tarfile.open(fileobj=contents.firmware,mode='r:') as archive:
                members=archive.getmembers()
                default_template_names(members)
                for role,name in IMAGE_NAMES.items():
                    member=archive.getmember(name);path=originals/(role+'.img')
                    with path.open('xb') as target:shutil.copyfileobj(archive.extractfile(member),target)
                member=archive.getmember(WBI_IMAGE_NAME)
                with (originals/'wbi.img').open('xb') as target:
                    shutil.copyfileobj(archive.extractfile(member),target)
                for member in members:
                    if member.isfile() and member.name.startswith('0110_backup/'):
                        raw=archive.extractfile(member).read();default_members[member.name]=raw
                        if member.name.endswith('/CX89700_ALLLANG.bin'):
                            current['settings-ram.bin']=current['settings-saved.bin']=raw
        for role,reader in (('usr',ext2.readExt2),('cp',fat.readFat)):
            with (originals/(role+'.img')).open('rb') as image:
                for entry in reader(image):
                    if not stat.S_ISREG(entry.mode):continue
                    name=entry.path.lstrip('/')
                    if name=='lib/appFw.so':current['appFw.so']=stream_bytes(entry.contents)
                    elif name=='lib/libmpr.so':current['libmpr.so']=stream_bytes(entry.contents)
                    elif name=='cpapp-b.bin':current['cpapp-b.bin']=stream_bytes(entry.contents)
                    elif name.startswith('share/app/'):
                        from looktool.nameworker import filenames
                        base=name.rsplit('/',1)[-1]
                        if base in filenames():current['resources/'+base]=entry.contents.read()
                        if base in {f'image_{i:02d}_{orientation}_IPSX.uxc'for i in range(3)for orientation in ('32','23')}:
                            current['images/'+base]=stream_bytes(entry.contents)
                        if features.get('screen_color') and features['screen_color'].get('in_camera_menu'):
                            from looktool.screencolormenu import UXC_LABELS_BY_FILE
                            if base in UXC_LABELS_BY_FILE:current['strings/'+base]=stream_bytes(entry.contents)
                    elif name.startswith('share/screenreader/'):
                        from .screenreader import NAMES
                        base=name.rsplit('/',1)[-1]
                        if base in NAMES:voice_sources[base]=entry.size
        required_current={'appFw.so','cpapp-b.bin','settings-ram.bin','settings-saved.bin'}
        if features['vertical'] or features['custom_looks'] or args.get('looks'):
            required_current.update(f'images/image_{i:02d}_32_IPSX.uxc' for i in range(3))
        missing_current=sorted(required_current-set(current))
        if missing_current:raise ValueError('官方固件镜像缺少必要文件：'+', '.join(missing_current))
        wbi=overlays/'wbi.img'
        report['packaged_wbi']=invalidate_packaged_wbi(originals/'wbi.img',wbi)
        if report['packaged_wbi']['changed_offsets']:replacements[WBI_IMAGE_NAME]=wbi
        from .screenreader import NAMES,LANGUAGES
        from . import lookidentity
        from looktool import fixedbankcode
        if not fixedbankcode.present(current['cpapp-b.bin']) and set(voice_sources)!=set(NAMES):
            raise ValueError('官方无障碍语音资源不完整，未删除任何来源文件')
        source_records=modules()[1].backup_records(current['settings-ram.bin'])
        target,wanted,selected,resource_files,composition=firmwarefeatures.compose(current,source_records,args)
        features=composition['features']
        write_json(out/'composition.private.json',composition)
        files={'usr':{},'cp':{},'rootfs':{}}
        if composition.get('precapture_removal'):
            for path in composition['precapture_removal']['removed_modules']:
                files['usr'][path]=dict(delete=True)
        for language in LANGUAGES:
            if language+'.bin'in voice_sources:files['usr']['/share/screenreader/'+language+'.bin']=dict(delete=True)
        for path,raw in resource_files.items():
            dest=overlays/Path(path).name;dest.write_bytes(raw)
            files['usr'][path]=dict(source=str(dest),mode=0o644)
        programs=[('appFw.so','usr','/lib/appFw.so'),('cpapp-b.bin','cp','/cpapp-b.bin')]
        if target.get('libmpr.so')!=current.get('libmpr.so'):programs.append(('libmpr.so','usr','/lib/libmpr.so'))
        for name,role,path in programs:
            dest=overlays/name;dest.write_bytes(target[name]);files[role][path]=dict(source=str(dest),mode=0o755 if role=='usr' else 0o644)
        for name,value in target.items():
            if name.startswith('resources/') and value!=current[name]:
                dest=overlays/name.split('/',1)[1];dest.write_bytes(value)
                files['usr']['/share/app/'+dest.name]=dict(source=str(dest),mode=0o644)
        # Subsequent SSH edits are compiled from this exact local baseline.
        # Keep the reference and resources local, never in a diagnostic ZIP.
        baseline=out/'baseline';baseline.mkdir()
        baseline_names=[]
        for name,value in target.items():
            if name.startswith(('resources/','images/')) or name in ('appFw.so','cpapp-b.bin','libmpr.so','settings-ram.bin','settings-saved.bin'):
                if name.startswith('images/'):
                    value=resource_files.get('/share/app/'+name.split('/',1)[1],value)
                path=baseline/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(value)
                baseline_names.append(name)
        for suffix,value in resource_files.items():
            if suffix.startswith('/share/app/image_'):
                name='images/'+Path(suffix).name
                if name not in baseline_names:
                    baseline_file=baseline/name;baseline_file.parent.mkdir(parents=True,exist_ok=True)
                    baseline_file.write_bytes(value);baseline_names.append(name)
        write_json(baseline/'baseline.private.json',dict(schema='a7c2-ssh-update-baseline/1',model='ILCE-7CM2',version='2.01',
            files=sorted(baseline_names),wanted=[{str(k):v.hex() for k,v in fields.items()} for fields in wanted]))
        for name,raw in default_members.items():
            if not name.endswith('.bin'):continue
            from looktool import voicelock,verticalpersist
            changed=patch_defaults(raw,wanted,source_records,scalar_fields=(voicelock.SETTING,voicelock.TRIGGER,verticalpersist.SETTING))
            if composition.get('look_identity'):
                changed,settings=lookidentity.extend_defaults(changed,composition['look_identity']['slots'])
                if settings['mapping']!=composition['look_identity']['defaults']['mapping']:
                    raise ValueError('地区默认模板的新增外观设置映射不一致：'+name)
            if changed!=raw:
                dest=overlays/(name.replace('/','_'));dest.write_bytes(changed);replacements[name]=dest
        if args.get('ssh'):
            from .sshboot import prepare_boot
            additions=prepare_boot(args,out/'ssh',originals/'rootfs.img',target,usr=originals/'usr.img')
            for role,rows in additions.items():files[role].update(rows)
            report['camera_command']='/usr/bin/a7c2-api'
            report['camera_command_bytes']=(out/'ssh/api/a7c2-api').stat().st_size
        elif features['custom_looks'] or features['sound']:
            from .sshboot import prepare_api
            files['usr'].update(prepare_api(target,out/'api',args.get('zig'),sound_available=features['sound']))
            report['camera_command']='/usr/bin/a7c2-api'
            report['camera_command_bytes']=(out/'api/a7c2-api').stat().st_size
        report.update(log_startup_script='/log/a7c2-start.sh'if features['ssh']else None,
                      log_startup_errors_ignored=features['ssh'],log_startup_background=features['ssh'],
                      log_startup_dispatch='background_after_vendor_boot'if features['ssh']else None,
                      log_script_installed_on_device=False,SD_initialization_verified=False)
        edited=edit_images(originals,files,out/'edited-images')
        from .firmwarespace import report as capacity_report
        capacity=capacity_report(originals,edited,files)
        write_json(out/'capacity.private.json',capacity)
        for role,name in IMAGE_NAMES.items():
            if files[role]:replacements[name]=edited[role]
        sums=[]
        groups={'backup.sum':'0110_backup/','part_image.sum':'0700_part_image/'}
        with decoded.open('rb') as stream:
            contents=fdat.readFdat(stream)
            with tarfile.open(fileobj=contents.firmware,mode='r:') as archive:
                for member in archive:
                    if member.isfile() and member.name.endswith('.sum'):
                        prefix=groups.get(Path(member.name).name)
                        targets={name:path for name,path in replacements.items()if prefix and name.startswith(prefix)}
                        raw=archive.extractfile(member).read();changed,ledger=rewrite_sum(raw,targets)
                        if ledger:
                            dest=overlays/(member.name.replace('/','_'));dest.write_bytes(changed)
                            replacements[member.name]=dest;sums+=ledger
        expected={name for name in replacements if any(name.startswith(prefix)for prefix in groups.values())}
        if set(sums)!=expected or len(sums)!=len(set(sums)):
            raise ValueError('Firmware checksum lists do not cover each replacement exactly once')
        archive_path=out/'candidate-firmware.private.tar'
        from .firmwarearchive import replace_members
        with decoded.open('rb') as stream:
            contents=fdat.readFdat(stream)
            report['archive_overlay']=replace_members(contents.firmware,replacements,archive_path)
        candidate=out/'candidate.FDAT.UNSIGNED.bin'
        decoded_size=decoded.stat().st_size
        archive_size=archive_path.stat().st_size
        if header.firmwareOffset<fdat.FdatHeader.size or header.firmwareOffset+header.firmwareSize!=decoded_size:
            raise ValueError('Original FDAT firmware extent does not end at EOF')
        candidate_size=header.firmwareOffset+expected_archive_size(report['archive_overlay'],header.firmwareSize)
        if header.firmwareOffset+archive_size!=candidate_size:
            raise ValueError('Candidate firmware archive length changed')
        with decoded.open('rb') as source:prefix=bytearray(source.read(header.firmwareOffset))
        if len(prefix)!=header.firmwareOffset:raise ValueError('Truncated FDAT prefix')
        report['settings_activation']=dict(enabled=False,method='USB_before_card_update',
            original_update_body_preserved=True)
        prefix[0x20],prefix[0x21]=minor,major
        struct.pack_into('<I',prefix,0x34,archive_size)
        struct.pack_into('<I',prefix,8,zlib.crc32(prefix[12:fdat.FdatHeader.size])&0xffffffff)
        with candidate.open('xb') as result,archive_path.open('rb') as archive:
            result.write(prefix);shutil.copyfileobj(archive,result)
            result.flush();os.fsync(result.fileno())
        if candidate.stat().st_size!=candidate_size:raise ValueError('Candidate FDAT length differs from its header')
        with candidate.open('rb') as stream,decoded.open('rb') as original_fdat:
            cand_head=stream.read(fdat.FdatHeader.size);orig_head=original_fdat.read(fdat.FdatHeader.size)
            if len(cand_head)!=fdat.FdatHeader.size or len(orig_head)!=fdat.FdatHeader.size:
                raise ValueError('Candidate FDAT header readback is truncated')
            expected_head=bytearray(orig_head)
            expected_head[0x20],expected_head[0x21]=minor,major
            struct.pack_into('<I',expected_head,0x34,archive_size)
            struct.pack_into('<I',expected_head,8,zlib.crc32(expected_head[12:fdat.FdatHeader.size])&0xffffffff)
            if cand_head!=bytes(expected_head):raise ValueError('Candidate FDAT header bytes differ outside version/CRC')
            remaining_prefix=header.firmwareOffset-fdat.FdatHeader.size
            while remaining_prefix:
                n=min(4<<20,remaining_prefix)
                if stream.read(n)!=original_fdat.read(n):
                    raise ValueError('Candidate FDAT embedded updater filesystem differs from original')
                remaining_prefix-=n
            stream.seek(0)
            check=fdat.readFdat(stream)
            if (check.model,check.version)!=(MODEL,report['update_header_version']):raise ValueError('Candidate FDAT header readback differs')
            with tarfile.open(fileobj=check.firmware,mode='r:') as archive:
                for name,path in replacements.items():
                    with archive.extractfile(name) as actual,Path(path).open('rb') as expected:
                        while block:=expected.read(4<<20):
                            if actual.read(len(block))!=block:raise ValueError('Candidate member readback differs: '+name)
                        if actual.read(1):raise ValueError('Candidate member has trailing bytes: '+name)
                report['packaged_wbi_final']=audit_packaged_wbi(archive,originals/'wbi.img')
        report.update(phase='OFFLINE_CANDIDATE',candidate=str(candidate),workspace=str(out),
                      changed_members=sorted(replacements),checksum_targets=sorted(set(sums)),
                      whitebalance=bool(args.get('whitebalance')),histogram_level=bool(args.get('histogram_level')),ssh=bool(args.get('ssh')),
                      filter_slots=[row['slot'] for row in selected],
                      menu_icon_slots=composition.get('menu_icon_slots',[]),
                      fixed_creative_looks=composition.get('fixed_creative_looks'),
                      fixed_look_storage=composition.get('fixed_look_storage'),
                      screen_color=composition.get('screen_color'),
                      features=features,voice_audio_removed=sum(name+'.bin'in voice_sources for name in LANGUAGES),
                      voice_bytes_removed=sum(voice_sources.get(name+'.bin',0) for name in LANGUAGES),
                      portrait_resources=sum(path.startswith('/share/app/')for path in resource_files),
                      custom_shutter_sound=composition.get('custom_shutter_sound'),
                      capacity=capacity,
                      note='Plaintext FDAT for offline/VM validation. No trusted signature, no stock-device card-flash acceptance.')
        finish_signing(args,candidate,out,report)
        finish_output(out,report,job,destination=destination,inputs=inputs)
        return report
    except BaseException as exc:
        report.update(phase='FAILED',error=type(exc).__name__+': '+str(exc));write_json(status,report);raise


def finish_signing(args,candidate,out,report):
    """Use the same offline signer from the CLI and desktop build path."""
    if not args.get('signing_private_key') and not args.get('signing_public_key'):
        if not args.get('automatic_identity'):return
        from .identity import signing_paths
        private,public=signing_paths()
        args=dict(args,signing_private_key=str(private),signing_public_key=str(public))
    from .firmwaresign import sign_candidate
    container=args.get('signing_container') or args['sony_firmware']
    with Path(container).open('rb') as source:decoded_source=source.read(8)==tools()[0].fdatHeaderMagic
    if decoded_source:
        raise ValueError('自动签名需要官方 BODYDATA.DAT 容器，请选择原始 DAT，不要选择已解码 FDAT')
    signed=sign_candidate(candidate,container,
                          args['signing_private_key'],args['signing_public_key'],
                          Path(out)/'candidate.RESEARCH.DAT')
    # Publish the camera's filename only after the existing signer/readback succeeds.
    final=Path(out)/'BODYDATA.DAT'
    Path(signed['candidate']).replace(final)
    signed['candidate']=str(final)
    shutil.copyfile(args['signing_public_key'],Path(out)/'firmware-public.pem')
    write_json(Path(out)/'signature.private.json',signed)
    report.update(phase=signed['phase'],signed=True,plaintext_candidate=str(candidate),
                  candidate=signed['candidate'],signature_validation=signed,
                  note='Owner-signed offline DAT candidate. First trust installation, boot and physical card update remain unverified.')
