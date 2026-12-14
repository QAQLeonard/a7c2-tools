"""Feature dependencies and byte ownership are checked before image editing."""
import pytest
from desktopapp import firmwarefeatures,firmwarelocal


@pytest.mark.parametrize('args',[
    dict(voice_cleanup=False),dict(ssh=True,custom_looks=False),
    dict(preset_pack='pack',custom_looks=False),dict(looks=[{}],custom_looks=False),dict(precapture=True),
    dict(precapture=True,vertical=True,ssh=True,custom_looks=True)])
def test_unsupported_dependency_never_creates_a_candidate(tmp_path,args):
    out=tmp_path/'build'
    with pytest.raises(ValueError):firmwarelocal.build(dict(sony_firmware='unused',workspace=str(out),**args),tmp_path)
    assert not out.exists()


@pytest.mark.parametrize('vertical',[False,True])
@pytest.mark.parametrize('sound',[False,True])
@pytest.mark.parametrize('custom',[False,True])
def test_independent_selections_and_mandatory_voice_cleanup(vertical,sound,custom):
    result=firmwarefeatures.options(dict(vertical=vertical,sound=sound,custom_looks=custom,ssh=custom))
    assert result['vertical']==vertical and result['sound']==sound and result['custom_looks']==custom
    assert result['voice_cleanup'] and not result['precapture']


def test_overlapping_features_fail_without_partly_applying_the_second():
    plan=firmwarefeatures.Composition({'cpapp-b.bin':bytes(40)})
    plan.apply('look',{'cpapp-b.bin':b'\1'+bytes(39)})
    # A nearby unchanged byte is not owned merely because difference spans coalesce it.
    plan.apply('sound',{'cpapp-b.bin':b'\1\2'+bytes(38)})
    before=dict(plan.current)
    with pytest.raises(ValueError,match='look'):
        plan.apply('other',{'cpapp-b.bin':b'\3\2\4'+bytes(37)})
    assert plan.current==before and len(plan.rows)==2


def test_explicit_AP_growth_retains_ownership_of_new_bytes():
    plan=firmwarefeatures.Composition({'appFw.so':bytes(8),'cpapp-b.bin':bytes(8)})
    target=bytes(8)+b'code'
    with pytest.raises(ValueError,match='resized'):
        plan.apply('identity',{'appFw.so':target})
    plan.apply('identity',{'appFw.so':target},grows=('appFw.so',))
    with pytest.raises(ValueError,match='identity'):
        plan.apply('overlap',{'appFw.so':bytes(8)+b'data'})
    with pytest.raises(ValueError,match='resized'):
        plan.apply('CP-growth',{'cpapp-b.bin':bytes(12)},grows=('appFw.so',))
    with pytest.raises(ValueError,match='resized'):
        plan.apply('shrink',{'appFw.so':bytes(4)},grows=('appFw.so',))
    assert plan.current['appFw.so']==target and plan.current['cpapp-b.bin']==bytes(8)


@pytest.mark.parametrize('custom,sound',[(False,False),(True,False),(False,True),(True,True)])
def test_build_installs_only_required_camera_interface(tmp_path,monkeypatch,custom,sound):
    import io
    import shutil
    import stat
    import tarfile
    from types import SimpleNamespace
    from desktopapp import imageedit,firmwarewbi,sshboot,startup
    from desktopapp.screenreader import NAMES
    from looktool import devicesession,fixedbankcode

    archive_bytes=io.BytesIO()
    members={name:b'image' for name in [*firmwarelocal.IMAGE_NAMES.values(),firmwarewbi.IMAGE_NAME]}
    for index in range(12):
        name='CX89700_ALLLANG.bin' if index==0 else f'region-{index}.bin'
        members['0110_backup/SYSIPSX-DSLR/PP/'+name]=b'settings'
    with tarfile.open(fileobj=archive_bytes,mode='w')as archive:
        for name,payload in members.items():
            entry=tarfile.TarInfo(name);entry.size=len(payload)
            archive.addfile(entry,io.BytesIO(payload))
    fdat=SimpleNamespace(FdatHeader=SimpleNamespace(unpack=lambda stream:None),
        readFdat=lambda stream:SimpleNamespace(version='2.01',firmware=io.BytesIO(archive_bytes.getvalue())))
    def entries(rows):
        return [SimpleNamespace(path=name,mode=stat.S_IFREG|0o644,size=len(payload),
                                contents=io.BytesIO(payload))for name,payload in rows]
    usr=[('lib/appFw.so',b'AP')]+[(f'share/app/image_{i:02d}_32_IPSX.uxc',b'UXC')for i in range(3)]+[('share/screenreader/'+name,b'audio')for name in NAMES]
    monkeypatch.setattr(firmwarelocal,'source_header',lambda source:None)
    def decode(source,target):
        shutil.copyfile(source,target)
        return {}
    monkeypatch.setattr(firmwarelocal,'decode',decode)
    monkeypatch.setattr(firmwarelocal,'tools',lambda:(fdat,None,
        SimpleNamespace(readExt2=lambda stream:entries(usr)),
        SimpleNamespace(readFat=lambda stream:entries([('cpapp-b.bin',b'CP')]))))
    monkeypatch.setattr(imageedit,'check_environment',lambda:None)
    monkeypatch.setattr(devicesession,'modules',lambda:(None,SimpleNamespace(backup_records=lambda raw:[{},{}])))
    monkeypatch.setattr(fixedbankcode,'present',lambda raw:False)
    monkeypatch.setattr(firmwarefeatures,'compose',lambda current,records,args:
        (dict(current),[{},{}],[],{},dict(features=firmwarefeatures.options(args))))
    monkeypatch.setattr(firmwarelocal,'patch_defaults',lambda raw,*args,**kwargs:raw)
    monkeypatch.setattr(firmwarewbi,'invalidate_packaged_wbi',lambda *args:dict(changed_offsets=[]))
    calls=[]
    def prepare_api(target,directory,zig,*,sound_available):
        directory.mkdir();path=directory/'a7c2-api';path.write_bytes(b'API')
        calls.append(sound_available)
        return {'/bin/a7c2-api':dict(source=str(path),mode=0o755)}
    monkeypatch.setattr(sshboot,'prepare_api',prepare_api)
    def unexpected(*args,**kwargs):
        raise AssertionError('SSH boot or log hook requested without SSH')
    monkeypatch.setattr(sshboot,'prepare_boot',unexpected)
    monkeypatch.setattr(startup,'prepare_hook',unexpected)
    observed={}
    class ReachedImageEditing(Exception):pass
    def edit_images(originals,files,directory):
        observed.update(files)
        raise ReachedImageEditing()
    monkeypatch.setattr(imageedit,'edit_images',edit_images)
    source=tmp_path/'official.DAT';source.write_bytes(b'fixture')
    with pytest.raises(ReachedImageEditing):
        firmwarelocal.build(dict(sony_firmware=str(source),workspace=str(tmp_path/'output'),
            fl23=True,custom_looks=custom,sound=sound,vertical=False,ssh=False),tmp_path)
    assert calls==([sound]if custom or sound else[])
    assert ('/bin/a7c2-api'in observed['usr'])==(custom or sound)
    assert observed['rootfs']=={}
