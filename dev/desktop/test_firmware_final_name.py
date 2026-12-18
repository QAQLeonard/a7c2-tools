from pathlib import Path
import json
import pytest
from desktopapp import firmwarelocal,firmwaresign


def test_official_bodydata_input_is_not_overwritten_or_deleted(tmp_path):
    source=tmp_path/'BODYDATA.DAT';source.write_bytes(b'official input')
    (tmp_path/'build.private.json').write_text('previous evidence')
    with pytest.raises(ValueError,match='来源文件'):
        firmwarelocal.prepare_output(tmp_path,inputs=(source,))
    assert source.read_bytes()==b'official input'
    assert (tmp_path/'build.private.json').read_text()=='previous evidence'


def test_verified_signed_output_is_published_with_camera_filename(tmp_path,monkeypatch):
    container=tmp_path/'official.DAT';container.write_bytes(b'container')
    public=tmp_path/'public.pem';public.write_bytes(b'public fixture')
    def sign(plain,official,private,key,output):
        assert Path(output).name=='candidate.RESEARCH.DAT'
        Path(output).write_bytes(b'verified signed container')
        return dict(candidate=str(output),phase='SIGNED_OFFLINE_CANDIDATE',plaintext_byte_readback=True)
    monkeypatch.setattr(firmwaresign,'sign_candidate',sign)
    report={}
    firmwarelocal.finish_signing(dict(sony_firmware=str(container),signing_private_key='private.pem',
        signing_public_key=str(public)),tmp_path/'plaintext.bin',tmp_path,report)
    assert (tmp_path/'BODYDATA.DAT').read_bytes()==b'verified signed container'
    assert not (tmp_path/'candidate.RESEARCH.DAT').exists()
    assert report['candidate']==str(tmp_path/'BODYDATA.DAT')
    assert json.loads((tmp_path/'signature.private.json').read_text())['candidate']==report['candidate']


def test_failed_signature_does_not_publish_camera_filename(tmp_path,monkeypatch):
    container=tmp_path/'official.DAT';container.write_bytes(b'container')
    def sign(*args):
        Path(args[-1]).write_bytes(b'incomplete')
        raise ValueError('signature readback failed')
    monkeypatch.setattr(firmwaresign,'sign_candidate',sign)
    report={}
    with pytest.raises(ValueError,match='signature readback'):
        firmwarelocal.finish_signing(dict(sony_firmware=str(container),signing_private_key='private.pem',
            signing_public_key='public.pem'),tmp_path/'plaintext.bin',tmp_path,report)
    assert not (tmp_path/'BODYDATA.DAT').exists()
    assert not report.get('signed')


@pytest.mark.parametrize('cross_device',[False,True])
def test_success_cleanup_deletes_intermediates_and_keeps_private_update_baseline(tmp_path,monkeypatch,cross_device):
    destination=tmp_path/'output';destination.mkdir();job=tmp_path/'private-job'
    out=destination/(firmwarelocal.STAGE_PREFIX+'test');out.mkdir()
    (destination/'BODYDATA.DAT').write_bytes(b'previous final')
    (destination/'my-note.txt').write_text('unrelated')
    (out/'BODYDATA.DAT').write_bytes(b'checked final')
    (out/'original.FDAT.private.bin').write_bytes(b'large original intermediate')
    (out/'candidate.FDAT.UNSIGNED.bin').write_bytes(b'large signed source intermediate')
    (out/'candidate-firmware.private.tar').write_bytes(b'large tar intermediate')
    (out/'original-images').mkdir();(out/'original-images/usr.img').write_bytes(b'image')
    (out/'baseline').mkdir();(out/'baseline/cpapp-b.bin').write_bytes(b'needed baseline')
    (out/'ssh').mkdir();(out/'ssh/host-public.json').write_text('host identity')
    report=dict(signed=True,candidate=str(out/'BODYDATA.DAT'))
    if cross_device:
        import errno
        rename=Path.rename
        def move(path,target):
            if path.parent==out and path.name in ('baseline','ssh'):
                raise OSError(errno.EXDEV,'Cross-device link')
            return rename(path,target)
        monkeypatch.setattr(Path,'rename',move)
    records=firmwarelocal.finish_output(out,report,job,destination=destination)
    assert {p.name for p in destination.iterdir()}=={'BODYDATA.DAT','my-note.txt'}
    assert (destination/'BODYDATA.DAT').read_bytes()==b'checked final'
    assert report['candidate']==str(destination/'BODYDATA.DAT')
    assert (Path(report['baseline'])/'cpapp-b.bin').read_bytes()==b'needed baseline'
    assert (Path(report['baseline']).parent/'ssh/host-public.json').read_text()=='host identity'
    assert (records/'build.private.json').is_file() and report['intermediate_files_removed']


def test_unsuccessful_output_is_retained_for_diagnosis(tmp_path):
    out=tmp_path/(firmwarelocal.STAGE_PREFIX+'test');out.mkdir()
    (out/'candidate.RESEARCH.DAT').write_bytes(b'failed signing evidence')
    with pytest.raises(ValueError,match='暂存目录'):
        firmwarelocal.finish_output(out,dict(signed=False),tmp_path/'job',destination=tmp_path)
    assert (out/'candidate.RESEARCH.DAT').read_bytes()==b'failed signing evidence'


def test_cleanup_refuses_a_directory_outside_the_build_stage(tmp_path):
    out=tmp_path/'output';out.mkdir();(out/'original.FDAT.private.bin').write_bytes(b'keep')
    with pytest.raises(ValueError,match='暂存目录'):
        firmwarelocal.finish_output(out,dict(signed=True),tmp_path/'job',destination=tmp_path)
    assert (out/'original.FDAT.private.bin').read_bytes()==b'keep'


def test_failed_final_replace_keeps_the_previous_verified_firmware(tmp_path,monkeypatch):
    final=tmp_path/'BODYDATA.DAT';final.write_bytes(b'prior verified result')
    stage=tmp_path/(firmwarelocal.STAGE_PREFIX+'test');stage.mkdir()
    candidate=stage/'BODYDATA.DAT';candidate.write_bytes(b'new verified result')
    report=dict(signed=True,candidate=str(candidate))
    replace=Path.replace

    def refused(path,target):
        if path==candidate:
            raise PermissionError('output is busy')
        return replace(path,target)

    monkeypatch.setattr(Path,'replace',refused)
    with pytest.raises(PermissionError,match='output is busy'):
        firmwarelocal.finish_output(stage,report,tmp_path/'job',destination=tmp_path)
    assert final.read_bytes()==b'prior verified result'
    assert candidate.read_bytes()==b'new verified result'
