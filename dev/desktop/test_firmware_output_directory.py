from pathlib import Path
import subprocess
import pytest
from desktopapp import firmwarefactory,firmwarelocal,imageedit


def test_chosen_existing_folder_is_used_directly(tmp_path):
    selected=tmp_path/'桌面'/'ok';selected.mkdir(parents=True)
    assert firmwarelocal.prepare_output(selected)==selected.resolve()
    assert list(selected.iterdir())==[]


def test_prepare_output_keeps_existing_artifacts_and_unrelated_files(tmp_path):
    selected=tmp_path/'ok';selected.mkdir()
    source=selected/'official-source.DAT';source.write_bytes(b'official source')
    unrelated=selected/'my-note.txt';unrelated.write_text('keep')
    (selected/'candidate.RESEARCH.DAT').write_bytes(b'previous result')
    (selected/'BODYDATA.DAT').write_bytes(b'previous card firmware')
    (selected/'build.private.json').write_text('old failure')
    (selected/'baseline').mkdir();(selected/'baseline/obsolete.bin').write_bytes(b'stale')
    result=firmwarelocal.prepare_output(selected,inputs=(source,))
    assert result==selected.resolve()
    assert source.read_bytes()==b'official source' and unrelated.read_text()=='keep'
    assert (selected/'baseline/obsolete.bin').read_bytes()==b'stale'
    assert (selected/'BODYDATA.DAT').read_bytes()==b'previous card firmware'
    assert (selected/'candidate.RESEARCH.DAT').read_bytes()==b'previous result'
    assert (selected/'build.private.json').read_text()=='old failure'


def test_input_conflict_is_detected_before_deleting_anything(tmp_path):
    (tmp_path/'build.private.json').write_text('keep evidence')
    source=tmp_path/'candidate.FDAT.UNSIGNED.bin';source.write_bytes(b'input')
    with pytest.raises(ValueError,match='来源文件'):
        firmwarelocal.prepare_output(tmp_path,inputs=(source,),candidate_name=firmwarelocal.UNSIGNED_FILE)
    assert source.read_bytes()==b'input'
    assert (tmp_path/'build.private.json').read_text()=='keep evidence'


def test_selected_file_is_not_treated_as_a_directory(tmp_path):
    source=tmp_path/'file';source.write_bytes(b'keep')
    with pytest.raises(ValueError,match='文件夹'):firmwarelocal.prepare_output(source)
    assert source.read_bytes()==b'keep'


def test_candidate_does_not_replace_an_existing_directory(tmp_path):
    selected=tmp_path/'ok';selected.mkdir();(selected/'build.private.json').write_text('keep')
    (selected/'BODYDATA.DAT').mkdir()
    with pytest.raises(ValueError,match='普通文件'):firmwarelocal.prepare_output(selected)
    assert (selected/'BODYDATA.DAT').is_dir()
    assert (selected/'build.private.json').read_text()=='keep'


@pytest.mark.parametrize('builder', [firmwarelocal,firmwarefactory])
def test_decode_failure_keeps_the_previous_firmware_and_user_files(tmp_path,monkeypatch,builder):
    selected=tmp_path/'selected';selected.mkdir()
    (selected/'BODYDATA.DAT').write_bytes(b'prior verified build')
    (selected/'startup').mkdir()
    (selected/'startup/user-notes.txt').write_text('existing user file')
    source=tmp_path/'source.DAT';source.write_bytes(b'unsupported source')
    monkeypatch.setattr(imageedit,'check_environment',lambda:None)
    if builder is firmwarelocal:
        monkeypatch.setattr(builder,'source_header',lambda path:dict(version='2.01',custom_slots=6))

    def reject_input(_source,decoded):
        assert decoded.parent.parent==selected
        assert decoded.parent.name.startswith(firmwarelocal.STAGE_PREFIX)
        raise ValueError('incompatible firmware')

    monkeypatch.setattr(builder,'decode',reject_input)
    with pytest.raises(ValueError,match='incompatible firmware'):
        builder.build(dict(workspace=str(selected),sony_firmware=str(source),custom_looks=False),tmp_path/'job')
    assert (selected/'BODYDATA.DAT').read_bytes()==b'prior verified build'
    assert (selected/'startup/user-notes.txt').read_text()=='existing user file'


@pytest.mark.parametrize('encoding',('utf-16','utf-16-le','utf-8'))
def test_windows_error_output_is_readable(encoding):
    message='尚未安装适用于 Linux 的 Windows 子系统。请运行 wsl.exe --install。'
    assert imageedit.decode_output(message.encode(encoding))==message


def test_missing_native_tools_fails_with_explanation(tmp_path,monkeypatch):
    monkeypatch.setattr(imageedit.sys,'platform','win32')
    monkeypatch.setattr(imageedit,'ROOT',tmp_path)
    with pytest.raises(ValueError,match='Windows 镜像工具缺失'):imageedit.check_environment()


def test_windows_uses_bundled_executables(tmp_path,monkeypatch):
    monkeypatch.setattr(imageedit.sys,'platform','win32')
    monkeypatch.setattr(imageedit,'ROOT',tmp_path)
    folder=tmp_path/'src/desktopapp/assets/image-tools';folder.mkdir(parents=True)
    for name in ('debugfs.exe','e2fsck.exe'):(folder/name).write_bytes(b'fixture')
    programs=imageedit.check_environment()
    assert programs==dict(debugfs=folder/'debugfs.exe',e2fsck=folder/'e2fsck.exe')


def test_missing_environment_does_not_remove_previous_build(tmp_path,monkeypatch):
    previous=tmp_path/'candidate.RESEARCH.DAT';previous.write_bytes(b'old result')
    def unavailable():raise ValueError('Windows 镜像工具缺失')
    monkeypatch.setattr(imageedit,'check_environment',unavailable)
    monkeypatch.setattr(firmwarelocal,'source_header',lambda path:dict(version='2.01',custom_slots=6))
    with pytest.raises(ValueError,match='Windows 镜像工具缺失'):
        firmwarelocal.build(dict(workspace=str(tmp_path),sony_firmware='unused.DAT',custom_looks=False),tmp_path)
    assert previous.read_bytes()==b'old result'


def test_build_keeps_the_chosen_destination_until_publication():
    """A resource loop once reused the name, so finished builds were refused."""
    import ast,inspect
    tree=ast.parse(inspect.getsource(firmwarelocal.build))
    stores=[node.lineno for node in ast.walk(tree) if isinstance(node,ast.Name)
            and node.id=='destination' and isinstance(node.ctx,ast.Store)]
    assert len(stores)==1


def test_command_line_build_resolves_default_looks_without_pythonpath(tmp_path):
    import json,os,sys
    root=Path(__file__).resolve().parents[2]
    script=root/'dev/firmware/build.py'
    code=("import runpy,sys;sys.path.insert(0,%r);from desktopapp import firmwarelocal;"
          "firmwarelocal.build=lambda request,job:request;sys.argv=%r;runpy.run_path(%r,run_name='__main__')"
          %(str(root/'src'),[str(script),'source.DAT','--output',str(tmp_path/'out'),'--histogram-level'],str(script)))
    env={key:value for key,value in os.environ.items() if key!='PYTHONPATH'}
    result=subprocess.run([sys.executable,'-c',code],cwd=tmp_path,env=dict(env,PYTHONIOENCODING='utf-8'),
                          capture_output=True,text=True,encoding='utf-8')
    assert result.returncode==0,result.stderr
    request=json.loads(result.stdout)
    assert request['preset_pack']=='default-six-v1' and request['histogram_level'] is True
