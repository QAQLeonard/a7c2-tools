"""Plugin refresh keeps the actual configured profile history in use."""
import json
from pathlib import Path
import pytest
from desktopapp import plugins,exiftool
from looktool import rawauto,rawprofiles


@pytest.mark.parametrize('platform',['win32','darwin'])
def test_frozen_refresh_reuses_existing_standalone_root_and_custom_directories(tmp_path,monkeypatch,platform):
    monkeypatch.setenv('APPDATA',str(tmp_path/'Roaming'))
    monkeypatch.setenv('A7C2_DESKTOP_DATA',str(tmp_path/'new-app'))
    monkeypatch.setattr(plugins.sys,'platform',platform)
    monkeypatch.setattr(plugins.Path,'home',classmethod(lambda cls:tmp_path/'home'))
    monkeypatch.setattr(plugins.sys,'frozen',True,raising=False)
    monkeypatch.setattr(plugins,'ROOT',tmp_path/'bundle')
    shipped=tmp_path/'bundle/plugins/A7LookAuto.lrplugin';shipped.mkdir(parents=True)
    (shipped/'Metadata.lua').write_text('return {title="A7Look ID"}')
    tool=tmp_path/'exiftool.exe';tool.write_bytes(b'fixture')
    monkeypatch.setattr(exiftool,'ensure',lambda preferred=None:str(tool))
    monkeypatch.setattr(exiftool,'persist_windows',lambda path:str(tool))
    oldroot=tmp_path/'independent';settings=oldroot/'plugin-settings.json'
    retained=dict(library=str(tmp_path/'retained-library'),registry=str(tmp_path/'retained-registry'),
        adobe_profiles=str(tmp_path/'retained-Adobe'))
    rawprofiles.write_json(settings,retained)
    registry=Path(retained['registry'])/'registry.json';registry.parent.mkdir()
    registry.write_bytes(b'{"schema":"a7c2-raw-profile-registry/1","entries":[]}\n')
    original=registry.read_bytes()
    modules=(tmp_path/'home/Library/Application Support/Adobe/Lightroom/Modules'
        if platform=='darwin'else tmp_path/'Roaming/Adobe/Lightroom/Modules')
    installed=modules/'A7LookAuto.lrplugin';installed.mkdir(parents=True)
    (installed/'Config.lua').write_text('return {\n settings = '+json.dumps(str(settings))+',\n}\n',encoding='utf-8')
    assert plugins.installed_settings()==settings
    result=plugins.install({})
    assert Path(result['settings'])==oldroot/'settings.json'
    updated=json.loads(Path(result['settings']).read_text(encoding='utf-8'))
    assert {key:updated[key]for key in retained}==retained
    assert updated['worker_prefix']==['--raw-profile-worker']
    assert registry.read_bytes()==original
    assert not(tmp_path/'new-app/raw-profiles').exists()


def test_standalone_refresh_retains_custom_registry_and_profile_directories(tmp_path):
    root=tmp_path/'standalone';tool=tmp_path/'exiftool.exe';tool.write_bytes(b'fixture')
    retained=dict(library=str(tmp_path/'library'),registry=str(tmp_path/'history'),adobe_profiles=str(tmp_path/'Adobe'))
    rawprofiles.write_json(root/'settings.json',retained)
    result=rawauto.install(tool,root=root,modules=tmp_path/'Modules',copy_exiftool=False)
    updated=json.loads(Path(result['settings']).read_text(encoding='utf-8'))
    assert {key:updated[key]for key in retained}==retained
