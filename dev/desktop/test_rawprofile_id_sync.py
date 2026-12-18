"""USB/SSH save completion associates the exact transmitted look ID with its DCP."""
import json
from pathlib import Path
from unittest.mock import Mock

import pytest

from desktopapp import cameraoperations,presets
from looktool import rawidentity,rawprofiles


def prepare(tmp_path,monkeypatch):
    # The source-DCP fixture has real TIFF identity fields, without any private
    # profile data or dependency on Lightroom/user configuration.
    import struct
    records=[(50708,b'Sony ILCE-7CM2\0'),(50936,b'NC source\0')]
    header=bytearray(b'II'+struct.pack('<HIH',0x4352,8,len(records)))
    start=8+2+12*len(records)+4;payload=bytearray()
    for tag,value in records:
        header.extend(struct.pack('<HHII',tag,2,len(value),start+len(payload)));payload.extend(value)
    dcp=tmp_path/'source.dcp';dcp.write_bytes(header+bytes(4)+payload)
    document=json.loads(Path(presets.catalog()[0]['path']).read_text(encoding='utf-8-sig'))
    document.update(id='NC',raw_profile=rawidentity.descriptor(dcp,'NC'))
    source=tmp_path/'source.a7look';rawprofiles.write_json(source,document)
    settings=tmp_path/'settings.json';rawprofiles.write_json(settings,dict(library=str(tmp_path/'library'),
        registry=str(tmp_path/'registry'),adobe_profiles=str(tmp_path/'Adobe')))
    monkeypatch.setattr(rawidentity,'default_settings',lambda:settings)
    channel=Mock()
    channel.execute_api.side_effect=lambda command,data=None:(
        dict(api_protocol=2,state='idle',slots=list(range(1,19)),menu_icons_protocol=2,
             native_photo=True,native_look_protocol=2)
        if command.endswith(' info')else dict(state='pending_reload'))
    return source,document,channel,rawprofiles.Registry(tmp_path/'registry')


@pytest.mark.parametrize('transport',['usb','ssh'])
def test_successful_save_registers_id_from_same_source_read(tmp_path,monkeypatch,transport):
    source,document,channel,registry=prepare(tmp_path,monkeypatch)
    original=channel.execute_api.side_effect
    def execute(command,data=None):
        if command.endswith(' info'):
            changed=dict(document,id='CC');rawprofiles.write_json(source,changed)
        return original(command,data)
    channel.execute_api.side_effect=execute
    if transport=='usb':
        from desktopapp import usbapi
        context=Mock();context.__enter__=Mock(return_value=channel);context.__exit__=Mock(return_value=False)
        monkeypatch.setattr(usbapi,'Connection',lambda *a,**kw:context)
    else:
        from desktopapp import sshupdates
        monkeypatch.setattr(sshupdates,'Connection',lambda *a,**kw:channel)
    job=tmp_path/'save-job'
    args=dict(workspace=str(job),operations=[dict(slot=18,path=str(source))],
        _api_transport=transport,bind_ip='test-only')
    result=cameraoperations.run('direct_looks_import',args,job)
    assert result['phase']=='AWAITING_RELOAD'and result['reload_required']
    assert result['raw_profile_sync']['status']=='published'
    assert registry.match_id('NC')['profile']==document['raw_profile']['adobe_profile']
    assert registry.match_id('CC')is None
    assert registry.read()['entries'][0]['since']is None
    assert channel.execute_api.call_count==2
    sent=channel.execute_api.call_args.args[1]
    assert b'NC\0\0'in sent


def test_host_profile_failure_keeps_successful_camera_write_and_does_not_retry(tmp_path,monkeypatch):
    source,_,channel,_=prepare(tmp_path,monkeypatch)
    monkeypatch.setattr(rawidentity,'activated',Mock(side_effect=OSError('host directory read-only')))
    result=cameraoperations.run('direct_looks_import',dict(operations=[dict(slot=18,path=str(source))]),tmp_path,connection=channel)
    assert result['phase']=='AWAITING_RELOAD'
    assert result['raw_profile_sync']['status']=='profile_sync_failed'
    assert channel.execute_api.call_count==2
    saved=json.loads((tmp_path/'command.private.json').read_text(encoding='utf-8'))
    assert saved['phase']=='AWAITING_RELOAD'


def test_unconfirmed_save_does_not_publish_id_association(tmp_path,monkeypatch):
    source,_,channel,registry=prepare(tmp_path,monkeypatch)
    original=channel.execute_api.side_effect
    channel.execute_api.side_effect=lambda command,data=None:(original(command,data)if command.endswith(' info')else dict(state='failed',error='write failed'))
    publish=Mock();monkeypatch.setattr(rawidentity,'activated',publish)
    with pytest.raises(RuntimeError,match='write failed'):
        cameraoperations.run('direct_looks_import',dict(operations=[dict(slot=18,path=str(source))]),tmp_path,connection=channel)
    publish.assert_not_called()
    assert registry.match_id('NC')is None


def test_save_without_companion_dcp_does_not_create_profile_binding(tmp_path,monkeypatch):
    source,document,channel,registry=prepare(tmp_path,monkeypatch)
    del document['raw_profile'];rawprofiles.write_json(source,document)
    publish=Mock();monkeypatch.setattr(rawidentity,'activated',publish)
    result=cameraoperations.run('direct_looks_import',dict(operations=[dict(slot=18,path=str(source))]),tmp_path,connection=channel)
    assert result['phase']=='AWAITING_RELOAD'
    publish.assert_not_called();assert registry.match_id('NC')is None


def test_worker_uses_the_installed_plugin_settings_path(tmp_path,monkeypatch):
    from desktopapp import plugins,usbapi,worker
    original_default=rawidentity.default_settings
    source,document,channel,registry=prepare(tmp_path,monkeypatch)
    monkeypatch.setattr(rawidentity,'default_settings',original_default)
    monkeypatch.delenv('A7LOOK_AUTO_SETTINGS',raising=False)
    monkeypatch.setenv('A7C2_DESKTOP_DATA',str(tmp_path/'app'))
    monkeypatch.setenv('APPDATA',str(tmp_path/'Roaming'))
    monkeypatch.setattr(plugins.Path,'home',classmethod(lambda cls:tmp_path/'home'))
    settings=tmp_path/'app/raw-profiles/settings.json'
    rawprofiles.write_json(settings,json.loads((tmp_path/'settings.json').read_text(encoding='utf-8')))
    context=Mock();context.__enter__=Mock(return_value=channel);context.__exit__=Mock(return_value=False)
    monkeypatch.setattr(usbapi,'Connection',lambda *a,**kw:context)
    result=worker.run('direct_looks_import',dict(power_confirmed=True,
        operations=[dict(slot=18,path=str(source))]),tmp_path/'worker-job')
    assert rawidentity.default_settings()==settings
    assert result['raw_profile_sync']['status']=='published'
    assert registry.match_id('NC')['profile']==document['raw_profile']['adobe_profile']


def test_worker_follows_existing_standalone_plugin_instead_of_new_desktop_default(tmp_path,monkeypatch):
    from desktopapp import plugins,usbapi,worker
    original_default=rawidentity.default_settings
    source,document,channel,registry=prepare(tmp_path,monkeypatch)
    monkeypatch.setattr(rawidentity,'default_settings',original_default)
    monkeypatch.delenv('A7LOOK_AUTO_SETTINGS',raising=False)
    monkeypatch.setenv('A7C2_DESKTOP_DATA',str(tmp_path/'new-desktop'))
    monkeypatch.setenv('APPDATA',str(tmp_path/'Roaming'))
    monkeypatch.setattr(plugins.Path,'home',classmethod(lambda cls:tmp_path/'home'))
    modules=(tmp_path/'home/Library/Application Support/Adobe/Lightroom/Modules'
        if plugins.sys.platform=='darwin'else tmp_path/'Roaming/Adobe/Lightroom/Modules')
    plugin=modules/'A7LookAuto.lrplugin';plugin.mkdir(parents=True)
    settings=tmp_path/'standalone/plugin-settings.json'
    rawprofiles.write_json(settings,json.loads((tmp_path/'settings.json').read_text(encoding='utf-8')))
    (plugin/'Config.lua').write_text('return {\n settings = '+json.dumps(str(settings))+',\n}\n',encoding='utf-8')
    context=Mock();context.__enter__=Mock(return_value=channel);context.__exit__=Mock(return_value=False)
    monkeypatch.setattr(usbapi,'Connection',lambda *a,**kw:context)
    result=worker.run('direct_looks_import',dict(power_confirmed=True,
        operations=[dict(slot=18,path=str(source))]),tmp_path/'worker-job')
    assert rawidentity.default_settings()==settings
    assert result['raw_profile_sync']['status']=='published'
    assert registry.match_id('NC')['profile']==document['raw_profile']['adobe_profile']
    assert not(tmp_path/'new-desktop/raw-profiles/registry').exists()
