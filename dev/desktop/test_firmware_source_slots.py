"""Offline source selection and device capability results reach the real editor."""
import io,os
from pathlib import Path
from unittest.mock import Mock,patch
import pytest

os.environ.setdefault('QT_QPA_PLATFORM','offscreen')
from PySide6 import QtWidgets as W
from desktopapp import firmwarelocal,presets,jobs
from desktopapp.paths import write_json
from desktopapp.window import Window


@pytest.fixture
def window(tmp_path,monkeypatch):
    app=W.QApplication.instance() or W.QApplication([])
    monkeypatch.setenv('A7C2_DESKTOP_DATA',str(tmp_path/'app'))
    view=Window();view.timer.stop()
    yield view
    view.process=None;view.close()


def test_real_firmware_picker_passes_eighteenth_slot_and_preserves_unavailable_target(window,monkeypatch):
    window.fields['firmware_source'].setText('official.DAT')
    assert window.firmware_look_editor.slots==list(range(1,13))
    window.local_slot_count.setCurrentIndex(window.local_slot_count.findData(18))
    assert window.firmware_look_editor.slots==list(range(1,19))
    assert window.text('firmware_update_version')=='3.20'
    window.local_custom_looks.setChecked(True)
    row=window.firmware_look_editor.add_row(18);row.set_file(presets.catalog()[0]['path'])
    args=window.firmware_args()
    assert args['looks'][0]['slot']==18 and args['update_version']=='3.20'
    before=window.firmware_look_editor.values()
    window.fields['firmware_source'].setText('another-official.DAT')
    assert window.firmware_look_editor.slots==list(range(1,19))
    assert window.firmware_args()['custom_slots']==18
    assert window.text('firmware_update_version')=='3.20'
    window.local_more_slots.setChecked(False)
    assert window.firmware_look_editor.slots==list(range(1,7))
    assert window.firmware_look_editor.values()==before
    with pytest.raises(ValueError,match='未启用'):window.firmware_args()


@pytest.mark.parametrize('slot',[7,12,18])
@pytest.mark.parametrize('transport',['usb','ssh'])
def test_daily_write_page_prepares_extended_slots_before_connection(window,monkeypatch,slot,transport):
    assert window.look_editor.slots==list(range(1,19))
    window.look_transport.select(transport)
    row=window.look_editor.add_row()
    assert isinstance(row.slot,W.QSpinBox)
    row.slot.lineEdit().setText(str(slot))
    row.slot.interpretText()
    row.action.setCurrentIndex(1)
    row.set_file(presets.catalog()[0]['path'])
    assert row.slot.maximum()==18
    assert row.slot.value()==slot
    assert not window.look_editor.errors()
    submitted=[]
    monkeypatch.setattr(window,'launch',lambda action,args:submitted.append((action,args)))
    window.look_button.click()
    assert len(submitted)==1
    action,args=submitted[0]
    assert action==('ssh_save_looks' if transport=='ssh' else 'direct_looks_import')
    assert args['operations']==[dict(slot=slot,action='write',path=row.file_path,name='')]


@pytest.mark.parametrize('count',[6,7,12,18])
def test_connection_result_updates_daily_editor_without_opening_another_session(window,tmp_path,count):
    window.current_job=jobs.new_job('connect',{})
    write_json(window.current_job/'status.private.json',dict(action='connect',phase='SUCCEEDED',
        result=dict(service_connected=True,available_slots=list(range(1,count+1)))))
    window.process=Mock()
    with patch('desktopapp.connectionguide.completion',return_value=None):window.finished(0,None)
    assert window.look_editor.slots==list(range(1,count+1))
    assert window.look_editor.add_row(count).value()['slot']==count


def test_dat_filename_requires_literal_suffix():
    _,dat,_,_=firmwarelocal.tools()
    good='files/FirmwareData_01.dat'
    assert dat.findDat(['files/FirmwareData_01Xdat',good])==good


@pytest.mark.parametrize('version',['2.01','3.20','4.11','4.20'])
@pytest.mark.parametrize('container',[False,True])
def test_source_header_accepts_only_official_version_without_extracting_images(tmp_path,version,container):
    fdat,dat,_,_=firmwarelocal.tools()
    raw=io.BytesIO()
    fdat.writeFdat(fdat.FdatFile(model=firmwarelocal.MODEL,region=0,version=version,
        isAccessory=False,firmware=io.BytesIO(b'firmware'),fs=io.BytesIO(b'fs')),raw)
    if container:
        from desktopapp.firmwaresign import encrypt_stream,crypto
        encrypted=io.BytesIO();raw.seek(0)
        encrypt_stream(raw,encrypted,crypto()[2].generate(2048))
        payload=io.BytesIO()
        dat.writeDat(dat.DatFile(normalUsbDescriptors=[(0x54c,0xe8a)],updaterUsbDescriptors=[],
            isLens=False,firmwareData=encrypted),payload)
    else:payload=raw
    path=tmp_path/'source.DAT';path.write_bytes(payload.getvalue())
    if version=='2.01':
        assert firmwarelocal.source_header(path)==dict(version=version,custom_slots=6)
    else:
        with pytest.raises(ValueError,match='官方.*2.01'):
            firmwarelocal.source_header(path)
        output=tmp_path/'output'
        with patch('desktopapp.imageedit.check_environment')as environment:
            with pytest.raises(ValueError,match='官方.*2.01'):
                firmwarelocal.build(dict(sony_firmware=str(path),workspace=str(output)),tmp_path)
            environment.assert_not_called()
        assert not output.exists()


@pytest.mark.parametrize('transport',['usb','ssh'])
def test_prepared_fifteenth_slot_is_preserved_and_blocked_after_connecting_twelve_slots(window,transport):
    window.look_transport.select(transport)
    row=window.look_editor.add_row(15)
    row.action.setCurrentIndex(1)
    row.set_file(presets.catalog()[0]['path'])
    before=window.look_editor.values()
    window.current_job=jobs.new_job('connect'if transport=='usb'else'ssh_connect',{})
    write_json(window.current_job/'status.private.json',dict(action='connect'if transport=='usb'else'ssh_connect',
        phase='SUCCEEDED',result=dict(available_slots=list(range(1,13)))))
    window.process=Mock()
    with patch('desktopapp.connectionguide.completion',return_value=None):window.finished(0,None)
    assert window.look_editor.values()==before
    assert '15 未启用'in ' '.join(window.look_editor.errors())
    assert not window.look_button.isEnabled()


def test_modified_source_is_rejected_before_starting_gui_worker(window,tmp_path,monkeypatch):
    source=tmp_path/'BODYDATA.DAT';source.write_bytes(b'package')
    def reject_source(path):
        raise ValueError('请选择官方 A7C II（ILCE-7CM2）2.01 BODYDATA.DAT')
    monkeypatch.setattr(firmwarelocal,'source_header',reject_source)
    with patch('desktopapp.window.W.QMessageBox.information')as message,patch.object(jobs,'new_job')as new_job:
        assert window.launch('firmware_build',dict(sony_firmware=str(source)))is False
    message.assert_called_once()
    new_job.assert_not_called()
    labels=[label.text()for label in window.findChildren(W.QLabel)]
    assert '官方 A7C II 2.01 BODYDATA.DAT'in labels

