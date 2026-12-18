"""Independent saved vertical display switches use the existing settings path."""
import pytest
from PySide6 import QtWidgets as W
from desktopapp import usbsettings
from test_firmware_source_slots import window


@pytest.mark.parametrize('enabled,value',[(True,b'\0'),(False,b'\1')])
def test_independent_vertical_targets_only_the_display_switch(enabled,value):
    assert usbsettings.targets(dict(vertical=enabled,standalone=True))=={0x02cf1906:value}


@pytest.mark.parametrize('value',[b'\x01\x02',b'\x10\x03',b'\x11\x03',b'\x20\x03',b'\x20\x04'])
def test_current_paired_versions_are_accepted_before_structure_checks(value):
    assert usbsettings.supported_version(value)


@pytest.mark.parametrize('value',[b'',b'\x00\x02',b'\xff\x03',b'\x01\x05',b'\x01\x02\x00'])
def test_invalid_or_unrelated_runtime_versions_are_rejected(value):
    assert not usbsettings.supported_version(value)


@pytest.mark.parametrize('enabled,label',[(True,'启用竖屏显示'),(False,'关闭竖屏显示')])
def test_advanced_page_has_independent_vertical_actions(window,monkeypatch,enabled,label):
    submitted=[]
    monkeypatch.setattr(window,'launch',lambda action,args:submitted.append((action,args)))
    button=next(button for button in window.page_widgets['advanced'].findChildren(W.QPushButton)if button.text()==label)
    button.click()
    assert len(submitted)==1
    action,args=submitted[0]
    assert action=='firmware_settings_install'
    assert args['vertical']is enabled and args['standalone']is True
    assert 'fl23'not in args and 'voice_cleanup'not in args
