"""Offline navigation and action routing for the Mac-only distribution."""
import os
from pathlib import Path
from unittest.mock import patch

import pytest
from PySide6 import QtWidgets as W

from desktopapp import jobs, worker
from desktopapp.window import Window


def test_mac_pages_and_usb_tasks(tmp_path, monkeypatch):
    monkeypatch.setenv('A7C2_DESKTOP_DATA',str(tmp_path/'profile'))
    app=W.QApplication.instance() or W.QApplication([])
    with patch.object(Window,'launch',side_effect=AssertionError('Navigation started a job')):
        view=Window()
        view.timer.stop()
        try:
            assert set(view.nav_items)==set(view.page_widgets)=={
                'install','trust','firmware','looks','sound','advanced','recovery'}
            assert view.install_guide.steps.count()==3
            assert view.install_guide.steps.widget(0).isAncestorOf(view.fields['firmware_source'])
            for page in view.nav_items:
                view.select_page(page)
                app.processEvents()
            advanced=view.page_widgets['advanced']
            for cmd in ('usb_scan','connect','usb_stability','mac_unmount'):
                assert advanced.findChild(W.QPushButton,'action_'+cmd) is not None
            for widget in view.findChildren(W.QWidget):
                text=widget.toolTip()
                if isinstance(widget,(W.QLabel,W.QAbstractButton)):
                    text+=widget.text()
                assert not any(s in text.lower() for s in ('驱动','zadig','winusb','wdi-simple'))
            assert 'histogram_level' in view.firmware_args()
        finally:
            view.close()


@pytest.mark.parametrize('action',['driver_scan','driver_install','driver_uninstall','usb_prepare'])
def test_retired_actions_have_no_dispatch(action,tmp_path):
    assert action not in jobs.CAMERA_ACTIONS
    with pytest.raises(ValueError, match='Unknown desktop action'):
        worker.run(action,{},tmp_path)


def test_scan_uses_only_mac_enumeration(tmp_path):
    report={'devices':[],'errors':[]}
    with patch('desktopapp.platforms.macos_usb.scan',return_value=report) as scan:
        assert worker.run('usb_scan',{},tmp_path)==report
        scan.assert_called_once_with()
    assert (tmp_path/'usb-scan.private.json').is_file()
