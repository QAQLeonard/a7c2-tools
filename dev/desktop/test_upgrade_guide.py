"""Guide routing is local UI state, never an instruction to write to the camera."""
import os
from unittest.mock import patch

import pytest
from PySide6 import QtWidgets as W
from desktopapp.window import Window


@pytest.fixture
def guide_view(tmp_path,monkeypatch):
    monkeypatch.setenv('A7C2_DESKTOP_DATA',str(tmp_path/'data'))
    app=W.QApplication.instance() or W.QApplication([])
    window=Window()
    window.timer.stop()
    try:
        window.show()
        app.processEvents()
        yield window,window.install_guide,app
    finally:
        window.close()


def test_upgrade_and_first_install_switch_without_launching_tasks(guide_view):
    view,g,app=guide_view
    expected=len(g.full_pages)
    assert expected in (3,4) and g.first_install.isChecked()
    assert g.steps.count()==expected and g.steps.currentIndex()==0
    with patch.object(view,'launch',side_effect=AssertionError('Unrequested task')):
        view.local_histlevel.setChecked(True)
        for _ in range(3):
            g.upgrade.click()
            app.processEvents()
            assert g.steps.count()==2 and g.steps.currentIndex()==0
            assert g.steps.currentWidget().isAncestorOf(g.build_button)
            assert not g.trust_button.isEnabled() and not g.config_button.isEnabled()
            assert not g.trust_button.isVisible() and not g.config_button.isVisible()
            g.next.click()
            app.processEvents()
            assert g.steps.currentIndex()==1 and g.upgrade_file.isVisible()
            assert '还没有' in g.upgrade_file.text()
            g.back.click()
            view.select_page('firmware')
            view.select_page('install')
            app.processEvents()
            assert g.steps.currentWidget().isAncestorOf(g.build_button)
            assert view.local_histlevel.isChecked()
            g.first_install.click()
            app.processEvents()
            assert g.steps.count()==expected and g.steps.currentIndex()==0
            g.go(expected-1)
            assert g.config_button.isEnabled()
            g.go(0)


def test_signed_result_goes_to_card_and_option_change_expires_it(guide_view,tmp_path):
    view,g,app=guide_view
    g.upgrade.click()
    args=view.firmware_args()
    card=tmp_path/'BODYDATA.DAT'
    card.write_bytes(b'fixture')
    with patch.object(view,'launch',return_value=True) as launch:
        g.build_button.click()
        launch.assert_called_once_with('firmware_build',args)
        assert not g.first_install.isEnabled()
        g.finished(dict(action='firmware_build',result=dict(signed=True,candidate=str(card))),True)
        app.processEvents()
        assert g.steps.currentIndex()==1 and str(card) in g.upgrade_file.text()
        assert '授信' not in g.build_status.text()
        assert not g.configured
        g.back.click()
        view.local_histlevel.toggle()
        assert g.built is None and str(card) not in g.upgrade_file.text()
        g.run('firmware_settings_install',{})
        assert launch.call_count==1


def test_unsuccessful_build_never_claims_file(guide_view):
    view,g,app=guide_view
    g.upgrade.click()
    with patch.object(view,'launch',return_value=True):
        g.build_button.click()
        g.finished({'action':'firmware_build','result':{}},False)
        assert not g.built and g.steps.currentIndex()==0 and g.first_install.isEnabled()
