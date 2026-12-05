"""Sections that grow inside the install guide push later widgets down instead of overlapping them."""
from unittest.mock import patch

import pytest
from PySide6 import QtWidgets as W

from desktopapp import i18n, window


def settle(app):
    for _ in range(8):
        app.processEvents()


def problems(view):
    notice = view.firmware_config_notice
    column = notice.parentWidget()
    guide = view.install_guide
    pane = column.parentWidget()
    found = [type(w).__name__ for w in column.findChildren(W.QWidget)
             if w is not notice and w.isVisible() and w.parentWidget() is column and w.geometry().intersects(notice.geometry())]
    if pane is guide.steps.currentWidget():
        if column.geometry().bottom() > pane.height():
            found.append('column taller than its step')
        build = view.findChild(W.QPushButton, 'action_firmware_build')
        if build.mapTo(guide, build.rect().bottomLeft()).y() >= guide.next.mapTo(guide, guide.next.rect().topLeft()).y():
            found.append('build button under the navigation row')
    return found


@pytest.mark.parametrize('platform', ['darwin', 'win32'])
@pytest.mark.parametrize('language', ['zh-CN', 'en'])
def test_choose_looks_and_custom_sound_in_the_guide_never_overlap(tmp_path, monkeypatch, platform, language):
    monkeypatch.setenv('A7C2_DESKTOP_DATA', str(tmp_path))
    monkeypatch.delenv(i18n.ENVIRONMENT, raising=False)
    i18n.reset()
    app = W.QApplication.instance() or W.QApplication([])
    with patch.object(window, 'load_settings', return_value={i18n.SETTING: language}), \
            patch.object(window.sys, 'platform', platform):
        view = window.Window()
    try:
        view.show()
        view.resize(1180, 860)
        settle(app)
        view.select_page('install')
        if platform == 'win32':
            view.install_guide.go(1)  # The firmware step follows the driver step on Windows.
        settle(app)
        assert problems(view) == []
        view.local_custom_looks.setChecked(True)
        view.firmware_look_editor.add_row()
        view.firmware_look_editor.add_row()
        view.local_custom_sound.setChecked(True)
        settle(app)
        assert problems(view) == []
        i18n.set_language('en' if language == 'zh-CN' else 'zh-CN')
        settle(app)
        assert problems(view) == []
        view.resize(view.minimumSize())
        settle(app)
        assert problems(view) == []
        view.local_presets.setChecked(True)
        view.local_default_sound.setChecked(True)
        settle(app)
        assert problems(view) == []
    finally:
        view.close()
        i18n.reset()
