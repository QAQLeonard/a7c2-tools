"""Sections that grow inside the install guide push later widgets down instead of overlapping them."""
from unittest.mock import patch

import pytest
from PySide6 import QtWidgets as W

from desktopapp import window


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
def test_choose_looks_and_custom_sound_in_the_guide_never_overlap(tmp_path, monkeypatch, platform):
    monkeypatch.setenv('A7C2_DESKTOP_DATA', str(tmp_path))
    app = W.QApplication.instance() or W.QApplication([])
    with patch.object(window, 'load_settings', return_value={}), patch.object(window.sys, 'platform', platform):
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
        view.local_slot_count.setCurrentIndex(view.local_slot_count.findData(18))
        view.local_custom_looks.setChecked(True)
        view.firmware_look_editor.add_row()
        view.firmware_look_editor.add_row()
        view.local_custom_sound.setChecked(True)
        settle(app)
        assert problems(view) == []
        view.resize(view.minimumSize())
        settle(app)
        assert problems(view) == []
        view.local_presets.setChecked(True)
        view.local_default_sound.setChecked(True)
        settle(app)
        assert problems(view) == []
        view.select_page('firmware')  # Leaving the guide restores the page's own layout.
        settle(app)
        assert problems(view) == []
    finally:
        view.close()
