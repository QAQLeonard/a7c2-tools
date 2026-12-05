"""Interface translations: complete tables, matching placeholders, clean runtime switching."""
from pathlib import Path
import re
from unittest.mock import patch

import pytest
from PySide6 import QtWidgets as W

from desktopapp import i18n

ROOT = Path(__file__).resolve().parents[2]
CJK = re.compile('[㐀-鿿＀-￯]')
GUI_MODULES = {'window.py', 'installguide.py', 'disclaimer.py', 'lookeditor.py', 'iconeditor.py', 'i18n.py'}  # Modules allowed to use translations so far.


# ---- Dictionary contracts -------------------------------------------------

@pytest.mark.parametrize('key', sorted(i18n.STRINGS))
def test_every_key_defines_every_language_with_text(key):
    entry = i18n.STRINGS[key]
    assert set(entry) == set(i18n.LANGUAGES), key
    for language in ('zh-CN', 'en'):
        assert isinstance(entry[language], str) and entry[language].strip(), (key, language)


@pytest.mark.parametrize('key', sorted(i18n.STRINGS))
def test_placeholders_match_exactly_between_languages(key):
    entry = i18n.STRINGS[key]
    expected = i18n.placeholders(entry['zh-CN'])
    for language, text in entry.items():
        assert i18n.placeholders(text) == expected, (key, language)


def test_english_text_contains_no_chinese():
    assert not [key for key, entry in i18n.STRINGS.items() if CJK.search(entry['en'])]


def test_hardware_identifiers_are_placeholders_not_translatable_text():
    usb_id = re.compile(r'\b[0-9A-Fa-f]{4}:[0-9A-Fa-f]{4}\b')
    for key, entry in i18n.STRINGS.items():
        for text in entry.values():
            assert not usb_id.search(text) and 'ILCE-' not in text, key


def test_ui_preflash_text_matches_the_untranslated_log_constant():
    from desktopapp import reloadguide
    assert i18n.STRINGS['preflash.settings']['zh-CN'] == reloadguide.PREFLASH_SETTINGS


def test_every_key_used_by_the_window_exists():
    source = (ROOT / 'src/desktopapp/window.py').read_text(encoding='utf-8')
    prefixes = {key.split('.')[0] for key in i18n.STRINGS}
    used = set(re.findall(r"'((?:%s)\.[a-z0-9_.]+)'" % '|'.join(sorted(prefixes)), source))
    assert used and not used - set(i18n.STRINGS)


def test_logs_workers_and_exceptions_never_use_translations():
    package = ROOT / 'src/desktopapp'
    users = sorted(str(path.relative_to(package)) for path in package.rglob('*.py')
                   if 'vendor' not in path.parts and re.search(r'\bi18n\b', path.read_text(encoding='utf-8')))
    assert set(users) <= GUI_MODULES, users


# ---- Language selection ---------------------------------------------------

@pytest.fixture
def clean(monkeypatch):
    monkeypatch.delenv(i18n.ENVIRONMENT, raising=False)
    i18n.reset()
    yield
    i18n.reset()


@pytest.mark.parametrize('system,expected', [
    (('en_US', 'UTF-8'), 'en'), (('en_GB', 'UTF-8'), 'en'), (('English_United States', '1252'), 'en'),
    (('zh_CN', 'UTF-8'), 'zh-CN'), (('ja_JP', 'UTF-8'), 'zh-CN'), ((None, None), 'zh-CN'), (('C', None), 'zh-CN')])
def test_system_locale_selects_english_only_for_en(clean, system, expected):
    with patch.object(i18n.locale, 'getlocale', return_value=system):
        assert i18n.detect() == expected


def test_saved_choice_and_environment_override_the_locale(clean, monkeypatch):
    with patch.object(i18n.locale, 'getlocale', return_value=('en_US', 'UTF-8')):
        assert i18n.detect('zh-CN') == 'zh-CN'
        monkeypatch.setenv(i18n.ENVIRONMENT, 'zh_CN')
        assert i18n.detect('en') == 'zh-CN'
    monkeypatch.setenv(i18n.ENVIRONMENT, 'fr')  # Unsupported overrides are ignored.
    with patch.object(i18n.locale, 'getlocale', return_value=('zh_CN', 'UTF-8')):
        assert i18n.detect('en') == 'en'


def test_missing_language_text_falls_back_to_simplified_chinese(clean, monkeypatch):
    monkeypatch.setitem(i18n.STRINGS, 'test.only_zh', {'zh-CN': '仅中文 {n}'})
    i18n.set_language('en')
    assert i18n.t('test.only_zh', n=3) == '仅中文 3'
    assert i18n.t('footer.log') == 'Log'
    assert i18n.normalize('fr') is None and i18n.set_language('fr') and i18n.current() == 'zh-CN'


# ---- Runtime switching in the real window ---------------------------------

def bound_texts():
    return sorted(produce() for widget, setter, produce in i18n._bindings if i18n._alive(widget))


def visible_text(widget):
    values = []
    for name in ('text', 'title', 'placeholderText', 'toolTip'):
        getter = getattr(widget, name, None)
        if callable(getter):
            try:
                value = getter()
            except TypeError:
                continue
            if isinstance(value, str):
                values.append(value)
    if isinstance(widget, W.QComboBox) and widget.objectName() != 'language':
        values.extend(widget.itemText(i) for i in range(widget.count()))
    return values


def clipped(widget):
    """Describe a visible widget whose content does not fit, else None."""
    if isinstance(widget, W.QComboBox):
        # Every item must fit, not just the current one: fixed-width combos clip silently.
        widest = max([widget.fontMetrics().horizontalAdvance(widget.itemText(i)) for i in range(widget.count())] or [0])
        need = max(widget.minimumSizeHint().width(), widest + 40)
    elif isinstance(widget, W.QAbstractButton):
        need = widget.sizeHint().width()
    elif isinstance(widget, W.QLabel) and not widget.wordWrap() and widget.text():
        need = widget.sizeHint().width()
    elif isinstance(widget, W.QGroupBox) and widget.title():
        need = widget.fontMetrics().horizontalAdvance(widget.title()) + 16
    else:
        return None
    if widget.width() + 1 < need:
        return '%s %r: %d < %d' % (type(widget).__name__, visible_text(widget)[:1], widget.width(), need)
    return None


def layout_problems(view, app):
    problems = []
    for key in view.page_widgets:
        view.select_page(key)
        view.resize(view.minimumSize())
        for _ in range(3):
            app.processEvents()
        if view.width() != view.minimumWidth():
            problems.append('%s: window widened to %d' % (key, view.width()))
        scroll = view.page_widgets[key]
        if scroll.horizontalScrollBar().maximum() > 0:
            problems.append('%s: page overflows horizontally by %d px' % (key, scroll.horizontalScrollBar().maximum()))
        for area in (scroll, view.findChild(W.QFrame, 'sidebar'), view.findChild(W.QFrame, 'footer')):
            for widget in area.findChildren(W.QWidget):
                if widget.isVisibleTo(view) and not widget.visibleRegion().isEmpty():
                    problem = clipped(widget)
                    if problem:
                        problems.append(key + ': ' + problem)
    nav = view.nav
    room = nav.viewport().width()
    for index in range(nav.count()):
        item = nav.item(index)
        need = nav.fontMetrics().horizontalAdvance(item.text()) + nav.iconSize().width() + 36
        if need > room:
            problems.append('nav %r needs %d of %d px' % (item.text(), need, room))
    return sorted(set(problems))


def open_window(platform=None):
    """The real main window; ``platform`` selects the Windows/macOS-only controls."""
    app = W.QApplication.instance() or W.QApplication([])
    from desktopapp import window
    with patch.object(window, 'load_settings', return_value={}), \
            patch.object(i18n.locale, 'getlocale', return_value=('zh_CN', 'UTF-8')), \
            patch.object(window.sys, 'platform', platform or window.sys.platform):
        result = window.Window()
    result.show()
    app.processEvents()
    return result, app


@pytest.fixture
def view(clean, tmp_path, monkeypatch):
    monkeypatch.setenv('A7C2_DESKTOP_DATA', str(tmp_path))
    result = open_window()
    yield result
    result[0].close()


def test_switching_language_updates_every_bound_widget_and_round_trips(view):
    window, app = view
    from desktopapp import window as module
    assert i18n.current() == 'zh-CN' and window.language.currentData() == 'zh-CN'
    chinese = bound_texts()
    idle = window.status.text()

    window.language.setCurrentIndex(window.language.findData('en'))
    app.processEvents()
    assert i18n.current() == 'en'
    english = bound_texts()
    assert len(english) == len(chinese)
    assert not [text for text in english if CJK.search(text)]
    assert window.nav.item(0).text() == 'Install guide'
    assert window.status.text() == i18n.t('footer.ready') != idle
    assert window.driver_identity.itemText(0).endswith(module.USB_NORMAL)  # Identifier untouched.
    for key in module.TRANSLATED_PAGES:
        page = window.page_widgets[key]
        leftovers = [text for widget in page.findChildren(W.QWidget) if widget.isVisibleTo(page)
                     for text in visible_text(widget) if CJK.search(text)]
        assert not leftovers, (key, leftovers)
    saved = (Path(i18n.os.environ['A7C2_DESKTOP_DATA']) / 'desktop.json').read_text(encoding='utf-8')
    assert '"language": "en"' in saved

    window.language.setCurrentIndex(window.language.findData('zh-CN'))
    app.processEvents()
    assert bound_texts() == chinese and window.status.text() == idle


def test_job_status_text_is_never_overwritten_by_a_language_switch(view):
    window, app = view
    window.status.setText('操作停止：USB 054C:0336 timeout')  # Log/status text from a job.
    i18n.set_language('en')
    assert window.status.text() == '操作停止：USB 054C:0336 timeout'


@pytest.mark.parametrize('platform', ['win32', 'darwin', 'linux'])
def test_no_clipping_or_horizontal_overflow_at_minimum_window_size(clean, tmp_path, monkeypatch, platform):
    """Migrated pages and the shell fit in both languages; English adds nothing elsewhere.

    Pages not yet migrated keep Chinese bodies, so any overflow they already
    have (font dependent) is the baseline English must not exceed.
    """
    monkeypatch.setenv('A7C2_DESKTOP_DATA', str(tmp_path))
    window, app = open_window(platform)
    from desktopapp import window as module
    strict = set(module.TRANSLATED_PAGES)
    found = {}
    for language in ('zh-CN', 'en', 'zh-CN'):
        i18n.set_language(language)
        problems = layout_problems(window, app)
        assert not [p for p in problems if p.split(':')[0] in strict or p.startswith('nav ')], (language, problems)
        assert found.setdefault(language, problems) == problems  # Switching back restores the layout.
    assert set(found['en']) <= set(found['zh-CN']), sorted(set(found['en']) - set(found['zh-CN']))
    window.close()


# ---- Install path: confirmations and completion dialogs -------------------

WRITE_ARGUMENTS = dict(workspace='/w', source_version='3.11', target_version='2.00', selection='both',
                       operations=[dict(slot=1, action='write', name='Fujifilm Astia'), dict(slot=3, action='restore')])


def test_chinese_dialogs_match_the_text_the_log_keeps(view):
    """The window's translatable copies stay word-for-word with reloadguide/connectionguide."""
    window, app = view
    from desktopapp import connectionguide, reloadguide
    for mode in (None, 'card_recovery', 'factory_version', 'trust_install', 'trust_restore', 'sound_on', 'sound_install'):
        assert window.reload_text(mode) == reloadguide.text(mode=mode), mode
    for action, result in (('usb_prepare', {}), ('driver_install', dict(driver_changed=True, pid='0e8a')),
                           ('driver_install', dict(driver_changed=True, pid='0336')), ('driver_uninstall', {}),
                           ('driver_uninstall', dict(next_step='N')), ('driver_install', {}), ('connect', {})):
        assert window.driver_completion(action, result) == connectionguide.completion(action, result), (action, result)


@pytest.mark.parametrize('selection', ['electronic', 'mechanical', 'both'])
def test_every_camera_write_confirmation_is_fully_english_with_identifiers_intact(view, selection):
    window, app = view
    from desktopapp import jobs
    from desktopapp import window as module
    i18n.set_language('en')
    for action in sorted(jobs.POWER_ACTIONS):
        text = window.write_confirmation(action, dict(WRITE_ARGUMENTS, selection=selection))
        assert not CJK.search(text), (action, text)
        assert module.MODEL in text and '50%' in text and 'Start now?' in text, action
        assert ('Wi-Fi / SSH' if action.startswith('ssh_') else 'USB') in text, action
    assert 'Fujifilm Astia' in window.write_confirmation('direct_looks_import', WRITE_ARGUMENTS)


def test_write_confirmation_still_gates_the_job_in_english(view):
    window, app = view
    i18n.set_language('en')
    with patch.object(W.QMessageBox, 'question', return_value=W.QMessageBox.Cancel) as question, \
            patch('desktopapp.jobs.new_job') as new_job:
        window.launch('firmware_trust_install', dict(workspace='/w'))
    assert question.call_args.args[1] == 'Start camera write' and not new_job.called


def test_install_guide_states_follow_a_language_switch(view):
    window, app = view
    guide = window.install_guide
    guide.go(guide.steps.count() - 1)
    guide.pending, guide.pending_args = 'firmware_trust_install', {}
    guide.finished(dict(action='firmware_trust_install', result={}), True)
    chinese = (guide.progress.text(), guide.next.text(), guide.trust_status.text(), guide.config_summary.text())
    i18n.set_language('en')
    english = (guide.progress.text(), guide.next.text(), guide.trust_status.text(), guide.config_summary.text())
    assert english[0].startswith('Step ') and english[1] == 'Back to step 1'
    assert english[2].startswith('Public key written') and english[3].startswith('Settings this time')
    window.config_vertical.setChecked(False)
    assert 'Vertical' not in guide.config_summary.text()
    window.config_vertical.setChecked(True)
    i18n.set_language('zh-CN')
    assert (guide.progress.text(), guide.next.text(), guide.trust_status.text(), guide.config_summary.text()) == chinese


# ---- Startup risk notice --------------------------------------------------

def test_risk_notice_and_full_terms_are_english(clean):
    W.QApplication.instance() or W.QApplication([])
    from desktopapp import disclaimer
    i18n.set_language('en')
    dialog = disclaimer.ConsentDialog()
    texts = [dialog.windowTitle(), dialog.summary.toPlainText(), dialog.summary.accessibleName()]
    texts += [w.text() for kind in (W.QLabel, W.QPushButton, W.QCheckBox) for w in dialog.findChildren(kind)]
    assert not [text for text in texts if CJK.search(text)]
    summary = dialog.summary.toPlainText()
    assert summary.index('may be bricked') < summary.index('No commercial use') < summary.index('Do not impersonate')
    assert not dialog.continue_button.isEnabled()  # Consent is still required in English.
    terms = disclaimer.TermsDialog(dialog)
    body = terms.body.toPlainText()
    assert body.lstrip().startswith('Risk notice and use statement') and 'PolyForm Noncommercial' in body
    assert not CJK.search(terms.windowTitle())
    i18n.set_language('zh-CN')
    assert disclaimer.ConsentDialog().summary.toPlainText().find('可能变砖') > 0
    assert disclaimer.SUMMARY == i18n.STRINGS['disclaimer.summary']['zh-CN']


def test_startup_applies_the_saved_language_before_the_risk_notice(clean, monkeypatch, tmp_path):
    monkeypatch.setenv('A7C2_DESKTOP_DATA', str(tmp_path))
    from desktopapp import window
    seen = []
    with patch.object(window, 'load_settings', return_value={i18n.SETTING: 'en'}), \
            patch.object(window, 'require_consent', side_effect=lambda: seen.append(i18n.current()) or False), \
            patch.object(window.sys, 'argv', ['desktop.py']):
        assert window.main() == 0
    assert seen == ['en']


def test_risk_notice_language_picker_switches_saves_and_requires_agreement_again(clean, monkeypatch, tmp_path):
    monkeypatch.setenv('A7C2_DESKTOP_DATA', str(tmp_path))
    W.QApplication.instance() or W.QApplication([])
    from desktopapp import disclaimer
    from desktopapp.paths import load_settings
    i18n.set_language('en')  # e.g. a Chinese reader on an English-language Mac
    dialog = disclaimer.ConsentDialog()
    english = dialog.summary.toPlainText()
    assert dialog.language.currentData() == 'en' and 'may be bricked' in english
    dialog.agreement.setChecked(True)

    dialog.language.setCurrentIndex(dialog.language.findData('zh-CN'))
    assert i18n.current() == 'zh-CN' and load_settings()[i18n.SETTING] == 'zh-CN'
    assert '可能变砖' in dialog.summary.toPlainText() and dialog.windowTitle() == '使用前请阅读 · A7C II Tools'
    assert dialog.agreement.text() == '我已阅读并接受' and dialog.continue_button.text() == '接受并进入'
    assert not dialog.agreement.isChecked() and not dialog.continue_button.isEnabled()
    assert disclaimer.TermsDialog(dialog).body.toPlainText().lstrip().startswith('风险告知与使用声明')

    dialog.language.setCurrentIndex(dialog.language.findData('en'))
    assert dialog.summary.toPlainText() == english and load_settings()[i18n.SETTING] == 'en'


# ---- Looks and Shutter sound ----------------------------------------------

def test_format_guide_and_sound_notices_keep_the_original_chinese(view):
    window, app = view
    from desktopapp import lookguide, reloadguide
    assert (i18n.t('lookguide.title'), i18n.t('lookguide.text')) == (lookguide.TITLE, lookguide.TEXT)
    for action, phase in (('sound_audition', 'temporary_pcm_registered_cold_reload_required_after_test'),
                          ('sound_install', 'sound_conversion_required'), ('sound_install', 'other')):
        original = reloadguide.sound_notice(action, dict(phase=phase))
        shown = window.sound_notice_text(action, dict(phase=phase))
        assert shown == (None if original is None else (original['title'], original['text']))


def editor_texts(editor):
    found = []
    for widget in editor.findChildren(W.QWidget):
        if widget.isVisibleTo(editor):
            found += [text for text in visible_text(widget) if text]
    return sorted(found)


def test_look_editor_states_switch_language_and_round_trip(view):
    window, app = view
    editor = window.look_editor
    editor.add_row()
    write = editor.add_row()
    write.action.setCurrentIndex(1)
    chinese = editor_texts(editor)
    assert '请为自订 2 选择 A7Look 文件。' in editor.errors()
    i18n.set_language('en')
    english = editor_texts(editor)
    assert not [text for text in english if CJK.search(text)], english
    assert 'Changing 2 slot(s): 1 write · 1 restore' in english
    assert editor.errors() == ['Choose an A7Look file for Custom 2.']
    assert write.slot.itemText(1) == 'Custom 2' and write.action.itemText(1) == 'Write A7Look'
    window.select_page('looks')
    window.resize(window.minimumSize())
    for _ in range(3):
        app.processEvents()
    assert not [clipped(w) for row in editor.rows for w in (row.slot, row.action) if clipped(w)]
    editor.add_row()  # State changes while in English stay English.
    assert 'Changing 3 slot(s): 1 write · 2 restore' in editor_texts(editor)
    editor.remove_row(editor.rows[-1])
    i18n.set_language('zh-CN')
    assert editor_texts(editor) == chinese


def test_looks_and_sound_dialogs_are_english(view):
    window, app = view
    i18n.set_language('en')
    shown = []
    with patch.object(W.QDialog, 'exec', lambda dialog: shown.append(
            [text for widget in dialog.findChildren(W.QWidget) for text in visible_text(widget)] + [dialog.windowTitle()])):
        window.compiler_dialog()
        window.show_look_format_guide()
    assert len(shown) == 2 and not [text for texts in shown for text in texts if CJK.search(text)]
    from desktopapp import iconeditor
    source = Path(i18n.os.environ['A7C2_DESKTOP_DATA']) / 'look.a7look'
    with patch('looktool.lookfile.read', return_value=dict(name='Fujifilm Astia')):
        dialog = iconeditor.MenuIconDialog(source)
    texts = [dialog.windowTitle()] + [text for widget in dialog.findChildren(W.QWidget) for text in visible_text(widget)]
    assert not [text for text in texts if CJK.search(text)], texts
    window.look_transport.select('ssh')
    window.refresh_look_controls()
    assert window.look_button.text() == 'Add an item to continue' and window.look_help.text().startswith('Connect to the camera hotspot')
    with patch.object(W.QMessageBox, 'information') as information:
        window.sound_electronic.setChecked(False)
        window.sound_mechanical.setChecked(False)
        window.save_sound()
    assert information.call_args.args[1:] == ('Choose where to apply', 'Tick at least one shutter sound.')
