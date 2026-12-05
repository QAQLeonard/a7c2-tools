"""Current desktop workflows, shared workers and diagnostic logging."""
from datetime import datetime
import json
from pathlib import Path
import sys
import uuid
from PySide6 import QtCore, QtGui, QtWidgets as W
from . import VERSION
from . import i18n
from . import jobs
from . import presets
from . import reloadguide
from .disclaimer import require_consent

DRIVER_HINT = ('\n驱动或连接没有成功：先在“安装驱动”页卸载驱动后重装；仍不行，'
               '可点该页的“用 Zadig 手动安装驱动”，按说明给 0E8A 和 0336 两个身份分别装 libusbK。')
from . import connectionguide
from .paths import ROOT, data_root, load_settings, write_json
from .theme import WINDOW as STYLE, asset

NAVIGATION = (
    ('install','nav.install','firmware'),('drivers','nav.drivers','driver'),
    ('trust','nav.trust','trust'),('firmware','nav.firmware','firmware'),
    ('looks','nav.looks','looks'),('sound','nav.sound','sound'),
    ('recovery','nav.recovery','restore'),('advanced','nav.advanced','connection'),
)
# Pages whose whole body uses i18n keys. Other pages translate their header
# only and keep Chinese body text (the default/fallback) until migrated.
TRANSLATED_PAGES = ('install','drivers','firmware','trust','recovery','advanced','looks','sound')
# Hardware identities are shown verbatim in every language.
USB_NORMAL, USB_SERVICE = '054C:0E8A', '054C:0336'
MODEL = 'ILCE-7CM2'


class TransportChoice(W.QWidget):
    changed=QtCore.Signal()

    def __init__(self,key):
        super().__init__()
        self.setObjectName(key+'Transport')
        # Drawn as a two-segment control; the exclusive checkboxes stay as-is.
        self.setProperty('segmented',True);self.setAttribute(QtCore.Qt.WA_StyledBackground,True)
        row=W.QHBoxLayout(self);row.setContentsMargins(2,2,2,2);row.setSpacing(0)
        self.usb=i18n.bind(W.QCheckBox(),'transport.usb');self.ssh=W.QCheckBox('SSH · Wi-Fi')
        self.usb.setObjectName(key+'Usb');self.ssh.setObjectName(key+'Ssh')
        self.group=W.QButtonGroup(self);self.group.setExclusive(True)
        for index,button in enumerate((self.usb,self.ssh)):
            self.group.addButton(button,index);row.addWidget(button)
        self.usb.setChecked(True)
        self.group.idToggled.connect(lambda index,checked:self.changed.emit() if checked else None)

    def value(self):return 'ssh' if self.ssh.isChecked() else 'usb'

    def select(self,value):
        if value not in ('usb','ssh'):raise ValueError('Unknown connection choice')
        (self.ssh if value=='ssh' else self.usb).setChecked(True)


class Window(W.QMainWindow):
    def __init__(self, *, demo=False):
        super().__init__()
        self.setWindowTitle('A7C II Tools · '+VERSION)
        self.setWindowIcon(QtGui.QIcon(asset('mark.png')))
        self.resize(1180, 860)
        self.setMinimumSize(960, 730)
        self.settings = load_settings()
        i18n.set_language(i18n.detect(self.settings.get(i18n.SETTING)))
        self.fields, self.buttons = {}, []
        self.current_job = None
        self.log_offset = 0
        self.process = None
        self.demo = demo
        self.camera_operation = False
        self.setStyleSheet(STYLE)
        central = W.QWidget()
        central.setObjectName('content')
        self.setCentralWidget(central)
        layout = W.QHBoxLayout(central)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        sidebar = W.QFrame()
        sidebar.setObjectName('sidebar')
        sidebar.setFixedWidth(228)
        side = W.QVBoxLayout(sidebar)
        side.setContentsMargins(14, 22, 14, 16)
        side.setSpacing(0)
        brand = W.QHBoxLayout()
        brand.setSpacing(10)
        brand.setContentsMargins(6, 0, 0, 0)
        mark = W.QLabel()
        mark.setPixmap(QtGui.QIcon(asset('mark.png')).pixmap(QtCore.QSize(34, 34), self.devicePixelRatioF()))
        mark.setFixedSize(34, 34)
        brand.addWidget(mark, 0, QtCore.Qt.AlignTop)
        names = W.QVBoxLayout()
        names.setSpacing(1)
        brand_name = W.QLabel('A7C II Tools')
        brand_name.setObjectName('brandName')
        names.addWidget(brand_name)
        self.description = W.QLabel()
        self.description.setObjectName('brandDetail')
        self.description.setWordWrap(True)
        names.addWidget(self.description)
        brand.addLayout(names, 1)
        side.addLayout(brand)
        side.addSpacing(22)
        self.nav = W.QListWidget()
        self.nav.setObjectName('nav')
        self.nav.setIconSize(QtCore.QSize(18, 18))
        self.nav.setFocusPolicy(QtCore.Qt.NoFocus)
        self.nav.setHorizontalScrollBarPolicy(QtCore.Qt.ScrollBarAlwaysOff)
        self.nav_items={}
        for key,title,icon in NAVIGATION:
            if key=='drivers'and sys.platform=='darwin':title='nav.drivers_mac'
            item=i18n.bind(W.QListWidgetItem(QtGui.QIcon(asset('nav/'+icon+'.svg')),''),title)
            item.setData(QtCore.Qt.UserRole,key);item.setSizeHint(QtCore.QSize(0,36))
            self.nav.addItem(item);self.nav_items[key]=item
        side.addWidget(self.nav, 1)
        base = W.QHBoxLayout()
        base.setContentsMargins(8, 10, 2, 0)
        caption = i18n.bind(W.QLabel(),'sidebar.base')
        caption.setObjectName('sidebarCaption')
        base.addWidget(caption)
        base.addStretch()
        self.firmware = W.QComboBox()
        self.firmware.addItems(['2.01'])
        base.addWidget(self.firmware)
        side.addLayout(base)
        language_row = W.QHBoxLayout()
        language_row.setContentsMargins(8, 8, 2, 0)
        language_caption = i18n.bind(W.QLabel(), 'sidebar.language')
        language_caption.setObjectName('sidebarCaption')
        language_row.addWidget(language_caption)
        language_row.addStretch()
        self.language = W.QComboBox()
        self.language.setObjectName('language')
        for code, name in i18n.LANGUAGES.items():
            self.language.addItem(name, code)  # Each language in its own script.
        self.language.setCurrentIndex(self.language.findData(i18n.current()))
        self.language.currentIndexChanged.connect(lambda _index: self.change_language(self.language.currentData()))
        language_row.addWidget(self.language)
        side.addLayout(language_row)
        layout.addWidget(sidebar)
        right = W.QVBoxLayout()
        right.setContentsMargins(0, 0, 0, 0)
        right.setSpacing(0)
        layout.addLayout(right, 1)
        self.pages = W.QStackedWidget()
        right.addWidget(self.pages, 1)
        self.page_widgets={}
        builders=(('install',self.install_guide_page),('drivers',self.connection_page),
                  ('recovery',self.recovery_page),('looks',self.look_page),('sound',self.sound_page),
                  ('firmware',self.firmware_page),('trust',self.trust_page),('advanced',self.advanced_settings_page))
        for key,build in builders:
            build();self.page_widgets[key]=self.pages.widget(self.pages.count()-1)
        self.install_guide.bind()
        self.nav.currentItemChanged.connect(lambda item,previous:self.show_page(item.data(QtCore.Qt.UserRole))if item else None)
        i18n.bind(self.description, 'sidebar.detail', version=VERSION)
        self.select_page('install')
        self.polish_pages()
        footer = W.QFrame()
        footer.setObjectName('footer')
        activity = W.QVBoxLayout(footer)
        activity.setContentsMargins(0, 0, 0, 0)
        activity.setSpacing(0)
        self.progress = W.QProgressBar()
        self.progress.setRange(0, 100)
        self.progress.setValue(0)
        self.progress.setTextVisible(False)
        activity.addWidget(self.progress)
        bottom = W.QHBoxLayout()
        bottom.setContentsMargins(24, 9, 20, 10)
        bottom.setSpacing(8)
        self.status_dot = W.QLabel()
        self.status_dot.setObjectName('statusDot')
        bottom.addWidget(self.status_dot, 0, QtCore.Qt.AlignVCenter)
        bottom.addSpacing(2)
        # Status text is set once: later job/status messages are log text and
        # stay untranslated, so only the idle "ready" line follows the language.
        self.status = W.QLabel(i18n.t('footer.ready'))
        self.status.setObjectName('statusText')
        self.status.setWordWrap(True)
        self.status.setTextInteractionFlags(QtCore.Qt.TextSelectableByMouse)
        bottom.addWidget(self.status, 1)
        self.log_toggle = W.QToolButton()
        i18n.bind(self.log_toggle, 'footer.log')
        self.log_toggle.setCheckable(True)
        i18n.bind(self.log_toggle, 'footer.log_tip', 'setToolTip')
        bottom.addWidget(self.log_toggle)
        open_log = i18n.bind(W.QPushButton(), 'footer.open_job')
        open_log.clicked.connect(self.open_job)
        bottom.addWidget(open_log)
        export = i18n.bind(W.QPushButton(), 'footer.export')
        export.clicked.connect(self.export_logs)
        bottom.addWidget(export)
        self.stop = i18n.bind(W.QPushButton(), 'footer.stop')
        self.stop.setEnabled(False)
        self.stop.clicked.connect(self.cancel_offline)
        bottom.addWidget(self.stop)
        activity.addLayout(bottom)
        self.log = W.QPlainTextEdit()
        self.log.setReadOnly(True)
        self.log.setFixedHeight(150)
        i18n.bind(self.log, 'footer.log_placeholder', 'setPlaceholderText')
        self.log.setVisible(False)
        log_box = W.QHBoxLayout()
        log_box.setContentsMargins(20, 0, 20, 14)
        log_box.addWidget(self.log)
        activity.addLayout(log_box)
        self.log_toggle.toggled.connect(self.log.setVisible)
        right.addWidget(footer)
        self.timer = QtCore.QTimer(self)
        self.timer.timeout.connect(self.poll_job)
        self.timer.start(250)
        i18n.subscribe(self.language_changed)

    def change_language(self, code):
        """Switch the interface language now and remember the choice."""
        if code not in i18n.LANGUAGES:return
        self.settings[i18n.SETTING]=code
        try:write_json(data_root()/'desktop.json',self.settings)
        except OSError:pass  # The switch still applies to this session.
        i18n.set_language(code)

    def language_changed(self):
        """Refresh state-dependent text after bound widgets were retranslated."""
        if self.language.currentData()!=i18n.current():
            self.language.blockSignals(True)
            self.language.setCurrentIndex(self.language.findData(i18n.current()))
            self.language.blockSignals(False)
        if self.status.text() in i18n.variants('footer.ready'):
            self.status.setText(i18n.t('footer.ready'))
        self.refresh_factory_controls();self.refresh_trust_controls();self.refresh_look_controls()

    def label(self, text, **values):
        """A QLabel showing an i18n key (kept translated) or a literal."""
        return i18n.bind(W.QLabel(), text, **values)

    def page(self, title, detail, **values):
        wrapper = W.QScrollArea()
        wrapper.setWidgetResizable(True)
        wrapper.setFrameShape(W.QFrame.NoFrame)
        body = W.QWidget()
        body.setObjectName('pageBody')
        outer = W.QHBoxLayout(body)
        outer.setContentsMargins(44, 34, 36, 28)
        column = W.QWidget()
        column.setMaximumWidth(840)
        outer.addWidget(column, 1)
        outer.addStretch(0)
        layout = W.QVBoxLayout(column)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(10)
        label = self.label(title, **values)
        label.setProperty('pageTitle', True)
        layout.addWidget(label)
        hint = self.label(detail, **values)
        hint.setWordWrap(True)
        hint.setProperty('subtitle', True)
        layout.addWidget(hint)
        layout.addSpacing(8)
        wrapper.setWidget(body)
        self.pages.addWidget(wrapper)
        return layout

    def select_page(self,key):
        self.nav.setCurrentItem(self.nav_items[key])

    def show_page(self,key):
        self.install_guide.mount(key=='install')
        self.pages.setCurrentWidget(self.page_widgets[key])
        self.install_guide.refresh()

    def box(self, layout, title, **values):
        group = i18n.bind(W.QGroupBox(), title, 'setTitle', **values)
        form = W.QFormLayout(group)
        form.setFieldGrowthPolicy(W.QFormLayout.AllNonFixedFieldsGrow)
        form.setLabelAlignment(QtCore.Qt.AlignLeft | QtCore.Qt.AlignVCenter)
        form.setHorizontalSpacing(18)
        form.setVerticalSpacing(10)
        layout.addWidget(group)
        return form

    def card(self, layout, title=None, *, stretch=0):
        """A grey tile with an optional heading; returns its vertical layout."""
        frame = W.QFrame()
        frame.setProperty('card', True)
        inner = W.QVBoxLayout(frame)
        inner.setContentsMargins(18, 16, 18, 16)
        inner.setSpacing(10)
        if title:
            heading = self.label(title)
            heading.setProperty('section', True)
            inner.addWidget(heading)
        layout.addWidget(frame, stretch)
        return inner

    def advanced(self, layout, title):
        toggle = W.QToolButton()
        i18n.bind(toggle, title)
        toggle.setCheckable(True)
        toggle.setProperty('disclosure', True)
        toggle.setToolButtonStyle(QtCore.Qt.ToolButtonTextBesideIcon)
        toggle.setIcon(QtGui.QIcon(asset('chevron-right.svg')))
        toggle.setIconSize(QtCore.QSize(14, 14))
        content = W.QWidget()
        content.setVisible(False)
        inner = W.QVBoxLayout(content)
        inner.setContentsMargins(0, 0, 0, 6)
        inner.setSpacing(10)
        toggle.toggled.connect(content.setVisible)
        toggle.toggled.connect(lambda open: toggle.setIcon(QtGui.QIcon(asset('chevron-open.svg' if open else 'chevron-right.svg'))))
        layout.addSpacing(4)
        layout.addWidget(toggle, 0, QtCore.Qt.AlignLeft)
        layout.addWidget(content)
        return inner

    def polish_pages(self):
        """Apply the layout conventions every page shares.

        Long explanatory labels become secondary notes, and stand-alone
        buttons keep their natural width instead of stretching across the
        page. Widgets, names and behaviour are untouched.
        """
        from .lookeditor import LookEditor
        skip = tuple(self.pages.widget(i).findChildren(LookEditor) for i in range(self.pages.count()))
        editors = {editor for group in skip for editor in group}

        def inside_editor(widget):
            parent = widget
            while parent is not None:
                if parent in editors:return True
                parent = parent.parentWidget()
            return False

        for index in range(self.pages.count()):
            page = self.pages.widget(index)
            for label in page.findChildren(W.QLabel):
                standalone = isinstance(label.parentWidget().layout(), W.QVBoxLayout) and len(label.text()) >= 24
                if ((label.wordWrap() or standalone) and not inside_editor(label) and not any(
                        label.property(name) for name in ('hint','subtitle','pageTitle','callout','section','warning'))):
                    label.setProperty('note', True)
                    label.setWordWrap(True)
            column = page.widget().layout().itemAt(0).widget()
            self._align_buttons(column.layout(), editors)

    def _align_buttons(self, layout, editors):
        if layout is None or layout.property('fill'):return
        items = [layout.itemAt(i) for i in range(layout.count())]
        if isinstance(layout, W.QVBoxLayout):
            for item in items:
                widget = item.widget()
                if isinstance(widget, W.QPushButton):layout.setAlignment(widget, QtCore.Qt.AlignLeft)
        elif isinstance(layout, W.QHBoxLayout):
            widgets = [item.widget() for item in items if item.widget() is not None]
            if (widgets and not any(item.spacerItem() for item in items)
                    and all(isinstance(w, (W.QPushButton, W.QComboBox)) for w in widgets)):
                layout.addStretch(1)
        for item in items:
            if item.layout() is not None:
                self._align_buttons(item.layout(), editors)
            widget = item.widget()
            if widget is not None and widget not in editors and not isinstance(widget, W.QGroupBox) and widget.layout() is not None:
                self._align_buttons(widget.layout(), editors)

    def direct_args(self, group, **values):
        work = self.work(group)
        return dict(self.common(), workspace=work, **{key: value for key, value in values.items() if key != 'mode'})


    def install_guide_page(self):
        from .installguide import InstallGuide
        layout=self.page('page.install.title','page.install.detail',version=VERSION)
        layout.parentWidget().parentWidget().layout().setContentsMargins(28,22,28,20)
        self.install_guide=InstallGuide(self);layout.addWidget(self.install_guide,0,QtCore.Qt.AlignTop);layout.addStretch()


    def driver_step_failed(self,action):
        return action in ('usb_prepare','connect','driver_install')


    def show_reload_guide(self, *, mode=None):
        title=i18n.t('reload.title_trust'if mode=='trust_install'else'reload.title')
        W.QMessageBox.information(self, title, self.reload_text(mode))


    def field(self, form, key, label, *, kind=None, filter='All files (*)', value='', label_values=None):
        line = W.QLineEdit(str(self.settings.get(key, value)))
        line.setObjectName(key)
        self.fields[key] = line
        caption = self.label(label, **(label_values or {}))
        if kind:
            row = W.QHBoxLayout()
            row.addWidget(line, 1)
            button = i18n.bind(W.QPushButton(), 'common.browse')
            button.clicked.connect(lambda: self.browse(line, kind, filter))
            row.addWidget(button)
            form.addRow(caption, row)
        else:
            form.addRow(caption, line)
        return line

    def browse(self, field, kind, filter):
        if kind in ('folder','directory'):
            path = W.QFileDialog.getExistingDirectory(self, i18n.t('common.choose_folder'), field.text())
        elif kind == 'save':
            path = W.QFileDialog.getSaveFileName(self, i18n.t('common.save_file'), field.text(), filter)[0]
        else:
            path = W.QFileDialog.getOpenFileName(self, i18n.t('common.choose_file'), field.text(), filter)[0]
        if path:
            field.setText(path)

    def button(self, layout, text, action, arguments=lambda: {}, *, primary=False):
        button = i18n.bind(W.QPushButton(), text)
        button.setObjectName('action_' + action)
        button.setProperty('primary', primary)
        button.clicked.connect(lambda: self.launch(action, arguments()))
        layout.addWidget(button)
        self.buttons.append(button)
        return button

    def text(self, key):
        return self.fields[key].text().strip()

    def common(self):
        return {'firmware': self.firmware.currentText()}

    def work(self, label):
        return str(data_root() / 'work' / (datetime.now().strftime('%Y%m%d-%H%M%S') + '-' + label + '-' + uuid.uuid4().hex[:5]))

    def connection_page(self):
        mac=sys.platform=='darwin'
        layout = self.page('page.drivers.title_mac' if mac else 'page.drivers.title', 'page.drivers.detail')
        form = self.box(layout, 'connection.box')
        self.driver_identity = W.QComboBox()
        for index,(key,usb_id) in enumerate((('connection.identity_normal',USB_NORMAL),('connection.identity_service',USB_SERVICE))):
            self.driver_identity.addItem('')
            i18n.bind(self.driver_identity,key,lambda combo,text,index=index:combo.setItemText(index,text),usb_id=usb_id)
        form.addRow(self.label('connection.identity_label_mac' if mac else 'connection.identity_label'), self.driver_identity)
        if sys.platform == 'darwin':
            self.field(form, 'mac_volume', 'connection.mac_volume', kind='folder', value='/Volumes/')
        self.button(layout, 'connection.scan_mac' if mac else 'connection.scan', 'driver_scan')
        if sys.platform == 'win32':
            # Manual Zadig installation sits beside the automatic one: many
            # computers where the automatic install fails succeed with it.
            drivers = W.QHBoxLayout()
            layout.addLayout(drivers)
            self.button(drivers, 'connection.prepare_auto', 'usb_prepare', primary=True)
            zadig = i18n.bind(W.QPushButton(), 'connection.zadig')
            zadig.setObjectName('zadig_guide')
            zadig.setProperty('primary', True)
            zadig.clicked.connect(self.show_zadig_guide)
            drivers.addWidget(zadig)
            self.buttons.append(zadig)
        else:
            self.button(layout, 'connection.prepare_usb', 'usb_prepare', primary=True)
        self.button(layout, 'connection.install_selected' if sys.platform == 'win32'
                    else 'connection.check_access_mac', 'driver_install',
                    lambda: {'pid': ['0e8a', '0336'][self.driver_identity.currentIndex()]})
        if sys.platform == 'darwin':
            self.button(layout, 'connection.unmount_mac', 'mac_unmount', lambda: {'volume': self.text('mac_volume')})
        self.button(layout, 'connection.test', 'connect')
        self.button(layout, 'connection.stability', 'usb_stability')
        if sys.platform == 'win32':
            self.button(layout, 'connection.uninstall', 'driver_uninstall',
                        lambda: {'pids': ['0e8a', '0336']})
        hint = self.label('connection.hint')
        hint.setWordWrap(True)
        layout.addWidget(hint)
        layout.addStretch()

    def recovery_page(self):
        layout=self.page('page.recovery.title','page.recovery.detail')
        self.recovery_transport=self.transport_controls(layout,'recovery')
        i18n.bind(self.recovery_transport.usb,'recovery.usb_choice')
        self.recovery_usb_panel=W.QWidget();self.recovery_usb_panel.setObjectName('recoveryUsbPanel')
        usb=W.QVBoxLayout(self.recovery_usb_panel);usb.setContentsMargins(0,0,0,0);usb.setSpacing(10)
        self.recovery_usb_controls(usb);layout.addWidget(self.recovery_usb_panel)
        self.recovery_ssh_panel=W.QWidget();self.recovery_ssh_panel.setObjectName('recoverySshPanel')
        ssh=W.QVBoxLayout(self.recovery_ssh_panel);ssh.setContentsMargins(0,0,0,0);ssh.setSpacing(10)
        self.recovery_ssh_controls(ssh);layout.addWidget(self.recovery_ssh_panel)
        form=self.box(layout,'recovery.package_box')
        self.field(form,'factory_voice_firmware','recovery.source',kind='file',filter='Sony firmware (*.DAT)',label_values=dict(file='BODYDATA.DAT'))
        self.field(form,'factory_package_output','common.save_location',value=self.work('factory-firmware'),kind='directory')
        self.button(layout,'recovery.build','firmware_factory_build',
            lambda:dict(sony_firmware=self.text('factory_voice_firmware'),workspace=self.text('factory_package_output'),automatic_identity=True),primary=True)
        download=i18n.bind(W.QPushButton(),'recovery.download')
        from .screenreader import DOWNLOAD_URL
        download.clicked.connect(lambda:QtGui.QDesktopServices.openUrl(QtCore.QUrl(DOWNLOAD_URL)))
        layout.addWidget(download);self.buttons.append(download)
        note=self.label('recovery.step3',file='BODYDATA.DAT')
        note.setWordWrap(True);layout.addWidget(note)
        layout.addStretch()
        self.recovery_transport.changed.connect(self.refresh_recovery_transport)
        self.refresh_recovery_transport();self.refresh_factory_controls()

    def refresh_recovery_transport(self):
        usb=self.recovery_transport.value()=='usb'
        self.recovery_usb_panel.setVisible(usb);self.recovery_ssh_panel.setVisible(not usb)

    def advanced_settings_page(self):
        layout=self.page('page.advanced.title','page.advanced.detail')
        self.connection_settings_controls(layout)
        self.advanced_trust_restore_button=self.trust_restore_control(layout)
        form=self.box(layout,'advanced.version_box')
        self.field(form,'usb_version_target','common.target_version',value='2.00')
        self.button(layout,'advanced.version_button','usb_set_version',
            lambda:dict(self.common(),workspace=self.work('usb-version'),target_version=self.text('usb_version_target')))
        note=self.label('advanced.version_note')
        note.setWordWrap(True);layout.addWidget(note);layout.addStretch()

    def recovery_ssh_controls(self,layout):
        form=self.box(layout,'recovery.ssh_box')
        self.field(form,'factory_version_source','recovery.current_version',value=VERSION)
        form.addRow(self.label('common.target_version'),W.QLabel('2.00'))
        self.button(layout,'recovery.ssh_set','ssh_restore_version',
            lambda:dict(self.ssh_update_args(),workspace=self.work('version-restore'),source_version=self.text('factory_version_source')),primary=True)
        settings=i18n.bind(W.QPushButton(),'recovery.ssh_settings');settings.clicked.connect(lambda:self.select_page('advanced'))
        layout.addWidget(settings);self.buttons.append(settings)
        self.button(layout,'recovery.ssh_verify','ssh_verify_update',
            lambda:dict(self.ssh_update_args(),workspace=self.settings.get('factory_version_work','')))

    def recovery_usb_controls(self,layout):
        note=self.label('recovery.usb_note')
        note.setWordWrap(True);layout.addWidget(note)
        self.factory_button=i18n.bind(W.QPushButton(),'recovery.usb_set')
        self.factory_button.setObjectName('factoryPrimaryAction');self.factory_button.setProperty('primary',True)
        self.factory_button.clicked.connect(self.factory_action)
        layout.addWidget(self.factory_button);self.buttons.append(self.factory_button)
        self.factory_status=W.QLabel()
        self.factory_status.setWordWrap(True);layout.addWidget(self.factory_status)

    def factory_state(self):
        work=self.settings.get('factory_usb_version_work','')
        path=Path(work,'version-restore.private.json') if work else None
        try:state=json.loads(path.read_text(encoding='utf-8')) if path and path.is_file() else {}
        except (OSError,ValueError):state={}
        return state if isinstance(state,dict) else {}

    def factory_action(self):
        self.launch('usb_restore_version',dict(self.common(),workspace=self.work('card-recovery-version')))

    def refresh_factory_controls(self):
        state=self.factory_state()
        if state.get('phase')=='AWAITING_CARD_UPDATE':
            message='recovery.state_awaiting'
        elif state.get('phase')=='NEEDS_REVIEW_NO_AUTOMATIC_REPLAY':
            message='recovery.state_review'
        else:
            message='recovery.state_default'
        self.factory_status.setText(i18n.t(message))


    def firmware_args(self):
        from looktool import bundle
        use_custom=self.local_looks.isChecked() and self.local_custom_looks.isChecked()
        errors=self.firmware_look_editor.errors() if use_custom else []
        if errors:raise ValueError(' '.join(errors))
        custom=[{k:v for k,v in row.items() if k!='action'} for row in self.firmware_look_editor.values()] if use_custom else []
        if custom:bundle.documents(dict(looks=custom),allow_menu_icons=True)
        return dict(sony_firmware=self.text('firmware_source'),workspace=self.text('firmware_output'),
                    update_version=self.text('firmware_update_version'),
                    fl23=self.local_fl23.isChecked(),whitebalance=self.local_wb.isChecked(),
                    sound=self.local_sound.isChecked(),ssh=self.local_ssh.isChecked(),
                    custom_looks=self.local_looks.isChecked(),vertical=self.local_vertical.isChecked(),
                    precapture=False,voice_cleanup=True,
                    automatic_identity=True,
                    looks=custom,custom_sound=self.firmware_sound_args(),
                    preset_pack=presets.PACK if self.local_looks.isChecked() and self.local_presets.isChecked() else None)

    def firmware_sound_args(self):
        if not(self.local_sound.isChecked()and self.local_custom_sound.isChecked()):return None
        electronic=self.firmware_sound_electronic.isChecked()
        mechanical=self.firmware_sound_mechanical.isChecked()
        if not(electronic or mechanical):raise ValueError(i18n.t('firmware.sound_need_target'))
        return dict(source=self.text('firmware_sound_source'),start=self.firmware_sound_start.value(),
                    duration=self.firmware_sound_duration.value(),
                    selection='both'if electronic and mechanical else'electronic'if electronic else'mechanical')

    def firmware_page(self):
        layout=self.page('page.firmware.title','page.firmware.detail')
        form=self.box(layout,'firmware.source_box')
        self.field(form,'firmware_source','firmware.source',kind='file',filter='Sony firmware (*.DAT);;All files (*)',label_values=dict(file='BODYDATA.DAT'))
        self.field(form,'firmware_output','firmware.output',value=self.work('local-firmware'),kind='directory')
        self.field(form,'firmware_update_version','firmware.header_version',value=VERSION).setText(VERSION)
        layout.setSizeConstraint(W.QLayout.SetMinimumSize)
        page_layout=layout
        layout=self.card(page_layout,'firmware.features');layout.setSpacing(2)
        layout.setSizeConstraint(W.QLayout.SetMinimumSize)
        self.local_fl23=i18n.bind(W.QCheckBox(),'firmware.fl23');self.local_fl23.setChecked(True)
        self.local_wb=i18n.bind(W.QCheckBox(),'firmware.wb');self.local_wb.setChecked(True)
        self.local_sound=i18n.bind(W.QCheckBox(),'firmware.sound');self.local_sound.setChecked(True)
        self.local_looks=i18n.bind(W.QCheckBox(),'firmware.looks');self.local_looks.setChecked(True)
        self.local_vertical=i18n.bind(W.QCheckBox(),'firmware.vertical');self.local_vertical.setChecked(True)
        self.local_voice=i18n.bind(W.QCheckBox(),'firmware.voice')
        self.local_voice.setChecked(True);self.local_voice.setEnabled(False)
        self.local_ssh=i18n.bind(W.QCheckBox(),'firmware.ssh');self.local_ssh.setChecked(True)
        i18n.bind(self.local_ssh,'firmware.ssh_tip','setToolTip')
        layout.addWidget(self.local_looks)
        self.local_looks_panel=W.QFrame();self.local_looks_panel.setProperty('subpanel',True)
        looks=W.QVBoxLayout(self.local_looks_panel);looks.setContentsMargins(16,12,16,14);looks.setSpacing(10)
        choices=W.QHBoxLayout();choices.setSpacing(22)
        self.local_presets=i18n.bind(W.QRadioButton(),'firmware.presets')
        self.local_custom_looks=i18n.bind(W.QRadioButton(),'firmware.custom_looks')
        self.local_look_choices=W.QButtonGroup(self.local_looks_panel)
        for index,button in enumerate((self.local_presets,self.local_custom_looks)):
            self.local_look_choices.addButton(button,index);choices.addWidget(button)
        self.local_presets.setChecked(True);choices.addStretch();looks.addLayout(choices)
        self.local_default_looks=W.QWidget();default_box=W.QVBoxLayout(self.local_default_looks)
        default_box.setContentsMargins(0,0,0,0);default_box.setSpacing(6)
        self.local_preset_summary=self.label('firmware.preset_summary')
        self.local_preset_summary.setProperty('note',True);default_box.addWidget(self.local_preset_summary)
        names=W.QGridLayout();names.setHorizontalSpacing(20);names.setVerticalSpacing(5)
        for index,name in enumerate(presets.NAMES):
            label=W.QLabel('%d · %s'%(index+1,name));label.setWordWrap(True)
            label.setObjectName('firmwareDefaultLookName%d'%(index+1))
            names.addWidget(label,index//2,index%2)
        names.setColumnStretch(0,1);names.setColumnStretch(1,1);default_box.addLayout(names)
        looks.addWidget(self.local_default_looks)
        self.local_custom_looks_panel=W.QWidget();custom_box=W.QVBoxLayout(self.local_custom_looks_panel)
        custom_box.setContentsMargins(0,0,0,0);custom_box.setSpacing(8)
        from .lookeditor import LookEditor
        self.firmware_look_editor=LookEditor(write_only=True,for_firmware=True);custom_box.addWidget(self.firmware_look_editor)
        custom_note=self.label('firmware.custom_note')
        custom_note.setWordWrap(True);custom_note.setProperty('note',True);custom_box.addWidget(custom_note)
        looks.addWidget(self.local_custom_looks_panel)
        panel_row=W.QHBoxLayout();panel_row.setContentsMargins(48,4,0,8);panel_row.addWidget(self.local_looks_panel)
        layout.addLayout(panel_row)
        def refresh_looks():
            on=self.local_looks.isChecked()
            self.local_looks_panel.setVisible(on);self.local_looks_panel.setEnabled(on)
            self.local_default_looks.setVisible(on and self.local_presets.isChecked())
            self.local_custom_looks_panel.setVisible(on and self.local_custom_looks.isChecked())
        def custom_changed(checked):
            self.local_ssh.setEnabled(checked)
            if not checked:self.local_ssh.setChecked(False)
            refresh_looks()
        self.local_looks.toggled.connect(custom_changed)
        self.local_look_choices.idToggled.connect(lambda _index,_checked:refresh_looks())
        refresh_looks()
        for item in (self.local_voice,self.local_fl23,self.local_wb,self.local_sound):layout.addWidget(item)
        sound_layout=layout
        self.local_sound_panel=W.QFrame();self.local_sound_panel.setProperty('subpanel',True)
        sounds=W.QVBoxLayout(self.local_sound_panel);sounds.setContentsMargins(16,12,16,14);sounds.setSpacing(10)
        sounds.setSizeConstraint(W.QLayout.SetMinimumSize)
        choices=W.QHBoxLayout();choices.setSpacing(22)
        self.local_default_sound=i18n.bind(W.QRadioButton(),'firmware.default_sound')
        self.local_custom_sound=i18n.bind(W.QRadioButton(),'firmware.custom_sound')
        self.local_sound_choices=W.QButtonGroup(self.local_sound_panel)
        for index,button in enumerate((self.local_default_sound,self.local_custom_sound)):
            self.local_sound_choices.addButton(button,index);choices.addWidget(button)
        self.local_default_sound.setChecked(True);choices.addStretch();sounds.addLayout(choices)
        self.firmware_default_sound=self.label('firmware.default_sound_note')
        self.firmware_default_sound.setProperty('note',True);sounds.addWidget(self.firmware_default_sound)
        self.firmware_sound_panel=W.QWidget();sound_form=W.QFormLayout(self.firmware_sound_panel)
        sound_form.setContentsMargins(0,0,0,0);sound_form.setHorizontalSpacing(18);sound_form.setVerticalSpacing(10)
        sound_form.setFieldGrowthPolicy(W.QFormLayout.AllNonFixedFieldsGrow)
        sound_form.setSizeConstraint(W.QLayout.SetMinimumSize)
        self.field(sound_form,'firmware_sound_source','firmware.sound_file',kind='file',
            filter='Audio / video (*.wav *.mp3 *.mp4 *.m4a *.flac *.ogg);;All files (*)')
        sound_form.itemAt(0,W.QFormLayout.FieldRole).layout().setSpacing(10)
        self.firmware_sound_start=W.QDoubleSpinBox();self.firmware_sound_start.setRange(0,86400)
        self.firmware_sound_start.setDecimals(3)
        self.firmware_sound_duration=W.QDoubleSpinBox();self.firmware_sound_duration.setRange(.01,2)
        self.firmware_sound_duration.setDecimals(3);self.firmware_sound_duration.setValue(.08)
        timing=W.QHBoxLayout();timing.setSpacing(10);timing.addWidget(self.label('firmware.start'))
        timing.addWidget(self.firmware_sound_start);timing.addSpacing(14);timing.addWidget(self.label('firmware.length'))
        timing.addWidget(self.firmware_sound_duration);timing.addStretch()
        sound_form.addRow(self.label('firmware.clip'),timing)
        targets=W.QHBoxLayout();targets.setSpacing(24)
        self.firmware_sound_electronic=i18n.bind(W.QCheckBox(),'firmware.electronic');self.firmware_sound_electronic.setChecked(True)
        self.firmware_sound_mechanical=i18n.bind(W.QCheckBox(),'firmware.mechanical')
        targets.addWidget(self.firmware_sound_electronic);targets.addWidget(self.firmware_sound_mechanical);targets.addStretch()
        sound_form.addRow(self.label('firmware.targets'),targets)
        sound_note=self.label('firmware.sound_note');sound_note.setWordWrap(True)
        sound_form.addRow(sound_note)
        sounds.addWidget(self.firmware_sound_panel)
        panel_row=W.QHBoxLayout();panel_row.setContentsMargins(48,4,0,8);panel_row.addWidget(self.local_sound_panel)
        sound_layout.addLayout(panel_row)
        def refresh_sound():
            enabled=self.local_sound.isChecked()
            self.local_sound_panel.setVisible(enabled)
            self.firmware_default_sound.setVisible(enabled and self.local_default_sound.isChecked())
            self.firmware_sound_panel.setVisible(enabled and self.local_custom_sound.isChecked())
        self.local_sound.toggled.connect(refresh_sound)
        self.local_sound_choices.idToggled.connect(lambda _index,_checked:refresh_sound());refresh_sound()
        for item in (self.local_vertical,self.local_ssh):sound_layout.addWidget(item)
        layout=page_layout
        self.firmware_config_notice=self.label(lambda:i18n.t('firmware.config_notice',preflash=i18n.t('preflash.settings')))
        self.firmware_config_notice.setWordWrap(True);layout.addWidget(self.firmware_config_notice)
        layout.addSpacing(6)
        self.button(layout,'firmware.build','firmware_build',self.firmware_args,primary=True)
        layout.addStretch()

    def trust_page(self):
        layout=self.page('page.trust.title','page.trust.detail')
        note=self.label('trust.note')
        note.setWordWrap(True);layout.addWidget(note)
        self.trust_install_button=self.button(layout,'trust.install','firmware_trust_install',
            lambda:dict(workspace=self.work('trust-install')),primary=True)
        self.trust_restore_button=self.trust_restore_control(layout)
        self.config_group=i18n.bind(W.QGroupBox(),'trust.config_box','setTitle');config=W.QVBoxLayout(self.config_group)
        self.config_fl23=i18n.bind(W.QCheckBox(),'trust.fl23')
        self.config_vertical=i18n.bind(W.QCheckBox(),'trust.vertical')
        self.config_voice=i18n.bind(W.QCheckBox(),'trust.voice')
        for widget in (self.config_fl23,self.config_vertical,self.config_voice):
            widget.setChecked(True);config.addWidget(widget)
            widget.toggled.connect(self.refresh_trust_controls)
        self.config_voice.setEnabled(False)
        for local,config_box in ((self.local_fl23,self.config_fl23),(self.local_vertical,self.config_vertical)):
            local.toggled.connect(config_box.setChecked)
            config_box.toggled.connect(local.setChecked)
        config_note=self.label(lambda:i18n.t('trust.config_note',version=VERSION,preflash=i18n.t('preflash.settings')))
        config_note.setWordWrap(True);config.addWidget(config_note)
        self.config_install_button=self.button(config,'trust.config_install','firmware_settings_install',
            self.feature_settings_args,primary=True)
        layout.addWidget(self.config_group)
        self.trust_state=W.QLabel();self.trust_state.setWordWrap(True);layout.addWidget(self.trust_state)
        self.refresh_trust_controls();layout.addStretch()

    def trust_verify_source(self):
        return self.settings.get('trust_latest_work')or self.settings.get('trust_install_work','')

    def trust_restore_control(self,layout):
        button=i18n.bind(W.QPushButton(),'trust.restore')
        button.clicked.connect(self.restore_trust)
        layout.addWidget(button);self.buttons.append(button)
        return button

    def restore_trust(self):
        if self.process is not None:return
        from .trustinstall import STATE
        source=self.settings.get('trust_install_work','')
        if not source or not (Path(source)/STATE).is_file():
            path,_=W.QFileDialog.getOpenFileName(self,i18n.t('trust.restore_pick'),source,
                i18n.t('trust.restore_filter',pattern=STATE))
            if not path:return
            source=str(Path(path).parent)
        self.launch('firmware_trust_restore',dict(workspace=self.work('trust-restore'),source_workspace=source))

    def remember_trust_install(self,result):
        from .trustinstall import STATE
        previous=self.settings.get('trust_install_work','')
        try:
            state=json.loads((Path(previous)/STATE).read_text(encoding='utf-8')) if previous else {}
        except (OSError,ValueError):state={}
        if not state.get('backup_verified') or state.get('identity')!=result.get('identity'):
            self.settings['trust_install_work']=result['workspace']

    def feature_settings_args(self):
        return dict(workspace=self.work('preflash-settings'),fl23=self.config_fl23.isChecked(),
            vertical=self.config_vertical.isChecked(),voice_cleanup=self.config_voice.isChecked())

    def refresh_trust_controls(self):
        original=self.settings.get('trust_install_work','');origin=Path(original)
        try:
            from .trustinstall import STATE
            state=json.loads((origin/STATE).read_text(encoding='utf-8')) if original else {}
            restorable=state.get('mode')=='trust_install' and state.get('backup_verified',False)
            latest=json.loads((Path(self.trust_verify_source())/STATE).read_text(encoding='utf-8')) if self.trust_verify_source() else {}
        except (OSError,ValueError):state={};latest={};restorable=False
        idle=self.process is None
        self.config_install_button.setEnabled(idle and any(widget.isChecked() for widget in
            (self.config_fl23,self.config_vertical,self.config_voice)))
        restored=latest.get('mode')=='trust_restore' and latest.get('phase')in ('AWAITING_RELOAD','LOADED')
        phase=latest.get('phase',state.get('phase'))
        unknown=latest.get('write_attempted',state.get('write_attempted',False)) and phase not in ('AWAITING_RELOAD','LOADED')
        self.trust_install_button.setEnabled(idle and not unknown)
        self.trust_restore_button.setEnabled(idle)
        if hasattr(self,'advanced_trust_restore_button'):self.advanced_trust_restore_button.setEnabled(idle)
        self.trust_state.setText(i18n.t('trust.state_unknown') if unknown else
            i18n.t('trust.state_restored') if restored else
            i18n.t('trust.state_restorable') if restorable else '')
        if hasattr(self,'install_guide'):self.install_guide.refresh()


    def ssh_update_args(self,**values):
        baseline=self.settings.get('ssh_update_baseline','')
        public=Path(baseline).parent/'ssh/host-public.json' if baseline else None
        args=dict(self.common(),workspace=self.work('ssh-update'),
                    host_public=str(public) if public and public.is_file() else None,bind_ip=self.text('ssh_update_ip'),
                    client_private=None,previous_look_update=self.settings.get('look_ssh_work'))
        args.update(values)
        return args


    def connection_settings_controls(self,layout):
        form=self.box(layout,'settings.ssh_box')
        self.field(form,'ssh_update_ip','settings.ssh_ip')
        form.addRow(self.label('settings.login'),self.label('settings.login_value',user='root',password='A7C2Tools',port=2222))
        self.button(layout,'settings.ssh_test','ssh_connect',self.ssh_update_args,primary=True)
        note=self.label('settings.ssh_note')
        note.setWordWrap(True);layout.addWidget(note)
        usb=self.box(layout,'settings.usb_box')
        usb.addRow(self.label('settings.usb_note'))
        row=W.QHBoxLayout();usb.addRow(row)
        self.button(row,'connection.scan','driver_scan')
        driver=i18n.bind(W.QPushButton(),'settings.usb_tools_mac' if sys.platform=='darwin' else 'settings.usb_tools')
        driver.clicked.connect(lambda:self.select_page('drivers'));row.addWidget(driver);self.buttons.append(driver)

    def transport_controls(self,layout,key):
        row=W.QHBoxLayout();row.addWidget(self.label('transport.label'))
        choice=TransportChoice(key)
        row.addWidget(choice);row.addStretch()
        settings=i18n.bind(W.QPushButton(),'transport.settings');settings.clicked.connect(lambda:self.select_page('advanced'))
        row.addWidget(settings);self.buttons.append(settings);layout.addLayout(row)
        return choice


    def look_page(self):
        from .lookeditor import LookEditor
        layout=self.page('page.looks.title','page.looks.detail')
        self.look_transport=self.transport_controls(layout,'look')
        self.look_pending=W.QLabel();self.look_pending.setWordWrap(True);self.look_pending.setProperty('callout',True);layout.addWidget(self.look_pending)
        self.look_editor=LookEditor();layout.addWidget(self.look_editor)
        self.look_button=W.QPushButton(i18n.t('looks.add_first'));self.look_button.setProperty('primary',True)
        self.look_button.setObjectName('action_direct_looks_import');self.look_button.clicked.connect(self.launch_look_changes)
        layout.addWidget(self.look_button);self.buttons.append(self.look_button)
        # Two columns so the row fits the minimum window width in every language.
        tools=W.QGridLayout();tools.setHorizontalSpacing(8);tools.setVerticalSpacing(8);layout.addLayout(tools)
        library_title='looks.library_six' if sys.platform=='win32' else 'looks.library_pairs'
        for index,(title,callback) in enumerate([(library_title,self.open_profile_library),('looks.compile',self.compiler_dialog),('looks.plugin',self.plugin_dialog)]):
            button=i18n.bind(W.QPushButton(),title);button.clicked.connect(callback)
            tools.addWidget(button,index//2,index%2,QtCore.Qt.AlignLeft);self.buttons.append(button)
        tools.setColumnStretch(2,1)
        formats=i18n.bind(W.QPushButton(),'looks.formats')
        formats.clicked.connect(self.show_look_format_guide);layout.addWidget(formats);self.buttons.append(formats)
        layout.addWidget(self.label('looks.files_note'))
        self.look_help=W.QLabel();self.look_help.setWordWrap(True);layout.addWidget(self.look_help)
        self.look_verify_button=self.button(layout,'looks.ssh_verify','ssh_verify_update',
                    lambda:dict(self.ssh_update_args(),workspace=self.settings.get('look_ssh_work','')))
        layout.addStretch()
        self._look_displayed_pending=None;self._look_refreshing=False
        self.look_editor.changed.connect(self.refresh_look_controls)
        self.look_transport.changed.connect(self.refresh_look_controls)
        self.refresh_look_controls()

    def open_profile_library(self):
        from .profilelibrary import location
        folder=location()
        if not (folder/'catalog.json').is_file():
            W.QMessageBox.warning(self,i18n.t('looks.library_missing_title'),i18n.t('looks.library_missing',path=str(folder)));return
        if not QtGui.QDesktopServices.openUrl(QtCore.QUrl.fromLocalFile(str(folder))):
            W.QMessageBox.warning(self,i18n.t('looks.library_open_failed_title'),i18n.t('looks.library_open_failed',path=str(folder)))

    def look_pending_state(self):
        prior=self.settings.get('look_direct_work')
        if not prior:return None
        try:
            job=self.settings.get('look_job_dir')
            if job and Path(job,'status.private.json').is_file():
                status=json.loads(Path(job,'status.private.json').read_text(encoding='utf-8'))
                request=json.loads(Path(job,'request.private.json').read_text(encoding='utf-8'))
                matches=prior in (request.get('arguments',{}).get('workspace'),status.get('result',{}).get('workspace'))
                if matches and status.get('phase')=='SUCCEEDED':
                    prior=status['result']['workspace']
                elif matches and status.get('phase') in ('RUNNING','QUEUED') and self.process is None:
                    return prior,dict(phase='BACKGROUND_UNCONFIRMED',error=i18n.t('looks.background_unconfirmed'))
            if Path(prior,'command.private.json').is_file():return None
            if not Path(prior,'direct.private.json').is_file():
                prior=self.settings.get('look_resume_source')
                if not prior or not Path(prior,'direct.private.json').is_file():return None
            state=json.loads(Path(prior,'direct.private.json').read_text(encoding='utf-8'))
            nested=Path(prior,'program-install/direct.private.json')
            if state.get('phase')=='RESOURCE_RELOAD_VERIFIED' and nested.is_file():
                prior=str(nested.parent);state=json.loads(nested.read_text(encoding='utf-8'))
        except (ValueError,OSError,KeyError) as exc:return str(prior),dict(phase='UNREADABLE',error=str(exc))
        return None if state.get('phase') in ('AWAITING_RELOAD','LOADED','COMPLETE') else (prior,state)

    def refresh_look_controls(self):
        if self._look_refreshing:return
        self._look_refreshing=True
        try:
            pending=self.look_pending_state();busy=self.process is not None
            self.look_transport.setEnabled(not busy and not pending)
            if pending:self.look_transport.select('usb')
            ssh=self.look_transport.value()=='ssh'
            self.look_verify_button.setVisible(ssh)
            self.look_help.setText(i18n.t('looks.help_ssh' if ssh else 'looks.help_usb'))
            if not pending and self.look_transport.value()=='ssh':
                rows=self.look_editor.values();busy=self.process is not None
                self.look_pending.hide();self.look_editor.setEnabled(not busy)
                self.look_button.setText(i18n.t('looks.apply_ssh',count=len(rows)) if rows else i18n.t('looks.add_first'))
                self.look_button.setEnabled(bool(rows) and not self.look_editor.errors() and not busy)
                return
            if pending:
                prior,state=pending;phase=state.get('phase')
                token=(prior,phase)
                if self._look_displayed_pending!=token:
                    options=state.get('bundle_options',{});by_slot={r['slot']:r for r in options.get('looks',[])}
                    operations=options.get('slot_operations') or [dict(r,action='write') for r in by_slot.values()]+[dict(slot=n,action='restore') for n in options.get('reset_slots',[])]
                    if not operations and state.get('mode')=='slot_default':operations=[dict(slot=state['slot'],action='restore')]
                    if not operations and state.get('mode')=='look_import':operations=[dict(slot=state['slot'],action='write',path=str(Path(prior)/'reference.a7look'),name=state.get('name') or '')]
                    operations=[dict(r,**{k:v for k,v in by_slot.get(r['slot'],{}).items() if k!='slot'}) if r.get('action')=='write' else r for r in operations]
                    self.look_editor.set_operations(operations);self._look_displayed_pending=token
                self.look_editor.setEnabled(False);self.look_button.setEnabled(not busy)
                if phase in ('AWAITING_RESOURCE_RELOAD','RESOURCE_RELOAD_VERIFIED') or (phase=='NEEDS_REVIEW' and state.get('forward_name_build',{}).get('stream_install') and 'readonly=-16' in state.get('error','')):
                    text=i18n.t('looks.pending_resume')
                    self.look_button.setText(i18n.t('looks.resume'))
                else:
                    from .lookbatch import read_only_failure
                    if read_only_failure(state):
                        text=i18n.t('looks.pending_retry')
                        self.look_editor.setEnabled(not busy)
                        self.look_button.setText(i18n.t('looks.retry'))
                        self.look_button.setEnabled(not busy and bool(self.look_editor.values()) and not self.look_editor.errors())
                    else:
                        text=i18n.t('looks.pending_unknown')
                        self.look_button.setText(i18n.t('looks.view_record'))
                self.look_pending.setText(text);self.look_pending.show()
            else:
                if self._look_displayed_pending is not None:
                    self._look_displayed_pending=None;self.look_editor.set_operations([])
                self.look_pending.hide();self.look_editor.setEnabled(not busy)
                rows=self.look_editor.values()
                self.look_button.setText(i18n.t('looks.apply_usb',count=len(rows)) if rows else i18n.t('looks.add_first'))
                self.look_button.setEnabled(bool(rows) and not self.look_editor.errors() and not busy)
        finally:self._look_refreshing=False

    def look_batch_args(self):
        return self.direct_args('look',operations=self.look_editor.values())

    def launch_look_changes(self):
        if not self.look_pending_state() and self.look_transport.value()=='ssh':
            self.launch('ssh_save_looks',dict(self.ssh_update_args(),workspace=self.work('ssh-look'),operations=self.look_editor.values()))
            return
        pending=self.look_pending_state()
        if pending:
            prior,state=pending;phase=state.get('phase')
            if phase in ('AWAITING_RESOURCE_RELOAD','RESOURCE_RELOAD_VERIFIED') or (phase=='NEEDS_REVIEW' and state.get('forward_name_build',{}).get('stream_install') and 'readonly=-16' in state.get('error','')):
                self.launch('direct_resume_looks',dict(self.common(),workspace=self.work('look'),failed_workspace=prior));return
            from .lookbatch import read_only_failure
            if read_only_failure(state):
                self.launch('direct_looks_import',self.look_batch_args());return
            W.QMessageBox.warning(self,i18n.t('looks.unfinished_title'),i18n.t('looks.unfinished',error=state.get('error',i18n.t('looks.unfinished_default')),path=prior))
            QtGui.QDesktopServices.openUrl(QtCore.QUrl.fromLocalFile(prior));return
        self.launch('direct_looks_import',self.look_batch_args())


    def sound_page(self):
        layout = self.page('page.sound.title', 'page.sound.detail')
        self.sound_transport=self.transport_controls(layout,'sound')
        outer=layout;columns=W.QHBoxLayout();columns.setSpacing(14);outer.addLayout(columns)
        prepare=self.card(columns,'sound.prepare',stretch=1);apply=self.card(columns,'sound.apply',stretch=1)
        for column in (prepare,apply):column.setProperty('fill',True);column.setSpacing(12)
        layout=prepare
        args = lambda: dict(self.common(), workspace=self.text('sound_work'), backup=self.text('sound_backup'))
        media = W.QFormLayout();media.setHorizontalSpacing(14);media.setVerticalSpacing(10)
        media.setFieldGrowthPolicy(W.QFormLayout.AllNonFixedFieldsGrow);layout.addLayout(media)
        media.setRowWrapPolicy(W.QFormLayout.WrapLongRows)  # Two cards share the width; wrap rather than overflow.
        self.field(media, 'sound_source', 'firmware.sound_file', kind='file', filter='Audio / video (*.wav *.mp3 *.mp4 *.m4a *.flac *.ogg);;All files (*)')
        media.itemAt(0,W.QFormLayout.FieldRole).layout().setSpacing(10)
        self.sound_start = W.QDoubleSpinBox()
        self.sound_start.setRange(0, 86400)
        self.sound_start.setDecimals(3)
        self.sound_duration = W.QDoubleSpinBox()
        self.sound_duration.setRange(.01, 2)
        self.sound_duration.setDecimals(3)
        self.sound_duration.setValue(.08)
        timing=W.QHBoxLayout();timing.setSpacing(10);timing.addWidget(self.label('firmware.start'));timing.addWidget(self.sound_start)
        timing.addSpacing(14);timing.addWidget(self.label('firmware.length'));timing.addWidget(self.sound_duration)
        media.addRow(self.label('firmware.clip'),timing)
        row = W.QHBoxLayout();row.setSpacing(12)
        layout.addLayout(row)
        self.button(row, 'sound.import', 'sound_import', lambda: dict(args(), source=self.text('sound_source'),
            start=self.sound_start.value(), duration=self.sound_duration.value(), peak=.4))
        volume = W.QHBoxLayout();volume.setSpacing(12)
        layout.addLayout(volume)
        self.button(volume, 'sound.volume_down', 'sound_volume', lambda: dict(args(), decibels=-3))
        self.button(volume, 'sound.volume_up', 'sound_volume', lambda: dict(args(), decibels=3))
        self.button(layout, 'sound.volume_reset', 'sound_volume', lambda: dict(args(), reset=True))
        preview=W.QHBoxLayout();preview.setSpacing(12);layout.addLayout(preview)
        play=i18n.bind(W.QPushButton(),'sound.play');play.clicked.connect(self.preview_sound)
        preview.addWidget(play);self.buttons.append(play)
        stop=i18n.bind(W.QPushButton(),'sound.stop');stop.clicked.connect(self.stop_sound_preview)
        preview.addWidget(stop);self.buttons.append(stop)
        self.sound_preview_status=self.label('sound.preview_idle')
        self.sound_preview_status.setWordWrap(True);layout.addWidget(self.sound_preview_status)
        prepare.addStretch();layout=apply
        targets=W.QVBoxLayout();targets.setSpacing(8)
        self.sound_electronic=i18n.bind(W.QCheckBox(),'sound.target_electronic');self.sound_electronic.setChecked(True)
        self.sound_mechanical=i18n.bind(W.QCheckBox(),'sound.target_mechanical')
        targets.addWidget(self.sound_electronic);targets.addWidget(self.sound_mechanical);layout.addLayout(targets)
        save=i18n.bind(W.QPushButton(),'sound.save');save.setObjectName('saveSelectedSound');save.setProperty('primary',True)
        save.clicked.connect(self.save_sound);layout.addWidget(save);self.buttons.append(save)
        hint=self.label('sound.save_hint')
        hint.setWordWrap(True);layout.addWidget(hint)
        layout.addSpacing(6)
        heading=self.label('sound.switches');heading.setProperty('section',True);layout.addWidget(heading)
        switches=W.QFormLayout();switches.setHorizontalSpacing(14);switches.setVerticalSpacing(8)
        switches.setFieldGrowthPolicy(W.QFormLayout.AllNonFixedFieldsGrow);layout.addLayout(switches)
        for selection in ('electronic','mechanical'):
            row=W.QHBoxLayout();row.setSpacing(12)
            for enabled in (True,False):
                state='on' if enabled else 'off'
                button=i18n.bind(W.QPushButton(),'sound.'+state)
                button.setObjectName('switch_'+selection+'_'+state)
                i18n.bind(button,'sound.tip_%s_%s'%(state,selection),'setToolTip')
                button.clicked.connect(lambda checked=False,selection=selection,enabled=enabled:self.switch_sound(selection,enabled))
                row.addWidget(button);self.buttons.append(button)
            switches.addRow(self.label('sound.switch_%s'%selection),row)
        note=self.label('sound.mechanical_note')
        note.setWordWrap(True);layout.addWidget(note)
        apply.addStretch();layout=outer
        optional=self.advanced(layout,'sound.usb_tools')
        optional.parentWidget().setObjectName('soundUsbTools')
        # Keep existing workspace paths internally; no manual record controls.
        for key,default in (('sound_work',data_root()/'sound'),('sound_backup',data_root()/'sound-backup')):
            field=W.QLineEdit(str(self.settings.get(key,default)),self)
            field.setObjectName(key);field.hide();self.fields[key]=field
        self.button(optional,'sound.audition','sound_audition',args)
        self.button(optional, 'sound.restore', 'sound_restore_sound', args)
        layout.addStretch()

    def sound_selection(self):
        electronic,mechanical=self.sound_electronic.isChecked(),self.sound_mechanical.isChecked()
        if not (electronic or mechanical):raise ValueError(i18n.t('sound.need_target'))
        return 'both' if electronic and mechanical else 'electronic' if electronic else 'mechanical'

    def save_sound(self):
        try:selection=self.sound_selection()
        except ValueError as exc:
            W.QMessageBox.information(self,i18n.t('sound.need_target_title'),str(exc));return
        if self.sound_transport.value()=='ssh':
            self.launch('ssh_sound_custom',dict(self.ssh_update_args(),workspace=self.work('ssh-sound'),
                sound_workspace=self.text('sound_work'),selection=selection))
        else:
            self.launch('sound_install',dict(self.common(),workspace=self.text('sound_work'),
                backup=self.text('sound_backup'),sound_target=selection))

    def switch_sound(self,selection,enabled):
        if self.sound_transport.value()=='ssh':
            self.launch('ssh_sound_switch',dict(self.ssh_update_args(),workspace=self.work('ssh-sound'),selection=selection,enabled=enabled))
        else:
            action=('sound_mechanical_' if selection=='mechanical' else 'sound_')+('on' if enabled else 'off')
            self.launch(action,dict(self.common(),workspace=self.text('sound_work')))


    def stop_sound_preview(self):
        if hasattr(self,'sound_player'):self.sound_player.stop()

    def preview_sound(self):
        from .actions.sound import converted_file
        try:path=converted_file(self.text('sound_work'),'preview.private.wav')
        except (ValueError,OSError,KeyError) as exc:
            W.QMessageBox.information(self,i18n.t('sound.prepare_first'),str(exc));return
        from PySide6.QtMultimedia import QAudioOutput,QMediaPlayer
        if not hasattr(self,'sound_player'):
            self.sound_player=QMediaPlayer(self);self.sound_output=QAudioOutput(self)
            self.sound_output.setVolume(1);self.sound_player.setAudioOutput(self.sound_output)
            self.sound_player.errorOccurred.connect(lambda *args:i18n.bind(self.sound_preview_status,'sound.preview_failed',error=self.sound_player.errorString()))
        self.sound_player.stop();self.sound_player.setSource(QtCore.QUrl.fromLocalFile(str(path)))
        self.sound_player.play();i18n.bind(self.sound_preview_status,'sound.preview_playing')


    def show_zadig_guide(self):
        from .zadigguide import TITLE, TEXT, URL
        dialog = W.QDialog(self); dialog.setWindowTitle(TITLE); dialog.resize(820, 680)
        layout = W.QVBoxLayout(dialog)
        content = W.QTextBrowser(); content.setPlainText(TEXT); layout.addWidget(content)
        row = W.QHBoxLayout(); layout.addLayout(row)
        download = W.QPushButton('打开 Zadig 下载页'); download.setProperty('primary', True)
        download.clicked.connect(lambda: QtGui.QDesktopServices.openUrl(QtCore.QUrl(URL)))
        close = W.QPushButton('关闭'); close.clicked.connect(dialog.accept)
        row.addWidget(download); row.addWidget(close)
        dialog.exec()

    def show_look_format_guide(self):
        dialog=W.QDialog(self);dialog.setWindowTitle(i18n.t('lookguide.title'));dialog.resize(800,650)
        layout=W.QVBoxLayout(dialog)
        content=W.QTextBrowser();content.setPlainText(i18n.t('lookguide.text'));layout.addWidget(content)
        close=W.QPushButton(i18n.t('common.close'));close.clicked.connect(dialog.accept);layout.addWidget(close)
        dialog.exec()

    def compiler_dialog(self):
        dialog = W.QDialog(self)
        dialog.setWindowTitle(i18n.t('compile.title'))
        dialog.resize(820, 760)
        layout = W.QVBoxLayout(dialog)
        hint = self.label('compile.hint')
        hint.setWordWrap(True)
        layout.addWidget(hint)
        help_button=i18n.bind(W.QPushButton(),'compile.help')
        help_button.clicked.connect(self.show_look_format_guide);layout.addWidget(help_button)
        form = self.box(layout, 'compile.box')
        self.field(form, 'compile_source', 'DCP / CUBE', kind='file', filter='Reference (*.dcp *.cube)')
        self.field(form, 'compile_name', 'compile.name')
        from looktool import lutspaces
        spaces=lutspaces.options()
        input_space=W.QComboBox();output_space=W.QComboBox()
        for row in spaces['inputs']:input_space.addItem(row['label'],row['key'])
        input_space.addItem(i18n.t('compile.custom_bridge'),'custom')
        for row in spaces['outputs']:output_space.addItem(row['label'],row['key'])
        form.addRow(self.label('compile.input_space'),input_space);form.addRow(self.label('compile.output_space'),output_space)
        self.field(form,'compile_input_bridge','compile.bridge',kind='file',filter='CUBE (*.cube)')
        self.fields['compile_input_bridge'].setEnabled(False)
        input_space.currentIndexChanged.connect(lambda *_:self.fields['compile_input_bridge'].setEnabled(input_space.currentData()=='custom'))
        identify=i18n.bind(W.QPushButton(),'compile.identify')
        def suggest_space():
            try:
                suggestion=lutspaces.suggest(Path(self.text('compile_source')))
                index=input_space.findData(suggestion['input_space'])
                if index>=0:input_space.setCurrentIndex(index)
                index=output_space.findData(suggestion['output_space'])
                if index>=0:output_space.setCurrentIndex(index)
            except (OSError,ValueError)as error:W.QMessageBox.information(dialog,i18n.t('compile.no_suggestion'),str(error))
        identify.clicked.connect(suggest_space);form.addRow('',identify)
        self.field(form, 'compile_icon', 'compile.icon')
        self.fields['compile_icon'].setMaxLength(4)
        self.fields['compile_icon'].setPlaceholderText(i18n.t('compile.icon_placeholder'))
        include_icon=i18n.bind(W.QCheckBox(),'compile.include_icon')
        include_icon.setChecked(True);form.addRow('',include_icon)
        include_icon.toggled.connect(self.fields['compile_icon'].setEnabled)
        compatibility=self.label('compile.compatibility')
        compatibility.setWordWrap(True);form.addRow('',compatibility)
        from looktool.looklabels import lookup
        preview=W.QLabel();preview.setMinimumHeight(82);preview.setAlignment(QtCore.Qt.AlignCenter)
        form.addRow(self.label('compile.icon_preview'),preview)
        def update_icon_preview(*_):
            if not include_icon.isChecked():preview.clear();preview.setText(i18n.t('compile.no_icon'));return
            text=self.text('compile_icon')
            if not text:preview.clear();preview.setText(i18n.t('compile.icon_hint'));return
            from looktool import iconfile
            try:pixels=iconfile.mask(iconfile.from_text(text))
            except (ValueError,OSError) as error:preview.clear();preview.setText(str(error));return
            image=QtGui.QImage(pixels,26,19,26,QtGui.QImage.Format_Grayscale8).copy()
            preview.setPixmap(QtGui.QPixmap.fromImage(image).scaled(104,76,QtCore.Qt.KeepAspectRatio,QtCore.Qt.FastTransformation))
        include_icon.toggled.connect(update_icon_preview)
        self.fields['compile_icon'].textChanged.connect(update_icon_preview)
        last_auto=dict(name='',icon='')
        def suggest_icon(*_):
            row=lookup(self.text('compile_name'));text=row['icon_text'] if row else 'LUT'
            if self.text('compile_icon') in ('',last_auto['icon']):self.fields['compile_icon'].setText(text)
            last_auto['icon']=text
        def suggest_name(*_):
            row=lookup(self.text('compile_source'))
            if row and self.text('compile_name') in ('',last_auto['name']):self.fields['compile_name'].setText(row['name'])
            last_auto['name']=row['name'] if row else ''
            suggest_icon()
        self.fields['compile_source'].textChanged.connect(suggest_name)
        self.fields['compile_name'].textChanged.connect(suggest_icon)
        suggest_name()
        update_icon_preview()
        self.field(form, 'compile_output', 'compile.output', kind='save', filter='A7Look (*.a7look)')
        self.field(form, 'compile_hybrid_response', 'compile.response', kind='file', filter='Response (*.json)',
                   value=str(ROOT / 'src/looks/looktool/r5fit/data/response.json'))
        run = i18n.bind(W.QPushButton(),'compile.run')
        run.clicked.connect(lambda: (dialog.accept(), self.launch('compile_look', {
            'source': self.text('compile_source'), 'name': self.text('compile_name'),
            'output': self.text('compile_output'), 'model': self.text('compile_hybrid_response'),
            'include_menu_icon':include_icon.isChecked(),'menu_icon_text':self.text('compile_icon'),
            'input_space': input_space.currentData(),'output_space':output_space.currentData(),
            'bridge':self.text('compile_input_bridge')if input_space.currentData()=='custom'else None, 'passes': 12})))
        layout.addWidget(run)
        dialog.exec()

    def plugin_dialog(self):
        self.launch('plugin_install', {})


    def launch(self, action, arguments):
        if self.process is not None:
            return
        if action in ('firmware_build','firmware_factory_build'):
            source=str(arguments.get('sony_firmware')or'').strip()
            if not source or not Path(source).is_file():
                W.QMessageBox.information(self,i18n.t('dialog.need_source_title'),i18n.t('dialog.need_source',file='BODYDATA.DAT'))
                return False
            arguments=dict(arguments,sony_firmware=source)
        if action=='firmware_build' and not (hasattr(self,'install_guide')and self.install_guide.pending=='firmware_build'):
            W.QMessageBox.information(self,i18n.t('dialog.build_title'),
                i18n.t('dialog.build',preflash=i18n.t('preflash.settings')))
        if action=='firmware_trust_prepare':
            from .firmwaretrust import validate
            try:validate(arguments)
            except (ValueError,OSError) as exc:
                W.QMessageBox.information(self,i18n.t('dialog.check_prepare_source'),str(exc));return
        if action in ('firmware_trust_install','firmware_trust_verify','firmware_trust_restore'):
            from .trustinstall import validate_request
            try:validate_request(action,arguments)
            except (ValueError,OSError,KeyError) as exc:
                W.QMessageBox.information(self,i18n.t('dialog.check_install_record'),str(exc));return
        if action=='ssh_verify_update' and not any(Path(arguments.get('workspace',''),n).is_file()for n in ('update.private.json','command.private.json')):
            W.QMessageBox.information(self,i18n.t('dialog.no_update_title'),i18n.t('dialog.no_update'));return
        if action=='ssh_sound_custom':
            try:
                from .actions.sound import converted_file
                converted_file(arguments['sound_workspace'])
            except (ValueError,OSError,KeyError) as exc:
                W.QMessageBox.information(self,i18n.t('sound.prepare_first'),str(exc));return
        if action == 'sound_audition':
            from .actions.sound import has_conversion
            try:
                ready = has_conversion(arguments['workspace'])
            except (ValueError, OSError, KeyError) as exc:
                W.QMessageBox.warning(self, i18n.t('sound.workspace_check'), str(exc));return
            if not ready:
                W.QMessageBox.information(self, i18n.t('sound.convert_first_title'), i18n.t('sound.convert_first'));return
        if action == 'driver_uninstall':
            answer = W.QMessageBox.question(self, i18n.t('dialog.uninstall_title'),
                i18n.t('dialog.uninstall',normal=USB_NORMAL,service=USB_SERVICE.split(':')[1]),
                W.QMessageBox.Yes | W.QMessageBox.Cancel, W.QMessageBox.Cancel)
            if answer != W.QMessageBox.Yes:
                return
        writing = action in jobs.POWER_ACTIONS
        if writing:
            answer = W.QMessageBox.question(self, i18n.t('confirm.title'), self.write_confirmation(action, arguments),
                W.QMessageBox.Yes | W.QMessageBox.Cancel, W.QMessageBox.Cancel)
            if answer != W.QMessageBox.Yes:
                return
            arguments = dict(arguments, power_confirmed=True)
            arguments.pop('battery', None)
        if action=='ssh_save_looks':self.settings['look_ssh_work']=arguments['workspace']
        if action=='ssh_restore_version':self.settings['factory_version_work']=arguments['workspace']
        if action=='usb_restore_version':self.settings['factory_usb_version_work']=arguments['workspace']
        if action=='firmware_trust_install':
            if not self.settings.get('trust_install_work'):self.settings['trust_install_work']=arguments['workspace']
        if action in ('firmware_trust_install','firmware_trust_restore'):
            self.settings['trust_latest_work']=arguments['workspace']
        if action in ('sound_import','sound_generate','sound_volume'):self.stop_sound_preview()
        if action=='direct_looks_import':self.settings['look_direct_work']=arguments['workspace']
        for key, field in self.fields.items():
            self.settings[key] = field.text()
        write_json(data_root() / 'desktop.json', self.settings)
        self.current_job = jobs.new_job(action, arguments)
        if action=='direct_looks_import' or (action=='direct_verify' and arguments.get('workspace')==self.settings.get('look_direct_work')):
            self.settings['look_job_dir']=str(self.current_job)
            write_json(data_root()/'desktop.json',self.settings)
        self.log_offset = 0
        self.log.clear()
        self.log_toggle.setChecked(True)
        self.camera_operation = action in jobs.CAMERA_ACTIONS or action == 'driver_install'
        for button in self.buttons:
            button.setEnabled(False)
        self.look_editor.setEnabled(False)
        self.stop.setEnabled(not self.camera_operation)
        self.progress.setRange(0, 0)
        self.status.setText('正在执行：' + action + '。详细日志持续保存。')
        self.process = QtCore.QProcess(self)
        self.process.setProcessChannelMode(QtCore.QProcess.MergedChannels)
        env = QtCore.QProcessEnvironment.systemEnvironment()
        env.insert('PYTHONUTF8', '1')
        env.insert('PYTHONIOENCODING', 'utf-8')
        self.process.setProcessEnvironment(env)
        command = jobs.worker_command(self.current_job / 'request.private.json')
        self.process.readyReadStandardOutput.connect(self.process_output)
        self.process.finished.connect(self.finished)
        self.process.errorOccurred.connect(self.process_error)
        self.process.start(command[0], command[1:])
        if hasattr(self,'install_guide'):self.install_guide.refresh()
        return True

    def process_output(self):
        text = bytes(self.process.readAllStandardOutput()).decode('utf-8', errors='replace')
        if text:
            with (self.current_job / 'process.log').open('a', encoding='utf-8') as stream:
                stream.write(text)
            self.log.appendPlainText(text.rstrip())

    def tail_log(self):
        if not self.current_job:
            return
        path = self.current_job / 'worker.log'
        if path.exists():
            with path.open('rb') as stream:
                stream.seek(self.log_offset)
                text = stream.read()
                self.log_offset = stream.tell()
            if text:
                self.log.appendPlainText(text.decode('utf-8', errors='replace').rstrip())

    def poll_job(self):
        self.tail_log()
        self.refresh_status_dot()
        if self.process is None and (self._look_displayed_pending is not None or self.look_pending_state()):self.refresh_look_controls()
        # The status file also recovers completion if Qt missed its signal.
        if self.process is not None and self.process.state() == QtCore.QProcess.NotRunning:
            self.finished(self.process.exitCode(), self.process.exitStatus())

    def refresh_status_dot(self):
        state=('running' if self.process is not None else 'error' if self.status.text().startswith('操作停止') else
               'success' if self.progress.value()==100 else 'idle')
        if self.status_dot.property('state')!=state:
            self.status_dot.setProperty('state',state)
            self.status_dot.style().unpolish(self.status_dot);self.status_dot.style().polish(self.status_dot)

    def finished(self,code,exit_status):
        if self.process is None:return
        self.tail_log();path=self.current_job/'status.private.json'
        status=json.loads(path.read_text(encoding='utf-8'))if path.exists()else{}
        success=code==0 and status.get('phase')=='SUCCEEDED'
        action=status.get('action');result=status.get('result',{})
        if success and action in ('usb_prepare','connect'):self.settings['connection_verified']=True
        if success and action=='firmware_trust_verify':self.settings['trust_latest_work']=result['workspace']
        if success and action=='firmware_trust_install':self.remember_trust_install(result)
        if success and action in ('direct_looks_import','direct_verify')and result.get('mode')in ('install_all','look_import','slot_default'):
            self.settings['look_direct_work']=result['workspace'];self.settings.pop('look_resume_source',None)
        if success and result.get('next_baseline'):
            self.settings['ssh_update_baseline']=result['next_baseline']
        if success and action in ('firmware_build','firmware_factory_build')and result.get('baseline'):
            self.settings['ssh_update_baseline']=result['baseline']
        for key,field in self.fields.items():self.settings[key]=field.text()
        write_json(data_root()/'desktop.json',self.settings)
        waiting=success and reloadguide.required(action,result)
        sound_notice=reloadguide.sound_notice(action,result)if success else None
        message=result.get('message')or('读写已结束，请按弹窗重开相机。'if waiting else'操作完成。')
        if not success:message='操作停止：'+status.get('error','进程异常退出，退出码 '+str(code))+'。请导出诊断包。'
        if not success and sys.platform=='win32'and self.driver_step_failed(action)and status.get('error_type')!='ServiceExitUnconfirmed':message+=DRIVER_HINT
        if sound_notice:message=sound_notice['status']
        if success and action in ('firmware_build','firmware_factory_build')and result.get('signed'):
            message='固件已生成：'+result['candidate']+'。SD 卡只需要这份 BODYDATA.DAT。'
        self.status.setText(message)
        if success and action in ('sound_import','sound_volume'):
            i18n.bind(self.sound_preview_status,'sound.preview_ready',gain='%+.0f'%result.get('volume_gain_db',0))
        self.progress.setRange(0,100);self.progress.setValue(100 if success else 0)
        for button in self.buttons:button.setEnabled(True)
        self.stop.setEnabled(False);self.process.deleteLater();self.process=None
        self.refresh_status_dot()
        if success and action in ('direct_looks_import','direct_verify')and result.get('mode')in ('install_all','look_import','slot_default')and result.get('phase')in ('COMPLETED','AWAITING_RELOAD','LOADED','COMPLETE'):
            self.look_editor.set_operations([])
        self.refresh_look_controls();self.refresh_factory_controls();self.refresh_trust_controls()
        self.install_guide.finished(status,success);self.install_guide.refresh()
        driver_notice=connectionguide.completion(action,result)if success else None
        if driver_notice:self.status.setText(driver_notice[0]);W.QMessageBox.information(self,*self.driver_completion(action,result))
        elif success and action=='firmware_settings_install':
            self.status.setText('刷前配置已保存；拔 USB 后保持开机，直接手动卡刷。')
            W.QMessageBox.information(self,i18n.t('dialog.settings_saved'),i18n.t('preflash.settings'))
        elif not success and status.get('error_type')=='ServiceExitUnconfirmed':
            W.QMessageBox.warning(self,i18n.t('dialog.service_exit_title'),status.get('error',i18n.t('dialog.keep_log')))
        elif sound_notice:W.QMessageBox.information(self,*self.sound_notice_text(action,result))
        elif action=='usb_stability':
            if success:W.QMessageBox.information(self,i18n.t('dialog.stability_ok_title'),result.get('note',i18n.t('dialog.stability_ok')))
            else:W.QMessageBox.warning(self,i18n.t('dialog.stability_failed_title'),status.get('error',i18n.t('dialog.stability_failed')))
        elif waiting:self.show_reload_guide(mode=action if action and action.startswith('sound_')else result.get('mode'))


    def write_confirmation(self, action, arguments):
        """The question shown before every camera write, in the interface language.

        Identifiers (model, slot numbers, look names, versions, connection
        type and paths) are inserted verbatim.
        """
        t=i18n.t
        target=arguments.get('look')or arguments.get('workspace')or''
        if action=='direct_looks_import':
            target=t('confirm.join').join(t('confirm.slot_restore',slot=r['slot'])if r['action']=='restore'else t('confirm.slot_write',slot=r['slot'],name=r['name'])
                for r in arguments.get('operations',[]))
        scope=t('confirm.scope_settings'if action=='firmware_settings_install'else
                'confirm.scope_trust_install'if action=='firmware_trust_install'else
                'confirm.scope_trust_restore'if action=='firmware_trust_restore'else
                'confirm.scope_version_restore'if action in ('usb_restore_version','ssh_restore_version')else
                'confirm.scope_set_version'if action=='usb_set_version'else
                'confirm.scope_default')
        ssh_write=action in ('ssh_save_looks','ssh_sound_custom','ssh_sound_switch','ssh_apply_update','ssh_restore_version')
        connection='Wi-Fi / SSH' if ssh_write else 'USB'
        if ssh_write:
            target=(t('confirm.target_slots',count=len(arguments['operations'])) if action=='ssh_save_looks' else
                t('confirm.target_ssh_version',source=arguments['source_version']) if action=='ssh_restore_version' else
                t({'electronic':'confirm.sound_electronic','mechanical':'confirm.sound_mechanical','both':'confirm.sound_both'}.get(arguments.get('selection'),'confirm.this_update')))
        if action=='usb_restore_version':target=t('confirm.target_usb_restore')
        if action=='usb_set_version':target=t('confirm.target_usb_version',version=arguments['target_version'])
        firmware_label=(t('confirm.firmware_settings',version=VERSION) if action=='firmware_settings_install' else
            t('confirm.firmware_research') if action in ('usb_restore_version','ssh_restore_version') else t('confirm.firmware_201'))
        return t('confirm.body',scope=scope,target=target,model=MODEL,firmware=firmware_label,connection=connection)

    def reload_text(self, mode=None):
        """Cold-reload instructions for the completion dialog (cf. reloadguide.text, which the log keeps)."""
        t=i18n.t;steps=t('reload.steps')
        if mode=='card_recovery':return t('reload.card_recovery',file='BODYDATA.DAT')
        if mode=='factory_version':return t('reload.factory_version',steps=steps,file='BODYDATA.DAT')
        if mode=='trust_install':return t('reload.trust_install',preflash=t('preflash.settings'))
        if mode=='trust_restore':return t('reload.trust_restore',steps=steps)
        if mode and mode.startswith('sound_'):return t('reload.sound',steps=steps)
        return t('reload.default',steps=steps)

    def sound_notice_text(self, action, result):
        """Title and text of the sound pop-up (cf. reloadguide.sound_notice, which sets the status line)."""
        notice=reloadguide.sound_notice(action,result)
        if notice is None:return None
        key='sound.notice_audition' if action=='sound_audition' else 'sound.notice_convert'
        return i18n.t(key+'_title'),i18n.t(key)

    def driver_completion(self, action, result):
        """Title and text of the driver-step dialog (cf. connectionguide.completion)."""
        notice=connectionguide.completion(action,result)
        if notice is None:return None
        t=i18n.t
        if action=='driver_uninstall':
            return t('driver.uninstalled_title'),result.get('next_step') or t('driver.uninstalled')
        step=(t('driver.step_0e8a',pid=USB_NORMAL.split(':')[1]) if action=='driver_install' and result.get('pid')=='0e8a' else
              t('driver.step_selected') if action=='driver_install' else t('driver.step_both'))
        return t('driver.done_title'),t('driver.done',step=step,first=USB_NORMAL.split(':')[1],second=USB_SERVICE.split(':')[1])

    def process_error(self, error):
        if self.process and error == QtCore.QProcess.FailedToStart:
            self.log.appendPlainText(self.process.errorString())
            self.finished(-1, None)

    def open_job(self):
        QtGui.QDesktopServices.openUrl(QtCore.QUrl.fromLocalFile(str(self.current_job or data_root())))

    def export_logs(self):
        job=self.current_job
        if not job:
            request=W.QFileDialog.getOpenFileName(self,i18n.t('footer.choose_record'),
                str(data_root()/'runs'),i18n.t('footer.record_filter',pattern='request.private.json'))[0]
            if not request:return
            job=Path(request).parent
        path = W.QFileDialog.getSaveFileName(self, i18n.t('footer.export'), 'a7c2-diagnostics.zip', 'ZIP (*.zip)')[0]
        if path:
            try:
                jobs.export_support(job, path)
            except Exception as exc:
                W.QMessageBox.warning(self, i18n.t('footer.export_failed'), str(exc))

    def cancel_offline(self):
        if self.process and not self.camera_operation:
            self.process.terminate()

    def closeEvent(self, event):
        if self.process:
            W.QMessageBox.information(self, i18n.t('dialog.still_running_title'), i18n.t('dialog.still_running'))
            event.ignore()
        else:
            i18n.unsubscribe(self.language_changed)
            event.accept()


def main():
    app = W.QApplication.instance() or W.QApplication(sys.argv)
    if '--smoke-test' in sys.argv and sys.platform == 'win32':
        # Qt's headless test platform does not enumerate Windows system fonts.
        import os
        font = Path(os.environ.get('WINDIR', 'C:/Windows')) / 'Fonts/msyh.ttc'
        if font.is_file():
            QtGui.QFontDatabase.addApplicationFont(str(font))
    app.setWindowIcon(QtGui.QIcon(asset('mark.png')))
    app.setApplicationName('A7C2Tools')
    app.setOrganizationName('QAQLeonard')
    # The consent dialog appears before the window, so choose the language here too.
    i18n.set_language(i18n.detect(load_settings().get(i18n.SETTING)))
    if '--smoke-test' not in sys.argv and not require_consent():
        return 0
    window = Window()
    window.show()
    if '--smoke-test'in sys.argv:
        for key in window.page_widgets:
            window.select_page(key);app.processEvents()
        window.select_page('install');QtCore.QTimer.singleShot(800,app.quit)
    return app.exec()
