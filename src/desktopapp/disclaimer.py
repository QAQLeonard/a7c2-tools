"""Explicit, per-launch GUI consent. No camera access or remembered acceptance."""
import re
from PySide6 import QtCore,QtWidgets as W
from . import i18n
from .paths import ROOT,data_root,load_settings,write_json
from .theme import WINDOW as STYLE

# The notice text lives in i18n.STRINGS; these names keep the Chinese originals importable.
HEADING=i18n.STRINGS['disclaimer.terms_heading'][i18n.DEFAULT]
SUMMARY=i18n.STRINGS['disclaimer.summary'][i18n.DEFAULT]


def notices_path():
    return ROOT/'docs'/i18n.current()/'notices.md'


def terms_text():
    text=notices_path().read_text(encoding='utf-8')
    return text[text.index(i18n.t('disclaimer.terms_heading')):]


class TermsDialog(W.QDialog):
    def __init__(self,parent=None):
        super().__init__(parent)
        self.setWindowTitle(i18n.t('disclaimer.terms_title'))
        self.resize(760,680);self.setStyleSheet(STYLE)
        layout=W.QVBoxLayout(self)
        self.body=W.QTextBrowser()
        self.body.document().setBaseUrl(QtCore.QUrl.fromLocalFile(str(notices_path())))
        # Qt's CommonMark parser needs boundaries around CJK bold spans.
        self.body.setMarkdown(re.sub(r'\*\*(.+?)\*\*',r' **\1** ',terms_text()))
        self.body.setOpenExternalLinks(True)
        layout.addWidget(self.body)
        close=W.QPushButton(i18n.t('disclaimer.terms_close'))
        close.clicked.connect(self.reject);layout.addWidget(close)


class ConsentDialog(W.QDialog):
    def __init__(self,parent=None):
        super().__init__(parent)
        i18n.bind(self,'disclaimer.window_title','setWindowTitle')
        self.resize(760,740);self.setMinimumWidth(640);self.setStyleSheet(STYLE)
        layout=W.QVBoxLayout(self);layout.setContentsMargins(26,22,26,22);layout.setSpacing(14)
        heading=W.QHBoxLayout();heading.setSpacing(12)
        title=i18n.bind(W.QLabel(),'disclaimer.title')
        title.setStyleSheet('font-size:23px;font-weight:650;');heading.addWidget(title,1)
        # Read the notice in either language before agreeing; the choice is saved
        # for the main window. Language names are shown in their own script.
        self.language=W.QComboBox();self.language.setObjectName('disclaimerLanguage')
        for code,name in i18n.LANGUAGES.items():self.language.addItem(name,code)
        self.language.setCurrentIndex(self.language.findData(i18n.current()))
        self.language.currentIndexChanged.connect(lambda _index:self.change_language(self.language.currentData()))
        heading.addWidget(self.language,0,QtCore.Qt.AlignVCenter);layout.addLayout(heading)
        subtitle=i18n.bind(W.QLabel(),'disclaimer.subtitle')
        subtitle.setProperty('hint',True);layout.addWidget(subtitle)
        # Keep all warnings readable on small screens and at high display scaling.
        self.summary=W.QTextBrowser()
        i18n.bind(self.summary,'disclaimer.summary','setHtml')
        i18n.bind(self.summary,'disclaimer.accessible','setAccessibleName')
        layout.addWidget(self.summary,1)
        row=W.QHBoxLayout();row.setSpacing(8)
        self.agreement=i18n.bind(W.QCheckBox(),'disclaimer.agree')
        self.agreement.setObjectName('disclaimerAgreement')
        row.addWidget(self.agreement)
        self.terms_link=i18n.bind(W.QLabel(),'disclaimer.terms_link')
        self.terms_link.setTextInteractionFlags(QtCore.Qt.TextBrowserInteraction)
        self.terms_link.linkActivated.connect(self.show_terms)
        row.addWidget(self.terms_link);row.addStretch();layout.addLayout(row)
        buttons=W.QHBoxLayout();buttons.addStretch()
        leave=i18n.bind(W.QPushButton(),'disclaimer.decline');leave.clicked.connect(self.reject)
        buttons.addWidget(leave)
        self.continue_button=i18n.bind(W.QPushButton(),'disclaimer.accept')
        self.continue_button.setProperty('primary',True)
        self.continue_button.setEnabled(False);self.continue_button.setDefault(True)
        self.agreement.toggled.connect(self.continue_button.setEnabled)
        self.continue_button.clicked.connect(self.accept)
        buttons.addWidget(self.continue_button);layout.addLayout(buttons)

    def change_language(self,code):
        """Show the notice in another language; agreement must be given again."""
        if code not in i18n.LANGUAGES or code==i18n.current():return
        self.agreement.setChecked(False)
        try:
            settings=load_settings();settings[i18n.SETTING]=code
            write_json(data_root()/'desktop.json',settings)
        except (OSError,ValueError):pass  # The switch still applies to this launch.
        i18n.set_language(code)

    def show_terms(self,*args):
        TermsDialog(self).exec()

    def accept(self):
        if self.agreement.isChecked():super().accept()


def require_consent():
    return ConsentDialog().exec()==W.QDialog.Accepted
