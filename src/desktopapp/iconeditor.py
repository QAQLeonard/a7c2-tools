"""Edit embedded artwork in a new .a7look; never change fitted coefficients."""
from pathlib import Path
from PySide6 import QtCore,QtGui,QtWidgets as W
from . import i18n


class MenuIconDialog(W.QDialog):
    def __init__(self,source,parent=None):
        super().__init__(parent)
        from looktool import lookfile
        self.source=Path(source);self.output=None
        from looktool import looklabels
        document=lookfile.read(source)
        row=looklabels.lookup(document['name'])
        self.full_name=looklabels.full_name(document['name'])
        self.icon=document.get('menu_icon')
        if self.icon is None and row:
            from looktool import iconfile
            try:self.icon=iconfile.from_text(row['icon_text'])
            except (ValueError,OSError):pass
        self.setWindowTitle(i18n.t('icon.title'));self.resize(540,350)
        box=W.QVBoxLayout(self)
        intro=W.QLabel(i18n.t('icon.intro'))
        intro.setWordWrap(True);box.addWidget(intro)
        form=W.QHBoxLayout();box.addLayout(form)
        self.text=W.QLineEdit();self.text.setMaxLength(4);self.text.setPlaceholderText(i18n.t('icon.placeholder'))
        self.text.setText(self.icon.get('label','') if self.icon else row['icon_text'] if row else '')
        form.addWidget(self.text)
        generate=W.QPushButton(i18n.t('icon.generate'));generate.clicked.connect(self.generate);form.addWidget(generate)
        self.preview=W.QLabel();self.preview.setAlignment(QtCore.Qt.AlignCenter);self.preview.setMinimumHeight(95);box.addWidget(self.preview)
        note=W.QLabel(i18n.t('icon.note'))
        note.setWordWrap(True);box.addWidget(note)
        actions=W.QHBoxLayout();box.addLayout(actions)
        png=W.QPushButton(i18n.t('icon.import_png'));png.clicked.connect(self.choose_png);actions.addWidget(png)
        remove=W.QPushButton(i18n.t('icon.remove'));remove.clicked.connect(self.remove_icon);actions.addWidget(remove);actions.addStretch()
        buttons=W.QDialogButtonBox(W.QDialogButtonBox.Save|W.QDialogButtonBox.Cancel)
        buttons.button(W.QDialogButtonBox.Save).setText(i18n.t('icon.save_as'))
        buttons.accepted.connect(self.save);buttons.rejected.connect(self.reject);box.addWidget(buttons)
        self.show_icon()

    def show_icon(self):
        from looktool import iconfile
        if self.icon is None:self.preview.clear();self.preview.setText(i18n.t('icon.none'));return
        pixels=iconfile.mask(self.icon)
        image=QtGui.QImage(pixels,26,19,26,QtGui.QImage.Format_Grayscale8).copy()
        self.preview.setPixmap(QtGui.QPixmap.fromImage(image).scaled(104,76,QtCore.Qt.KeepAspectRatio,QtCore.Qt.FastTransformation))

    def generate(self):
        from looktool import iconfile
        try:self.icon=iconfile.from_text(self.text.text().strip());self.show_icon()
        except (OSError,ValueError) as exc:W.QMessageBox.warning(self,i18n.t('icon.generate_failed'),str(exc))

    def choose_png(self):
        from looktool import iconfile
        path=W.QFileDialog.getOpenFileName(self,i18n.t('icon.choose_png'),str(self.source.parent),'PNG (*.png)')[0]
        if not path:return
        try:self.icon=iconfile.from_png(path);self.show_icon()
        except (OSError,ValueError) as exc:W.QMessageBox.warning(self,i18n.t('icon.import_failed'),str(exc))

    def remove_icon(self):self.icon=None;self.show_icon()

    def save(self):
        from looktool import iconfile
        suggested=self.source.with_name(self.source.stem+'-menu.a7look')
        path=W.QFileDialog.getSaveFileName(self,i18n.t('icon.save_title'),str(suggested),'A7Look (*.a7look)')[0]
        if not path:return
        if Path(path).suffix.lower()!='.a7look':path+='.a7look'
        try:iconfile.save_copy(self.source,path,self.icon,name=self.full_name)
        except (OSError,ValueError) as exc:W.QMessageBox.warning(self,i18n.t('icon.not_saved'),str(exc));return
        self.output=path;self.accept()
