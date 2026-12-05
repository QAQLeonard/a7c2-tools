"""Incremental custom-slot editor. This module never opens a camera."""
import json
from pathlib import Path
from PySide6 import QtCore, QtGui, QtWidgets as W
from . import i18n
from .theme import COLORS, EDITOR as STYLE


def label(text, *, muted=False):
    result=i18n.bind(W.QLabel(),text)
    result.setProperty('muted',muted)
    return result


class Choice(W.QComboBox):
    def paintEvent(self,event):
        super().paintEvent(event)
        painter=QtGui.QPainter(self);painter.setRenderHint(QtGui.QPainter.Antialiasing)
        painter.setPen(QtCore.Qt.NoPen);painter.setBrush(QtGui.QColor(COLORS['muted']))
        x,y=self.width()-13,self.height()//2
        painter.drawPolygon(QtGui.QPolygon([QtCore.QPoint(x-4,y-2),QtCore.QPoint(x+4,y-2),QtCore.QPoint(x,y+3)]))


class Operation(W.QFrame):
    changed=QtCore.Signal()
    remove_requested=QtCore.Signal(object)

    def __init__(self,slot):
        super().__init__()
        self.setProperty('card',True)
        self.file_path=''
        box=W.QVBoxLayout(self);box.setContentsMargins(17,15,17,15);box.setSpacing(12)
        top=W.QHBoxLayout();box.addLayout(top)
        top.addWidget(label('editor.slot',muted=True))
        self.slot=Choice()
        for number in range(1,7):
            self.slot.addItem('',number)
            i18n.bind(self.slot,'editor.slot_item',lambda combo,text,index=number-1:combo.setItemText(index,text),slot=number)
        self.slot.setCurrentIndex(slot-1);self.fit(self.slot,115)
        top.addWidget(self.slot);top.addSpacing(18)
        top.addWidget(label('editor.action',muted=True))
        self.action=Choice()
        for index,key in enumerate(('editor.restore','editor.write')):
            self.action.addItem('')
            i18n.bind(self.action,key,lambda combo,text,index=index:combo.setItemText(index,text))
        self.fit(self.action,160);top.addWidget(self.action);top.addStretch()
        remove=i18n.bind(W.QPushButton(),'editor.remove');remove.setProperty('quiet',True)
        i18n.bind(remove,'editor.remove_tip','setToolTip')
        remove.clicked.connect(lambda:self.remove_requested.emit(self));top.addWidget(remove)
        self.details=W.QStackedWidget();self.details.setObjectName('operationStack');box.addWidget(self.details)
        restore=W.QWidget();restore.setObjectName('operationDetails');restore_box=W.QHBoxLayout(restore);restore_box.setContentsMargins(0,0,0,0)
        note=label('editor.restore_note',muted=True)
        restore_box.addWidget(note);restore_box.addStretch();self.details.addWidget(restore)
        write=W.QWidget();write.setObjectName('operationDetails');grid=W.QGridLayout(write);grid.setContentsMargins(0,0,0,0);grid.setHorizontalSpacing(12);grid.setVerticalSpacing(6)
        grid.addWidget(label('editor.file',muted=True),0,0)
        grid.addWidget(label('editor.name',muted=True),0,2)
        self.file=W.QLineEdit();self.file.setReadOnly(True);i18n.bind(self.file,'editor.file_placeholder','setPlaceholderText')
        self.browse=i18n.bind(W.QPushButton(),'editor.browse');self.browse.clicked.connect(self.choose_file)
        self.name=W.QLineEdit();i18n.bind(self.name,'editor.name_placeholder','setPlaceholderText')
        grid.addWidget(self.file,1,0);grid.addWidget(self.browse,1,1);grid.addWidget(self.name,1,2)
        self.icon_button=i18n.bind(W.QPushButton(),'editor.icon');self.icon_button.setEnabled(False);self.icon_button.clicked.connect(self.edit_icon)
        self.icon_status=label('editor.icon_optional',muted=True)
        grid.addWidget(self.icon_button,2,1);grid.addWidget(self.icon_status,2,0,1,1)
        grid.setColumnStretch(0,3);grid.setColumnStretch(2,2);self.details.addWidget(write)
        self.action.currentIndexChanged.connect(self.update_mode)
        self.slot.currentIndexChanged.connect(self.changed)
        self.name.textChanged.connect(self.changed)
        self.update_mode()

    @staticmethod
    def fit(combo,width):
        """Keep the original width as a floor but grow to fit longer translations."""
        combo.setMinimumWidth(width);combo.setSizeAdjustPolicy(W.QComboBox.AdjustToContents)
        combo.setSizePolicy(W.QSizePolicy.Fixed,W.QSizePolicy.Fixed)

    def update_mode(self):
        self.details.setCurrentIndex(self.action.currentIndex())
        self.details.setFixedHeight(36 if self.action.currentIndex()==0 else 112)
        self.setFixedHeight(115 if self.action.currentIndex()==0 else 191)
        self.changed.emit()

    def choose_file(self):
        from .profilelibrary import location
        path=W.QFileDialog.getOpenFileName(self,i18n.t('editor.choose_file'),self.file_path or str(location()),'A7Look (*.a7look)')[0]
        if path:self.set_file(path)

    def set_file(self,path):
        self.file_path=str(path);self.file.setText(Path(path).name);self.file.setToolTip(str(path))
        self.icon_button.setEnabled(Path(path).is_file())
        try:
            document=json.loads(Path(path).read_text(encoding='utf-8-sig'))
            icon=document.get('menu_icon')if isinstance(document,dict)else None
            i18n.bind(self.icon_status,'editor.icon_embedded' if icon else 'editor.icon_none')
        except (OSError,ValueError):i18n.bind(self.icon_status,'editor.icon_invalid')
        self.changed.emit()

    def edit_icon(self):
        from .iconeditor import MenuIconDialog
        try:dialog=MenuIconDialog(self.file_path,self)
        except (OSError,ValueError) as exc:W.QMessageBox.warning(self,i18n.t('editor.icon_error'),str(exc));return
        if dialog.exec()==W.QDialog.Accepted and dialog.output:self.set_file(dialog.output)

    def value(self):
        value=dict(slot=self.slot.currentData(),action='restore' if self.action.currentIndex()==0 else 'write')
        if value['action']=='write':value.update(path=self.file_path,name=self.name.text().strip())
        return value


class LookEditor(W.QWidget):
    changed=QtCore.Signal()

    def __init__(self,*,write_only=False,for_firmware=False):
        super().__init__();self.rows=[];self._loading=False;self.write_only=write_only;self.for_firmware=for_firmware;self.setStyleSheet(STYLE)
        box=W.QVBoxLayout(self);box.setContentsMargins(0,0,0,0);box.setSpacing(12)
        top=W.QHBoxLayout();self.add=i18n.bind(W.QPushButton(),'editor.add_look' if for_firmware else 'editor.add')
        self.add.clicked.connect(lambda:self.add_row());top.addWidget(self.add)
        top.addWidget(label('editor.intro_firmware' if for_firmware else
            'editor.intro_write' if write_only else 'editor.intro',muted=True));top.addStretch();box.addLayout(top)
        self.row_box=W.QVBoxLayout();self.row_box.setSpacing(12);box.addLayout(self.row_box)
        self.empty=W.QFrame();self.empty.setProperty('card',True)
        empty_box=W.QVBoxLayout(self.empty);empty_box.setContentsMargins(20,25,20,25)
        empty_title=label('editor.empty_firmware' if for_firmware else 'editor.empty');empty_title.setAlignment(QtCore.Qt.AlignCenter)
        empty_title.setStyleSheet('font-size:17px;font-weight:600;');empty_box.addWidget(empty_title)
        note=label('editor.empty_note_firmware' if for_firmware else 'editor.empty_note',muted=True)
        note.setWordWrap(True);note.setAlignment(QtCore.Qt.AlignCenter);empty_box.addWidget(note)
        self.row_box.addWidget(self.empty)
        summary=W.QFrame();summary.setProperty('card',True)
        summary_box=W.QVBoxLayout(summary);summary_box.setContentsMargins(15,12,15,12)
        self.summary=label('');self.summary.setStyleSheet('font-size:15px;font-weight:600;');summary_box.addWidget(self.summary)
        self.preserved=label('',muted=True);self.preserved.setWordWrap(True);summary_box.addWidget(self.preserved)
        self.validation=label('');self.validation.setProperty('warning',True);self.validation.setWordWrap(True);summary_box.addWidget(self.validation)
        box.addWidget(summary);self.update_summary()

    def add_row(self,slot=None):
        occupied={r.slot.currentData() for r in self.rows};free=[n for n in range(1,7) if n not in occupied]
        if not free:return None
        row=Operation(slot if slot is not None else free[0]);self.rows.append(row)
        if self.write_only:
            row.action.setCurrentIndex(1)
            row.action.model().item(0).setEnabled(False)
        row.changed.connect(self.update_summary);row.remove_requested.connect(self.remove_row)
        self.row_box.addWidget(row);self.update_summary();return row

    def remove_row(self,row):
        self.rows.remove(row);self.row_box.removeWidget(row);row.setParent(None);row.deleteLater();self.update_summary()

    def values(self):return [row.value() for row in self.rows]

    def set_operations(self,operations):
        self._loading=True
        try:
            for row in list(self.rows):self.remove_row(row)
            for value in operations:
                row=self.add_row(value['slot'])
                if value.get('action','write')=='write':
                    row.action.setCurrentIndex(1);row.set_file(value.get('path') or value.get('file',''))
                    row.name.setText(value.get('name') or '')
        finally:self._loading=False
        self.update_summary()

    def errors(self):
        values=self.values();slots=[r['slot'] for r in values];errors=[]
        if len(slots)!=len(set(slots)):errors.append(i18n.t('editor.duplicate_slot'))
        missing=[str(r['slot']) for r in values if r['action']=='write' and not r['path']]
        if missing:errors.append(i18n.t('editor.missing_file',slots=i18n.t('guide.item_separator').join(missing)))
        return errors

    def update_summary(self):
        values=self.values();used={r['slot'] for r in values};writes=sum(r['action']=='write' for r in values)
        self.empty.setVisible(not values);self.add.setEnabled(len(values)<6)
        for row in self.rows:
            for i in range(6):row.slot.model().item(i).setEnabled(i+1 not in used or i+1==row.slot.currentData())
        if self.for_firmware:i18n.bind(self.summary,'editor.summary_firmware',count=writes)
        else:i18n.bind(self.summary,'editor.summary',count=len(values),writes=writes,restores=len(values)-writes)
        kept=i18n.t('guide.item_separator').join(str(n) for n in range(1,7) if n not in used)
        i18n.bind(self.preserved,lambda:i18n.t(('editor.native_slots' if self.for_firmware else 'editor.kept_slots') if kept else
            ('editor.native_none' if self.for_firmware else 'editor.kept_none'),
            slots=i18n.t('guide.item_separator').join(str(n) for n in range(1,7) if n not in used)))
        errors=self.errors()
        i18n.bind(self.validation,lambda:' '.join(self.errors()));self.validation.setVisible(bool(errors))
        if not self._loading:self.changed.emit()
