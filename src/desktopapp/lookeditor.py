"""Incremental custom-slot editor. This module never opens a camera."""
import json
from pathlib import Path
from PySide6 import QtCore, QtGui, QtWidgets as W
from .theme import COLORS, EDITOR as STYLE


def label(text, *, muted=False):
    result=W.QLabel(text)
    result.setProperty('muted',muted)
    return result


class Choice(W.QComboBox):
    def paintEvent(self,event):
        super().paintEvent(event)
        painter=QtGui.QPainter(self);painter.setRenderHint(QtGui.QPainter.Antialiasing)
        painter.setPen(QtCore.Qt.NoPen);painter.setBrush(QtGui.QColor(COLORS['muted']))
        x,y=self.width()-13,self.height()//2
        painter.drawPolygon(QtGui.QPolygon([QtCore.QPoint(x-4,y-2),QtCore.QPoint(x+4,y-2),QtCore.QPoint(x,y+3)]))


class SlotInput(W.QSpinBox):
    def stepBy(self,steps):
        super().stepBy(-steps)

    def stepEnabled(self):
        flags=W.QAbstractSpinBox.StepEnabledFlag
        enabled=super().stepEnabled()
        reversed_enabled=flags.StepNone
        if enabled & flags.StepUpEnabled:
            reversed_enabled |= flags.StepDownEnabled
        if enabled & flags.StepDownEnabled:
            reversed_enabled |= flags.StepUpEnabled
        return reversed_enabled


class Operation(W.QFrame):
    changed=QtCore.Signal()
    remove_requested=QtCore.Signal(object)

    def __init__(self,slot,slots=tuple(range(1,7)),*,for_firmware=False):
        super().__init__()
        self.for_firmware=for_firmware
        self.setProperty('card',True)
        self.file_path=''
        box=W.QVBoxLayout(self);box.setContentsMargins(17,15,17,15);box.setSpacing(12)
        top=self.controls=W.QHBoxLayout();box.addLayout(top)
        top.addWidget(label('目标槽位',muted=True))
        self.slot=SlotInput()
        self.slot.setAccessibleName('目标槽位')
        self.slot.setPrefix('自订 ')
        self.slot.setKeyboardTracking(False)
        self.set_slots(slots,selected=slot);self.slot.setMinimumWidth(115)
        top.addWidget(self.slot);top.addSpacing(18)
        top.addWidget(label('本次操作',muted=True))
        self.action=Choice();self.action.addItems(['恢复 ST 默认','写入 A7Look'])
        self.action_model=self.action.model()
        self.action.setFixedWidth(160);top.addWidget(self.action);top.addStretch()
        remove=W.QPushButton('移除这项');remove.setProperty('quiet',True)
        remove.setToolTip('仅移除此操作项，该槽保持原样')
        remove.clicked.connect(lambda:self.remove_requested.emit(self));top.addWidget(remove)
        self.details=W.QStackedWidget();self.details.setObjectName('operationStack');box.addWidget(self.details)
        restore=W.QWidget();restore.setObjectName('operationDetails');restore_box=W.QHBoxLayout(restore);restore_box.setContentsMargins(0,0,0,0)
        note=label('此槽恢复为 ST 默认；不会找回导入前的旧配方。',muted=True)
        restore_box.addWidget(note);restore_box.addStretch();self.details.addWidget(restore)
        write=W.QWidget();write.setObjectName('operationDetails');grid=W.QGridLayout(write);grid.setContentsMargins(0,0,0,0);grid.setHorizontalSpacing(12);grid.setVerticalSpacing(6)
        grid.addWidget(label('A7Look 文件',muted=True),0,0)
        grid.addWidget(label('机内显示名称',muted=True),0,2)
        self.file=W.QLineEdit();self.file.setReadOnly(True);self.file.setPlaceholderText('请选择 .a7look 文件')
        self.browse=W.QPushButton('选择文件…');self.browse.clicked.connect(self.choose_file)
        self.name=W.QLineEdit();self.name.setPlaceholderText('留空沿用文件内名称')
        grid.addWidget(self.file,1,0);grid.addWidget(self.browse,1,1);grid.addWidget(self.name,1,2)
        self.icon_button=W.QPushButton('菜单图标…');self.icon_button.setEnabled(False);self.icon_button.clicked.connect(self.edit_icon)
        self.icon_status=label('可选，随 A7Look 保存',muted=True)
        grid.addWidget(self.icon_button,2,1);grid.addWidget(self.icon_status,2,0,1,1)
        grid.setColumnStretch(0,3);grid.setColumnStretch(2,2);self.details.addWidget(write)
        self.action.currentIndexChanged.connect(self.update_mode)
        self.slot.valueChanged.connect(self.changed)
        self.name.textChanged.connect(self.changed)
        self.update_mode()

    def set_slots(self,slots,*,selected=None):
        if selected is None:selected=self.slot.value()
        blocker=QtCore.QSignalBlocker(self.slot)
        self.slot.setRange(1,max([1,selected or 1,*slots]))
        self.slot.setValue(selected or 1)
        self.slot.setToolTip('已启用槽位：'+'、'.join(map(str,slots)) if slots else '无已启用槽位')
        del blocker

    def update_mode(self):
        self.details.setCurrentIndex(self.action.currentIndex())
        self.details.setFixedHeight(36 if self.action.currentIndex()==0 else 112)
        self.setFixedHeight(115 if self.action.currentIndex()==0 else 191)
        self.changed.emit()

    def choose_file(self):
        from .profilelibrary import location
        path=W.QFileDialog.getOpenFileName(self,'选择 A7Look 文件',self.file_path or str(location()),'A7Look (*.a7look)')[0]
        if path:self.set_file(path)

    def set_file(self,path):
        self.file_path=str(path);self.file.setText(Path(path).name);self.file.setToolTip(str(path))
        self.icon_button.setEnabled(Path(path).is_file())
        try:
            document=json.loads(Path(path).read_text(encoding='utf-8-sig'))
            if not isinstance(document,dict):raise ValueError('A7Look must contain a document')
            identity=document.get('id')
            if document.get('menu_icon'):
                text='已嵌入菜单图标 · 与外观一起写入'
            elif self.for_firmware and isinstance(identity,str) and identity.strip():
                text='生成固件时使用短名称图标 · '+identity.strip().upper()
            else:
                text='未附带菜单图标'
            self.icon_status.setText(text)
        except (OSError,ValueError):self.icon_status.setText('请先选择有效的 A7Look')
        self.changed.emit()

    def edit_icon(self):
        from .iconeditor import MenuIconDialog
        try:dialog=MenuIconDialog(self.file_path,self)
        except (OSError,ValueError) as exc:W.QMessageBox.warning(self,'无法编辑图标',str(exc));return
        if dialog.exec()==W.QDialog.Accepted and dialog.output:self.set_file(dialog.output)

    def value(self):
        value=dict(slot=self.slot.value(),action='restore' if self.action.currentIndex()==0 else 'write')
        if value['action']=='write':value.update(path=self.file_path,name=self.name.text().strip())
        return value


class LookEditor(W.QWidget):
    changed=QtCore.Signal()

    def __init__(self,*,write_only=False,for_firmware=False):
        super().__init__();self.rows=[];self.slots=list(range(1,7));self._loading=False;self.write_only=write_only;self.for_firmware=for_firmware;self.setStyleSheet(STYLE)
        box=W.QVBoxLayout(self);box.setContentsMargins(0,0,0,0);box.setSpacing(12)
        box.setSizeConstraint(W.QLayout.SetMinimumSize)
        top=W.QHBoxLayout();self.add=W.QPushButton('+ 添加外观' if for_firmware else '+ 添加操作项')
        self.add.clicked.connect(lambda:self.add_row());top.addWidget(self.add)
        self.instructions=label('选择槽位和 A7Look 文件，最多 6 款。' if for_firmware else
            '添加要更新的槽位，选择 A7Look 文件。' if write_only else '新增项默认“恢复 ST 默认”，可切换为写入。',muted=True)
        top.addWidget(self.instructions);top.addStretch();box.addLayout(top)
        self.row_box=W.QVBoxLayout();self.row_box.setSpacing(12);box.addLayout(self.row_box)
        self.empty=W.QFrame();self.empty.setProperty('card',True)
        empty_box=W.QVBoxLayout(self.empty);empty_box.setContentsMargins(20,25,20,25)
        empty_title=label('尚未选择自选外观' if for_firmware else '尚未添加操作项');empty_title.setAlignment(QtCore.Qt.AlignCenter)
        empty_title.setStyleSheet('font-size:17px;font-weight:600;');empty_box.addWidget(empty_title)
        note=label('点击“添加外观”选择文件；未选择的已有槽位保持原样，新槽位使用原生 ST。' if for_firmware else
            '点击“添加操作项”，选择目标槽位和操作。未选择的槽位保持原样。',muted=True)
        note.setWordWrap(True);note.setAlignment(QtCore.Qt.AlignCenter);empty_box.addWidget(note)
        self.row_box.addWidget(self.empty)
        summary=W.QFrame();summary.setProperty('card',True)
        summary_box=W.QVBoxLayout(summary);summary_box.setContentsMargins(15,12,15,12)
        self.summary=label('');self.summary.setStyleSheet('font-size:15px;font-weight:600;');summary_box.addWidget(self.summary)
        self.preserved=label('',muted=True);self.preserved.setWordWrap(True);summary_box.addWidget(self.preserved)
        if self.for_firmware:
            self.dial_hint=label('有用户反馈直绑拨轮只能切换前六个自订槽。扩展槽可用 Fn 或 MENU 选择，常用外观可移至前六槽。',muted=True)
            self.dial_hint.setWordWrap(True)
            summary_box.addWidget(self.dial_hint)
        self.validation=label('');self.validation.setProperty('warning',True);self.validation.setWordWrap(True);summary_box.addWidget(self.validation)
        box.addWidget(summary);self.update_summary()

    def add_row(self,slot=None):
        occupied={r.slot.value() for r in self.rows};free=[n for n in self.slots if n not in occupied]
        if slot is None and not free:return None
        row=Operation(slot if slot is not None else free[0],self.slots,for_firmware=self.for_firmware);self.rows.append(row)
        if self.write_only:
            row.action.setCurrentIndex(1)
            row.action_model.item(0).setEnabled(False)
        if self.for_firmware:
            row.swap=W.QPushButton('移至前六槽')
            row.swap.setToolTip('目标已在清单中时互换，未列入时只更改本行目标。清单无法判断机内槽位是否为空。')
            menu=W.QMenu(row.swap)
            menu.aboutToShow.connect(lambda:self.populate_swaps(row,menu))
            row.swap.setMenu(menu)
            row.controls.insertWidget(row.controls.count()-1,row.swap)
        row.changed.connect(self.update_summary);row.remove_requested.connect(self.remove_row)
        self.row_box.addWidget(row);self.update_summary();return row

    def dial_slots(self,row):
        if not self.for_firmware or row not in self.rows:return []
        slots=[item.slot.value() for item in self.rows]
        if (row.slot.value()<=6 or len(set(slots))!=len(slots)
                or not set(slots).issubset(self.slots)):return []
        return sorted(n for n in set(self.slots) if 1<=n<=6)

    def swap_targets(self,row):
        targets=self.dial_slots(row)
        return sorted((item for item in self.rows if item.slot.value() in targets),
                      key=lambda item:item.slot.value())

    def populate_swaps(self,row,menu):
        menu.clear()
        before=self.values()
        def apply_target(slot,other=None):
            # A stale menu must not retarget a changed draft or a new row.
            if row not in self.rows or self.values()!=before or slot not in self.dial_slots(row):return
            if other is not None:
                if other in self.rows and other.slot.value()==slot:self.swap_slots(row,other)
            elif not any(item.slot.value()==slot for item in self.rows):
                row.slot.setValue(slot)
        occupied=self.swap_targets(row)
        for other in occupied:
            title=other.name.text().strip() or Path(other.file_path).stem or '未选择文件'
            action=menu.addAction('互换槽位 %d · %s'%(other.slot.value(),title.replace('&','&&')))
            action.triggered.connect(lambda checked=False,n=other.slot.value(),target=other:apply_target(n,target))
        used={r.slot.value() for r in occupied}
        free=[n for n in self.dial_slots(row) if n not in used]
        if occupied and free:menu.addSeparator()
        for slot in free:
            action=menu.addAction('移至槽位 %d · 未列入清单'%slot)
            action.triggered.connect(lambda checked=False,n=slot:apply_target(n))

    def swap_slots(self,row,other):
        # A menu may outlive a slot-count change. Publish one consistent list.
        if other not in self.swap_targets(row):return
        a,b=row.slot.value(),other.slot.value()
        with QtCore.QSignalBlocker(row.slot),QtCore.QSignalBlocker(other.slot):
            row.slot.setValue(b)
            other.slot.setValue(a)
        self.update_summary()

    def remove_row(self,row):
        self.rows.remove(row);self.row_box.removeWidget(row);row.setParent(None);row.deleteLater();self.update_summary()

    def values(self):return [row.value() for row in self.rows]

    def set_slots(self,slots):
        self.slots=list(slots)
        for row in self.rows:row.set_slots(self.slots)
        if self.for_firmware:self.instructions.setText('选择槽位和 A7Look 文件，最多 %d 款。'%len(self.slots))
        self.update_summary()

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
        unavailable=[str(slot) for slot in slots if slot not in self.slots]
        if unavailable:errors.append('槽位 '+'、'.join(unavailable)+' 未启用，请重新选择目标槽位。')
        if len(slots)!=len(set(slots)):errors.append('同一槽位只能添加一个操作。')
        missing=[str(r['slot']) for r in values if r['action']=='write' and not r['path']]
        if missing:errors.append('请为自订 '+'、'.join(missing)+' 选择 A7Look 文件。')
        return errors

    def update_summary(self):
        values=self.values();used={r['slot'] for r in values};writes=sum(r['action']=='write' for r in values)
        if self.for_firmware:
            self.dial_hint.setVisible(any(n>6 and n in self.slots for n in used))
            for row in self.rows:
                row.swap.setVisible(bool(self.dial_slots(row)))
        self.empty.setVisible(not values);self.add.setEnabled(any(n not in used for n in self.slots))
        self.summary.setText('已选择 %d 款外观'%writes if self.for_firmware else
            '本次更改 %d 个槽位：%d 项写入 · %d 项恢复'%(len(values),writes,len(values)-writes))
        kept=[str(n) for n in self.slots if n not in used]
        self.preserved.setText(('未选择：' if self.for_firmware else '保持原样：')+
            ('槽位 '+'、'.join(kept) if self.for_firmware and kept else
             '自订 '+'、'.join(kept) if kept else '无（已启用槽位均在本次清单中）' if self.slots else '无已启用槽位'))
        errors=self.errors()
        self.validation.setText(' '.join(errors));self.validation.setVisible(bool(errors))
        if self.layout() is not None:self.layout().invalidate()
        self.updateGeometry()
        if not self._loading:self.changed.emit()
