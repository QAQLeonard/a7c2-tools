"""Mac installation and card upgrade guide."""
from copy import deepcopy
from pathlib import Path
from PySide6 import QtCore,QtWidgets as W


class StepStack(W.QWidget):
    """Only the visible page participates in the content layout."""
    def __init__(self):
        super().__init__();self._pages=[];self._index=0
        layout=W.QVBoxLayout(self);layout.setContentsMargins(0,0,0,0)
        layout.setSpacing(0);layout.setAlignment(QtCore.Qt.AlignTop)

    def addWidget(self,page):
        self.layout().addWidget(page);self._pages.append(page)
        page.setVisible(len(self._pages)==1)

    def use_pages(self, pages):
        for page in self._pages:
            page.hide()
        self._pages=list(pages)
        self.setCurrentIndex(0)

    def widget(self,index):return self._pages[index]
    def count(self):return len(self._pages)
    def currentIndex(self):return self._index
    def currentWidget(self):return self._pages[self._index]if self._pages else None

    def setCurrentIndex(self,index):
        self._index=index
        for i,page in enumerate(self._pages):page.setVisible(i==index)
        self.layout().invalidate();self.updateGeometry()


class InstallGuide(W.QWidget):
    def __init__(self,window):
        super().__init__();self.window=window
        self.pending=None;self.pending_args=None;self.built=None
        self.configured=False;self.bound=False;self.panels=[];self.constraints={}
        self.setSizePolicy(W.QSizePolicy.Preferred,W.QSizePolicy.Maximum)
        outer=W.QVBoxLayout(self);outer.setContentsMargins(0,0,0,0);outer.setSpacing(10)
        outer.setAlignment(QtCore.Qt.AlignTop)
        self.upgrading=False
        self.asked=False
        self.choice=None
        summary=W.QHBoxLayout()
        self.route_hint=W.QLabel()
        self.route_hint.setWordWrap(True)
        summary.addWidget(self.route_hint,1)
        self.choose_mode=self.button(summary,'重新选择',self.ask_route)
        self.choose_mode.setObjectName('guide_choose_route')
        outer.addLayout(summary)
        self.progress=W.QLabel();self.progress.setProperty('section',True)
        outer.addWidget(self.progress)
        self.steps=StepStack();self.steps.setSizePolicy(W.QSizePolicy.Preferred,W.QSizePolicy.Maximum)
        outer.addWidget(self.steps)
        self.firmware_pane=self.pane()
        self.build_status=self.note(self.firmware_pane,'');self.build_status.hide()
        p=self.pane('首次授信','第一次安装时，通过 USB 安装机身公钥；已有授信可直接下一步。软件会自动保留原始备份。')
        self.trust_status=self.note(p,'已授信可跳过；需要时可再次安装公钥。')
        self.trust_button=self.button(p,'通过 USB 安装机身公钥',lambda:self.run('firmware_trust_install',dict(workspace=window.work('trust-install'))),True)
        self.trust_restore_button=self.button(p,'恢复授信（恢复原厂公钥）',window.restore_trust)
        p=self.pane('写入配置，然后手动卡刷','确认 SD 卡已装入相机，卡根目录已有本次生成的 BODYDATA.DAT。')
        self.config_summary=self.note(p,'')
        self.config_button=self.button(p,'通过 USB 写入本次功能配置',lambda:self.run('firmware_settings_install',window.feature_settings_args()),True)
        self.card_instructions=self.note(p,'写完配置 → 拔 USB → 保持开机 → 在相机菜单执行固件更新。\n卡刷前不要关机或取电池；如果中途重启，请重新写配置。')
        self.card_instructions.setProperty('callout',True)
        self.config_status=self.note(p,'尚未写入配置。')
        self.full_pages=tuple(self.steps.widget(i) for i in range(self.steps.count()))
        self.first_hint=' → '.join(('生成固件','首次授信','写入配置与卡刷'))
        p=self.pane('手动卡刷','将本次生成的 BODYDATA.DAT 放在 SD 卡根目录，保留文件名。')
        self.upgrade_file=self.note(p,'')
        self.upgrade_file.setObjectName('upgrade_file')
        self.upgrade_file.setTextFormat(QtCore.Qt.PlainText)
        self.upgrade_file.setTextInteractionFlags(QtCore.Qt.TextSelectableByMouse)
        self.note(p,'安全弹出 SD 卡，装入相机。在相机菜单中进入「设置 → 设置选项 → 版本 → 软件更新」，按机身提示完成更新。')
        self.note(p,'如果机身拒绝更新，请先核对版本、授信和文件来源。更新过程中请保持供电。')
        self.upgrade_pages=(self.firmware_pane.parentWidget(),p.parentWidget())
        self.build_status.setTextFormat(QtCore.Qt.PlainText)
        navigation=W.QHBoxLayout();navigation.setProperty('fill',True);navigation.setSpacing(8)
        self.back=self.button(navigation,'上一步',lambda:self.go(self.steps.currentIndex()-1))
        navigation.addStretch()
        self.next=self.button(navigation,'下一步',lambda:self.go((self.steps.currentIndex()+1)%self.steps.count()),True)
        outer.addLayout(navigation)
        self.select_route(False)

    def showEvent(self,event):
        super().showEvent(event)
        if not self.asked:
            QtCore.QTimer.singleShot(0,self.ask_on_first_visit)

    def ask_on_first_visit(self):
        if not self.asked and self.isVisible():
            self.ask_route()

    def ask_route(self):
        if self.choice is not None or self.pending or self.window.process is not None:
            return
        self.asked=True
        dialog=W.QDialog(self.window)
        self.choice=dialog
        dialog.setObjectName('guide_route_dialog')
        dialog.setWindowTitle('选择安装方式')
        dialog.setWindowModality(QtCore.Qt.WindowModal)
        dialog.setMinimumWidth(480)
        box=W.QVBoxLayout(dialog)
        box.setContentsMargins(26,24,26,22)
        box.setSpacing(12)
        title=W.QLabel('这台相机安装过 3.0 或以上版本吗？')
        title.setStyleSheet('font-size:20px;font-weight:600')
        box.addWidget(title)
        detail=self.note(box,'已安装过的相机可直接生成固件，再手动卡刷。首次安装或不确定时，请使用完整安装向导。')
        detail.setProperty('subtitle',True)
        box.addSpacing(6)
        actions=W.QHBoxLayout()
        actions.setSpacing(12)
        box.addLayout(actions)
        first=self.button(actions,'首次安装／不确定',lambda:dialog.done(2))
        first.setObjectName('guide_first_install')
        upgrade=self.button(actions,'已安装过',dialog.accept,True)
        upgrade.setObjectName('guide_upgrade')
        first.setDefault(True)
        first.setFocus()
        def chosen(result):
            self.choice=None
            if result in (1,2):
                self.select_route(result==1)
            dialog.deleteLater()
        dialog.finished.connect(chosen)
        dialog.open()

    def select_route(self,upgrade):
        self.upgrading=bool(upgrade)
        self.steps.use_pages(self.upgrade_pages if upgrade else self.full_pages)
        self.route_hint.setText('已安装过 3.0 或以上版本  ·  生成固件 → 手动卡刷' if upgrade else '首次安装／不确定  ·  '+self.first_hint)
        self.go(0)

    def pane(self,title=None,detail=None):
        page=W.QWidget();layout=W.QVBoxLayout(page)
        layout.setContentsMargins(0,6,0,0);layout.setSpacing(8)
        layout.setAlignment(QtCore.Qt.AlignTop)
        if title:
            heading=W.QLabel(title);heading.setProperty('section',True);layout.addWidget(heading)
        if detail:self.note(layout,detail)
        self.steps.addWidget(page);return layout

    def note(self,layout,text):
        label=W.QLabel(text);label.setWordWrap(True);layout.addWidget(label);return label

    def button(self,layout,text,callback,primary=False):
        button=W.QPushButton(text);button.setProperty('primary',primary)
        button.clicked.connect(callback);layout.addWidget(button)
        return button

    def bind(self):
        v=self.window
        # Reparent the existing widgets; fields, actions and sidebar remain shared.
        home=v.page_widgets['firmware'].widget().layout()
        column=home.itemAt(0).widget()
        placeholder=W.QWidget();W.QVBoxLayout(placeholder)
        self.panels.append((home,self.firmware_pane,column,placeholder))
        self.constraints[id(column)]=column.layout().sizeConstraint()
        self.build_button=v.page_widgets['firmware'].findChild(W.QPushButton,'action_firmware_build')
        self.build_button.clicked.disconnect()
        self.build_button.clicked.connect(lambda: self.run_original('firmware_build',v.firmware_args))
        for name in ('fl23','wb','histlevel','sound','looks','vertical','ssh','more_slots'):
            getattr(v,'local_'+name).toggled.connect(self.refresh)
        v.local_slot_count.currentIndexChanged.connect(self.refresh)
        v.local_presets.toggled.connect(self.refresh)
        for key in ('firmware_source','firmware_output','firmware_update_version'):
            v.fields[key].textChanged.connect(self.refresh)
        v.firmware_look_editor.changed.connect(self.refresh)
        for control in (v.local_custom_sound,v.firmware_sound_electronic,v.firmware_sound_mechanical):
            control.toggled.connect(self.refresh)
        v.fields['firmware_sound_source'].textChanged.connect(self.refresh)
        v.firmware_sound_start.valueChanged.connect(self.refresh)
        v.firmware_sound_duration.valueChanged.connect(self.refresh)
        self.bound=True;self.refresh()

    def mount(self,in_guide):
        for home,host,column,placeholder in self.panels:
            if in_guide and column.parentWidget() is not host.parentWidget():
                item=home.replaceWidget(column,placeholder)
                del item
                host.insertWidget(0,column);column.show()
            elif not in_guide and column.parentWidget() is host.parentWidget():
                host.removeWidget(column)
                widget=column
                while widget is not None:  # Undo relayout's explicit minimums.
                    widget.setMinimumHeight(0)
                    if widget is self:break
                    widget=widget.parentWidget() if widget is not column else host.parentWidget()
                if column.layout() is not None:column.layout().setSizeConstraint(self.constraints.get(id(column),W.QLayout.SetDefaultConstraint))
                item=home.replaceWidget(placeholder,column)
                del item
                placeholder.hide();column.show()
        self.steps.updateGeometry();self.updateGeometry()

    def options(self):
        try:return self.window.firmware_args()
        except (ValueError,OSError):return None

    def run_original(self,action,arguments):
        try:args=arguments()
        except (ValueError,OSError)as error:
            W.QMessageBox.information(self,'请检查生成选项',str(error));return
        if self.window.pages.currentWidget() is self.window.page_widgets['install']:self.run(action,args)
        else:self.window.launch(action,args)

    def run(self,action,args):
        if self.upgrading and action!='firmware_build':
            return
        if action=='firmware_build':
            self.built=None;self.configured=False
            self.build_status.clear()
            self.build_status.hide()
        elif action=='firmware_settings_install':self.configured=False
        self.pending=action;self.pending_args=deepcopy(args)
        if not self.window.launch(action,args):self.pending=None;self.pending_args=None
        self.refresh()

    def go(self,index):
        index=max(0,min(self.steps.count()-1,index))
        self.steps.setCurrentIndex(index)
        for i in range(self.steps.count()):
            self.steps.widget(i).setSizePolicy(W.QSizePolicy.Preferred,
                W.QSizePolicy.Preferred if i==index else W.QSizePolicy.Ignored)
        self.progress.setText('第 %d 步 / 共 %d 步'%(index+1,self.steps.count()))
        self.back.setVisible(index>0)
        self.next.setText('返回第一步' if index==self.steps.count()-1 else '下一步')
        self.steps.layout().invalidate();self.steps.updateGeometry()
        self.layout().invalidate();self.updateGeometry();self.refresh()

    def resizeEvent(self,event):
        super().resizeEvent(event)
        if self.bound and event.size().width()!=event.oldSize().width():
            QtCore.QTimer.singleShot(0,self.relayout)  # Text re-wraps at a new width.

    def relayout(self):
        """Re-fit after a borrowed page column changes height (e.g. 自选外观 opens the editor).

        The step container sizes itself from cached size hints that are never
        refreshed for a reparented column, so a section that grows would
        overlap the widgets below it. While mounted, the column and each
        container up to this guide get an explicit minimum height computed from
        their content at the current width; recomputing from zero each time
        lets the page shrink again. ``mount`` restores the page's own sizing.
        """
        for _home,host,column,_placeholder in self.panels:
            layout=column.layout()
            if column.parentWidget() is not host.parentWidget() or layout is None:continue
            layout.setSizeConstraint(W.QLayout.SetDefaultConstraint)
            chain=[];widget=column
            while widget is not None:
                chain.append(widget)
                if widget is self:break
                widget=widget.parentWidget()
            for widget in chain:widget.setMinimumHeight(0)
            for widget in chain:
                if widget.layout() is None:continue
                widget.layout().invalidate()
                needed=(widget.layout().totalHeightForWidth(widget.width()) if widget.layout().hasHeightForWidth()
                        else widget.layout().totalMinimumSize().height())
                widget.setMinimumHeight(max(needed,widget.layout().totalMinimumSize().height()))

    def refresh(self,*_):
        if not self.bound:return
        QtCore.QTimer.singleShot(0,self.relayout)  # After the toggled panel has shown/hidden.
        v=self.window;idle=v.process is None
        upgrade=self.upgrading
        self.choose_mode.setEnabled(idle and not self.pending)
        if self.built and (self.built.get('options')!=self.options() or not Path(self.built.get('path','')).is_file()):
            self.built=None;self.configured=False
            self.build_status.setText('文件或选项已改变，实际安装前请重新生成固件。');self.build_status.show()
            self.config_status.setText('生成内容已改变，实际卡刷前请重新生成并写配置。')
        if self.built:
            suffix='。下一步请手动卡刷。' if upgrade else '。继续首次授信或写入配置。'
            self.build_status.setText('固件已保存至：'+self.built['path']+suffix)
            self.upgrade_file.setText('已生成：'+self.built['path'])
        else:
            self.upgrade_file.setText('还没有与当前选项对应的固件。请返回上一步生成。')
        # Preview navigation has no completion or device prerequisites.
        self.back.setEnabled(True);self.next.setEnabled(True)
        self.trust_button.setEnabled(not upgrade and idle and v.trust_install_button.isEnabled())
        self.trust_restore_button.setEnabled(not upgrade and idle)
        self.config_button.setEnabled(not upgrade and idle)
        self.config_summary.setText('本次配置：'+('FL2／FL3、'if v.config_fl23.isChecked()else'')+('竖屏显示、'if v.config_vertical.isChecked()else'')+'关闭无障碍功能。')
        if self.steps.layout() is not None:self.steps.layout().invalidate()
        self.steps.updateGeometry()
        if self.layout() is not None:self.layout().invalidate()
        self.updateGeometry()
        page=v.page_widgets.get('install')
        if page is not None and page.widget() is not None:
            body=page.widget()
            if body.layout() is not None:body.layout().invalidate()
            body.updateGeometry()

    def finished(self,status,success):
        if self.pending is None or status.get('action')!=self.pending:return
        action=self.pending;args=self.pending_args;self.pending=None;self.pending_args=None
        result=status.get('result',{})
        label={'firmware_build':self.build_status,
               'firmware_trust_install':self.trust_status,'firmware_settings_install':self.config_status}.get(action)
        if label:label.show()
        if not success:
            if label:label.setText('此步骤未完成，请查看下方日志。')
        elif action=='firmware_build'and result.get('signed')and result.get('candidate'):
            self.built=dict(path=result['candidate'],options=args);self.configured=False
            self.refresh()
            if self.built and self.upgrading:
                self.go(1)
        elif action=='firmware_trust_install':
            self.trust_status.setText('公钥已写入并读回。继续写配置，随后直接卡刷。')
        elif action=='firmware_settings_install'and result.get('phase')=='SETTINGS_PREPARED_FOR_CARD':
            self.configured=True
            self.config_status.setText('配置已保存。拔 USB，保持开机，直接在相机菜单卡刷；重启后须重写配置。')
        self.window.select_page('install');self.refresh()
