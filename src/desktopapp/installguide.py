"""Compact installation guide sharing the original driver and firmware panels."""
from copy import deepcopy
from pathlib import Path
import sys
from PySide6 import QtCore,QtWidgets as W
from . import i18n


class StepStack(W.QWidget):
    """Only the visible page participates in the content layout."""
    def __init__(self):
        super().__init__();self._pages=[];self._index=0
        layout=W.QVBoxLayout(self);layout.setContentsMargins(0,0,0,0)
        layout.setSpacing(0);layout.setAlignment(QtCore.Qt.AlignTop)

    def addWidget(self,page):
        self.layout().addWidget(page);self._pages.append(page)
        page.setVisible(len(self._pages)==1)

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
        self.progress=W.QLabel();self.progress.setProperty('section',True)
        outer.addWidget(self.progress)
        self.steps=StepStack();self.steps.setSizePolicy(W.QSizePolicy.Preferred,W.QSizePolicy.Maximum)
        outer.addWidget(self.steps)
        self.driver_pane=None;self.driver_status=None;self.driver_button=None
        if sys.platform!='darwin':
            self.driver_pane=self.pane()
            self.driver_status=self.note(self.driver_pane,'');self.driver_status.hide()
        self.firmware_pane=self.pane()
        self.build_status=self.note(self.firmware_pane,'');self.build_status.hide()
        p=self.pane('guide.trust_title','guide.trust_detail')
        self.trust_status=self.note(p,'guide.trust_status')
        self.trust_button=self.button(p,'trust.install',lambda:self.run('firmware_trust_install',dict(workspace=window.work('trust-install'))),True)
        self.trust_restore_button=self.button(p,'trust.restore',window.restore_trust)
        p=self.pane('guide.config_title','guide.config_detail')
        self.config_summary=self.note(p,'')
        self.config_button=self.button(p,'guide.config_install',lambda:self.run('firmware_settings_install',window.feature_settings_args()),True)
        self.card_instructions=self.note(p,'guide.card_instructions')
        self.card_instructions.setProperty('callout',True)
        self.config_status=self.note(p,'guide.config_pending')
        navigation=W.QHBoxLayout();navigation.setProperty('fill',True);navigation.setSpacing(8)
        self.back=self.button(navigation,'guide.back',lambda:self.go(self.steps.currentIndex()-1))
        navigation.addStretch()
        self.next=self.button(navigation,'guide.next',lambda:self.go((self.steps.currentIndex()+1)%self.steps.count()),True)
        outer.addLayout(navigation)
        self.go(0)

    def pane(self,title=None,detail=None):
        page=W.QWidget();layout=W.QVBoxLayout(page)
        layout.setContentsMargins(0,6,0,0);layout.setSpacing(8)
        layout.setAlignment(QtCore.Qt.AlignTop)
        if title:
            heading=i18n.bind(W.QLabel(),title);heading.setProperty('section',True);layout.addWidget(heading)
        if detail:self.note(layout,detail)
        self.steps.addWidget(page);return layout

    def note(self,layout,text):
        label=i18n.bind(W.QLabel(),text);label.setWordWrap(True);layout.addWidget(label);return label

    def button(self,layout,text,callback,primary=False):
        button=i18n.bind(W.QPushButton(),text);button.setProperty('primary',primary)
        button.clicked.connect(callback);layout.addWidget(button)
        return button

    def bind(self):
        v=self.window
        # Reparent the existing widgets; fields, actions and sidebar remain shared.
        for index,host in (('drivers',self.driver_pane),('firmware',self.firmware_pane)):
            if host is None:continue
            home=v.page_widgets[index].widget().layout()
            column=home.itemAt(0).widget()
            placeholder=W.QWidget();W.QVBoxLayout(placeholder)
            self.panels.append((home,host,column,placeholder))
            self.constraints[id(column)]=column.layout().sizeConstraint()
        if self.driver_pane is not None:
            self.driver_button=v.page_widgets['drivers'].findChild(W.QPushButton,'action_usb_prepare')
        self.build_button=v.page_widgets['firmware'].findChild(W.QPushButton,'action_firmware_build')
        for button,action,args in ((self.driver_button,'usb_prepare',v.common),
                                  (self.build_button,'firmware_build',v.firmware_args)):
            if button is None:continue
            button.clicked.disconnect()
            button.clicked.connect(lambda _checked=False,a=action,f=args:self.run_original(a,f))
        for name in ('fl23','wb','sound','looks','vertical','ssh'):
            getattr(v,'local_'+name).toggled.connect(self.refresh)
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
            W.QMessageBox.information(self,i18n.t('guide.check_options'),str(error));return
        if self.window.pages.currentWidget() is self.window.page_widgets['install']:self.run(action,args)
        else:self.window.launch(action,args)

    def run(self,action,args):
        if action=='firmware_build':self.built=None;self.configured=False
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
        i18n.bind(self.progress,'guide.progress',step=index+1,total=self.steps.count())
        self.back.setVisible(index>0)
        i18n.bind(self.next,'guide.restart' if index==self.steps.count()-1 else 'guide.next')
        self.steps.layout().invalidate();self.steps.updateGeometry()
        self.layout().invalidate();self.updateGeometry();self.refresh()

    def resizeEvent(self,event):
        super().resizeEvent(event)
        if self.bound and event.size().width()!=event.oldSize().width():
            QtCore.QTimer.singleShot(0,self.relayout)  # Text re-wraps at a new width.

    def relayout(self):
        """Re-fit after a borrowed page column changes height (e.g. "Choose looks" opens the editor).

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
        if self.built and (self.built.get('options')!=self.options() or not Path(self.built.get('path','')).is_file()):
            self.built=None;self.configured=False
            i18n.bind(self.build_status,'guide.build_stale');self.build_status.show()
            i18n.bind(self.config_status,'guide.config_stale')
        # Preview navigation has no completion or device prerequisites.
        self.back.setEnabled(True);self.next.setEnabled(True)
        self.trust_button.setEnabled(idle and v.trust_install_button.isEnabled())
        self.trust_restore_button.setEnabled(idle)
        self.config_button.setEnabled(idle)
        i18n.bind(self.config_summary,self.summary)

    def summary(self):
        v=self.window
        items=[i18n.t(key)for key,box in (('guide.item_fl23',v.config_fl23),('guide.item_vertical',v.config_vertical))if box.isChecked()]
        return i18n.t('guide.config_summary',items=i18n.t('guide.item_separator').join(items+[i18n.t('guide.item_voice')]))

    def finished(self,status,success):
        if self.pending is None or status.get('action')!=self.pending:return
        action=self.pending;args=self.pending_args;self.pending=None;self.pending_args=None
        result=status.get('result',{})
        label={'usb_prepare':self.driver_status,'firmware_build':self.build_status,
               'firmware_trust_install':self.trust_status,'firmware_settings_install':self.config_status}.get(action)
        if label:label.show()
        if not success:
            if label:i18n.bind(label,'guide.step_failed')
        elif action=='usb_prepare'and self.driver_status is not None:i18n.bind(self.driver_status,'guide.driver_done')
        elif action=='firmware_build'and result.get('signed')and result.get('candidate'):
            self.built=dict(path=result['candidate'],options=args);self.configured=False
            i18n.bind(self.build_status,'guide.build_done',path=result['candidate'])
        elif action=='firmware_trust_install':
            i18n.bind(self.trust_status,'guide.trust_done')
        elif action=='firmware_settings_install'and result.get('phase')=='SETTINGS_PREPARED_FOR_CARD':
            self.configured=True
            i18n.bind(self.config_status,'guide.config_done')
        self.window.select_page('install');self.refresh()
