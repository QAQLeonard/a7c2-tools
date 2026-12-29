"""Incremental GUI selection and saved-job routing, without camera access."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock,patch

os.environ.setdefault('QT_QPA_PLATFORM','offscreen')
from PySide6 import QtWidgets as W
from desktopapp import jobs,presets
from desktopapp.paths import data_root,write_json
from desktopapp.window import Window


class LookEditorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):cls.app=W.QApplication.instance() or W.QApplication([])

    def setUp(self):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup);self.root=Path(temp.name)
        env=patch.dict(os.environ,A7C2_DESKTOP_DATA=str(self.root/'app'));env.start();self.addCleanup(env.stop)

    def window(self):
        window=Window();window.timer.stop()
        def close():window.process=None;window.close()
        self.addCleanup(close);return window

    def test_explicit_swap_preserves_both_files_and_emits_once(self):
        from desktopapp.lookeditor import LookEditor
        editor=LookEditor(for_firmware=True,write_only=True)
        self.addCleanup(editor.close)
        editor.set_slots(range(1,19))
        rows=[dict(slot=i,action='write',name=f'Look {i}',path=str(self.root/f'{i}.a7look'))
              for i in (6,2,12,18)]
        editor.set_operations(rows)
        six,two,twelve,last=editor.rows
        self.assertTrue(six.swap.isHidden())
        self.assertFalse(last.swap.isHidden())
        events=[]
        editor.changed.connect(lambda:events.append(editor.values()))
        menu=last.swap.menu()
        menu.aboutToShow.emit()
        self.assertEqual([item.text() for item in menu.actions()[:2]],['互换槽位 2 · Look 2','互换槽位 6 · Look 6'])
        menu.actions()[0].trigger()
        swapped=[rows[0],dict(rows[1],slot=18),rows[2],dict(rows[3],slot=2)]
        self.assertEqual(events,[swapped])
        self.assertEqual(editor.errors(),[])
        self.assertEqual(editor.swap_targets(two),[last,six])
        editor.swap_slots(two,last)
        self.assertEqual(editor.values(),rows)
        editor.set_slots(range(1,13))
        editor.swap_slots(last,two)
        self.assertTrue(last.swap.isHidden())
        self.assertEqual(editor.values(),rows)
        self.assertTrue(editor.errors())
        editor.set_slots(range(1,19))
        twelve.slot.setValue(18)
        self.assertFalse(editor.swap_targets(last))
        self.assertTrue(editor.errors())

    def test_dial_move_is_explicit_and_rechecks_the_draft(self):
        from desktopapp.lookeditor import LookEditor
        editor=LookEditor(for_firmware=True,write_only=True)
        self.addCleanup(editor.close)
        editor.set_slots(range(1,19))
        rows=[dict(slot=i,action='write',name=f'Look {i}',path=str(self.root/f'{i}.a7look'))
              for i in (7,18)]
        editor.set_operations(rows)
        first,last=editor.rows
        self.assertFalse(last.swap.isHidden())
        self.assertFalse(editor.dial_hint.isHidden())
        events=[]
        editor.changed.connect(lambda:events.append(editor.values()))
        menu=last.swap.menu()
        menu.aboutToShow.emit()
        self.assertEqual(len(menu.actions()),6)
        stale=menu.actions()[5]
        first.slot.setValue(6)
        stale.trigger()
        self.assertEqual(len(events),1)
        self.assertEqual(last.slot.value(),18)
        menu.aboutToShow.emit()
        swap=menu.actions()[0]
        first.slot.setValue(5)
        swap.trigger()
        self.assertEqual(last.slot.value(),18)
        menu.aboutToShow.emit()
        move=menu.actions()[-1]
        self.assertIn('移至槽位 6',move.text())
        events.clear()
        move.trigger()
        self.assertEqual(events,[[dict(rows[0],slot=5),dict(rows[1],slot=6)]])
        self.assertTrue(last.swap.isHidden())
        self.assertTrue(editor.dial_hint.isHidden())

    def test_stale_dial_action_never_updates_a_changed_or_removed_row(self):
        from desktopapp.lookeditor import LookEditor
        editor=LookEditor(for_firmware=True,write_only=True)
        self.addCleanup(editor.close)
        editor.set_slots([1,3,7,12])
        row=editor.add_row(12)
        menu=row.swap.menu()
        menu.aboutToShow.emit()
        self.assertEqual(len(menu.actions()),2)
        action=menu.actions()[0]
        row.slot.setValue(7)
        action.trigger()
        self.assertEqual(row.slot.value(),7)
        menu.aboutToShow.emit()
        action=menu.actions()[0]
        editor.set_slots([3,7,12])
        action.trigger()
        self.assertEqual(row.slot.value(),7)
        editor.remove_row(row)
        action.trigger()
        self.assertEqual(editor.values(),[])

    def pending(self,phase='AWAITING_RELOAD'):
        root=data_root()/'work'/'looks-pending'
        operations=[dict(slot=4,action='restore'),dict(presets.catalog()[5],action='write')]
        operations[1]['name']='Custom GR'
        state=dict(mode='install_all',phase=phase,bundle_options=dict(
            slot_operations=operations,looks=[{k:v for k,v in operations[1].items() if k!='action'}],reset_slots=[4]))
        write_json(root/'direct.private.json',state)
        write_json(data_root()/'desktop.json',dict(look_direct_work=str(root)))
        return root,state

    def test_empty_default_ignores_old_prefilled_six_paths(self):
        write_json(data_root()/'desktop.json',{f'look_batch_file_{i}':'old.a7look' for i in range(1,7)})
        window=self.window();self.assertEqual(window.look_editor.values(),[])
        self.assertFalse(window.look_button.isEnabled())
        row=window.look_editor.add_row();self.assertEqual(row.value(),dict(slot=1,action='restore'))
        self.assertTrue(window.look_button.isEnabled())
        self.assertIn('自订 2、3、4、5、6',window.look_editor.preserved.text())

    def test_invalid_historical_look_record_keeps_window_usable_and_preserves_evidence(self):
        for value in (None,[],True,'invalid'):
            with self.subTest(value=value):
                root=self.root/('invalid-'+str(value))
                record=root/'direct.private.json'
                write_json(record,value)
                original=record.read_bytes()
                write_json(data_root()/'desktop.json',dict(look_direct_work=str(root)))
                window=self.window()
                self.assertEqual(window.look_pending_state()[1]['phase'],'UNREADABLE')
                self.assertEqual(record.read_bytes(),original)
                self.assertIn('未完成任务',window.look_button.text())

    def test_completed_historical_job_with_null_result_keeps_saved_state(self):
        root,state=self.pending('LOADED')
        job=self.root/'null-result-job'
        write_json(job/'request.private.json',dict(action='direct_verify',arguments=dict(workspace=str(root))))
        write_json(job/'status.private.json',dict(action='direct_verify',phase='SUCCEEDED',result=None))
        write_json(data_root()/'desktop.json',dict(look_direct_work=str(root),look_job_dir=str(job)))
        window=self.window()
        self.assertIsNone(window.look_pending_state())
        self.assertTrue(window.look_editor.isEnabled())

    def test_browse_remembers_directory_for_the_next_empty_field(self):
        window=self.window()
        selected=self.root/'chosen';selected.mkdir()
        output=window.fields['firmware_output'];output.clear()
        with patch.object(W.QFileDialog,'getExistingDirectory',return_value=str(selected)):
            window.browse(output,'directory','All files (*)')
        source=window.fields['firmware_source'];source.clear()
        with patch.object(W.QFileDialog,'getOpenFileName',return_value=('',''))as choose:
            window.browse(source,'file','Sony firmware (*.DAT)')
        self.assertEqual(choose.call_args.args[2],str(selected))
        saved=json.loads((data_root()/'desktop.json').read_text(encoding='utf-8'))
        self.assertEqual(saved['last_browse_directory'],str(selected))

    def test_unknown_api_work_blocks_new_gui_submissions_and_preserves_unsent_rows(self):
        for key in ('look_direct_work','ssh_look_work'):
            with self.subTest(key=key):
                root=self.root/key
                state=dict(schema='a7c2-camera-api-job/1',mode='install_all',phase='NEEDS_REVIEW',
                    pending=dict(operation='look',arguments=[6,'Last']))
                write_json(root/'command.private.json',state)
                write_json(data_root()/'desktop.json',{key:str(root)})
                window=self.window();window.look_editor.add_row(3)
                before=window.look_editor.values();window.refresh_look_controls()
                self.assertEqual(window.look_pending_state(),(str(root),state))
                self.assertEqual(window.look_editor.values(),before)
                with patch.object(window,'launch')as launch,patch.object(W.QMessageBox,'warning'), \
                        patch('desktopapp.window.QtGui.QDesktopServices.openUrl'):
                    window.launch_look_changes()
                launch.assert_not_called()
                self.assertEqual(json.loads((root/'command.private.json').read_text()),state)

    def test_known_api_batch_results_allow_a_new_gui_plan(self):
        for phase in ('REJECTED','PARTIALLY_APPLIED','ROLLED_BACK','AWAITING_RELOAD'):
            with self.subTest(phase=phase):
                root=self.root/phase
                write_json(root/'command.private.json',dict(schema='a7c2-camera-api-job/1',phase=phase))
                write_json(data_root()/'desktop.json',dict(look_direct_work=str(root)))
                window=self.window();window.look_editor.add_row(6);window.refresh_look_controls()
                self.assertIsNone(window.look_pending_state())
                self.assertTrue(window.look_editor.isEnabled())
                with patch.object(window,'launch')as launch:window.launch_look_changes()
                self.assertEqual(launch.call_args.args[0],'direct_looks_import')

    def test_eighteen_custom_looks_can_scroll_to_the_final_row(self):
        window=self.window();window.resize(960,730)
        window.local_slot_count.setCurrentIndex(window.local_slot_count.findData(18))
        window.local_custom_looks.setChecked(True)
        for slot in range(1,19):window.firmware_look_editor.add_row(slot)
        window.select_page('firmware');window.show();self.app.processEvents()
        scroll=window.page_widgets['firmware']
        self.assertGreater(scroll.verticalScrollBar().maximum(),0)
        scroll.ensureWidgetVisible(window.firmware_look_editor.rows[-1])
        self.app.processEvents()
        self.assertGreater(scroll.verticalScrollBar().value(),0)

    def test_target_file_and_name_stay_together_and_duplicates_block_submission(self):
        window=self.window();one=window.look_editor.add_row(2);two=window.look_editor.add_row(4)
        two.slot.setValue(2)
        self.assertIn('同一槽位只能添加一个操作',' '.join(window.look_editor.errors()))
        self.assertFalse(window.look_button.isEnabled())
        two.slot.setValue(4)
        one.action.setCurrentIndex(1)
        self.assertFalse(window.look_button.isEnabled())
        one.set_file(presets.catalog()[1]['path']);one.name.setText('My CC')
        self.assertTrue(window.look_button.isEnabled())
        self.assertEqual(window.look_editor.values()[0]['name'],'My CC')
        self.assertEqual(one.details.currentIndex(),1)
        self.assertEqual(one.file.parentWidget(),one.name.parentWidget())
        self.assertNotIn('P:',one.file.text())
        window.look_editor.remove_row(one)
        self.assertEqual(window.look_editor.values(),[dict(slot=4,action='restore')])
        two.slot.setValue(2)
        self.assertFalse(window.look_editor.errors())
        self.assertEqual(window.look_editor.values(),[dict(slot=2,action='restore')])

    def test_maximum_items_follow_six_twelve_or_eighteen_slots(self):
        for count in (6,12,18):
            with self.subTest(count=count):
                window=self.window()
                window.look_editor.set_slots(range(1,count+1))
                for _ in range(count):window.look_editor.add_row()
                self.assertEqual([r['slot'] for r in window.look_editor.values()],list(range(1,count+1)))
                self.assertTrue(all(r['action']=='restore' for r in window.look_editor.values()))
                self.assertFalse(window.look_editor.add.isEnabled())

    def test_written_plan_does_not_lock_new_operations_or_require_verify(self):
        root,state=self.pending();window=self.window()
        self.assertTrue(window.look_editor.isEnabled())
        self.assertIsNone(window.look_pending_state())
        self.assertEqual(window.look_editor.values(),[])
        self.assertFalse(hasattr(window,'look_accept'))
        self.assertFalse(window.pages.widget(4).findChildren(W.QPushButton,'action_direct_verify'))
        window.look_editor.add_row(2)
        with patch.object(W.QMessageBox,'question',return_value=W.QMessageBox.Yes),patch('desktopapp.window.QtCore.QProcess'):
            window.look_button.click()
        request=json.loads((window.current_job/'request.private.json').read_text())
        self.assertEqual(request['action'],'direct_looks_import')
        self.assertNotEqual(request['arguments']['workspace'],str(root))

    def test_resource_pause_preserves_selection_without_unsupported_resume(self):
        for phase in ('WAIT_RESOURCE_RELOAD','AWAITING_RESOURCE_RELOAD','RESOURCE_RELOAD_VERIFIED'):
            root,state=self.pending(phase);window=self.window()
            before=(root/'direct.private.json').read_bytes()
            self.assertEqual(window.look_editor.values(),state['bundle_options']['slot_operations'])
            with patch.object(W.QMessageBox,'warning') as warning,patch.object(jobs,'new_job') as job, \
                    patch('desktopapp.window.QtGui.QDesktopServices.openUrl') as opened:
                window.look_button.click()
                warning.assert_called_once()
                self.assertIn('无法续写',warning.call_args.args[2])
                job.assert_not_called()
                self.assertEqual(Path(opened.call_args.args[0].toLocalFile()),root)
            self.assertEqual((root/'direct.private.json').read_bytes(),before)
            self.assertFalse(window.look_editor.isEnabled())

    def test_unknown_failed_result_never_creates_a_fresh_write(self):
        root,state=self.pending('NEEDS_REVIEW');state['error']='unknown program result'
        write_json(root/'direct.private.json',state);window=self.window()
        with patch.object(jobs,'new_job') as new,patch.object(W.QMessageBox,'warning') as warning, \
                patch('desktopapp.window.QtGui.QDesktopServices.openUrl'):
            window.look_button.click()
        new.assert_not_called();warning.assert_called_once()

    def test_proven_read_only_failure_keeps_plan_editable_for_explicit_retry(self):
        root,state=self.pending('NEEDS_REVIEW')
        state.update(failed_during='READING',journal=[],error='USB unavailable before reads')
        write_json(root/'direct.private.json',state);before=(root/'direct.private.json').read_bytes()
        window=self.window();self.assertTrue(window.look_editor.isEnabled())
        self.assertIn('上次未写入',window.look_button.text())
        with patch.object(W.QMessageBox,'question',return_value=W.QMessageBox.Yes),patch('desktopapp.window.QtCore.QProcess'):
            window.look_button.click()
        request=json.loads((window.current_job/'request.private.json').read_text())
        self.assertEqual(request['action'],'direct_looks_import')
        self.assertNotEqual(request['arguments']['workspace'],str(root))
        self.assertEqual((root/'direct.private.json').read_bytes(),before)

    def test_read_only_retry_needs_complete_native_cleanup_and_no_write_intent(self):
        from desktopapp.lookbatch import read_only_failure
        base=dict(phase='NEEDS_REVIEW',failed_during='PLANNED',journal=[
            dict(event='native_stage_intent',stage='worker.so',mode=0),
            dict(event='native_cleanup_verified',stage='worker.so',mode=0)])
        self.assertTrue(read_only_failure(base))
        self.assertTrue(read_only_failure(dict(base,journal=[
            base['journal'][0],dict(event='native_intent',mode=0,stage='worker.so'),base['journal'][1]])))
        for state in (dict(base,journal=base['journal'][:1]),dict(base,failed_during='WRITING'),
                dict(base,journal=base['journal']+[dict(event='native_intent',mode=1)]),
                dict(base,failed_during=None)):
            self.assertFalse(read_only_failure(state))

    def test_background_result_uses_actual_workspace_even_without_finished_callback(self):
        root,state=self.pending();candidate=self.root/'unused-candidate';job=self.root/'background-job'
        write_json(job/'request.private.json',dict(action='direct_resume_looks',arguments=dict(workspace=str(candidate),failed_workspace=str(root))))
        write_json(job/'status.private.json',dict(phase='SUCCEEDED',action='direct_resume_looks',result=dict(workspace=str(root))))
        write_json(data_root()/'desktop.json',dict(look_direct_work=str(candidate),look_resume_source=str(root),look_job_dir=str(job)))
        window=self.window();self.assertIsNone(window.look_pending_state())
        self.assertTrue(window.look_editor.isEnabled())

    def test_background_completion_is_refreshed_without_restarting_gui(self):
        root,state=self.pending();job=self.root/'background-job'
        write_json(job/'request.private.json',dict(action='direct_looks_import',arguments=dict(workspace=str(root))))
        write_json(job/'status.private.json',dict(phase='RUNNING',action='direct_looks_import'))
        write_json(data_root()/'desktop.json',dict(look_direct_work=str(root),look_job_dir=str(job)))
        window=self.window();self.assertEqual(window.look_pending_state()[1]['phase'],'BACKGROUND_UNCONFIRMED')
        state['phase']='LOADED';write_json(root/'direct.private.json',state)
        write_json(job/'status.private.json',dict(phase='SUCCEEDED',action='direct_looks_import',result=dict(workspace=str(root))))
        window.poll_job()
        self.assertIsNone(window.look_pending_state());self.assertTrue(window.look_editor.isEnabled())
        self.assertEqual(window.look_editor.values(),[])

    def test_optional_old_verification_keeps_new_unsent_operations(self):
        root,state=self.pending('LOADED');window=self.window();window.look_editor.add_row(2)
        window.current_job=jobs.new_job('direct_verify',dict(workspace=str(root)))
        write_json(window.current_job/'status.private.json',dict(action='direct_verify',phase='SUCCEEDED',
            result=dict(mode='install_all',phase='LOADED',workspace=str(root))))
        window.process=Mock();window.finished(0,None)
        self.assertEqual(window.look_editor.values(),[dict(slot=2,action='restore')])

    def test_historical_setup_state_does_not_replace_current_install_controls(self):
        root=self.root/'setup';state=dict(phase='COMPLETE',options=dict(looks=[],fl23=True,sound=False,vertical=False))
        write_json(root/'setup.private.json',state);write_json(data_root()/'desktop.json',dict(setup_work=str(root)))
        window=self.window()
        self.assertTrue(window.trust_install_button.isEnabled())
        self.assertTrue(window.config_install_button.isEnabled())
        self.assertTrue(window.config_fl23.isChecked())
        self.assertEqual(window.feature_settings_args()['fl23'],True)
        self.assertEqual(json.loads((root/'setup.private.json').read_text()),state)

    def test_stale_null_job_records_do_not_break_startup(self):
        """Issue #94: saved records with null/non-object values must not stop the window."""
        root,state=self.pending('NEEDS_REVIEW');job=self.root/'old-job'
        write_json(job/'request.private.json',dict(action='direct_looks_import',arguments=None))
        write_json(job/'status.private.json',dict(phase='SUCCEEDED',action='direct_looks_import',result=None))
        write_json(data_root()/'desktop.json',dict(look_direct_work=str(root),look_job_dir=str(job)))
        self.assertEqual(self.window().look_pending_state()[1]['phase'],'NEEDS_REVIEW')
        for bad in (None,[],'text',dict(phase='NEEDS_REVIEW',bundle_options=None,journal=None,forward_name_build=None,error=None),
                    dict(phase='NEEDS_REVIEW',bundle_options=dict(looks=None,reset_slots=None,slot_operations=[None,'x',dict(slot='2')]))):
            (root/'direct.private.json').write_text(json.dumps(bad),encoding='utf-8')
            window=self.window();pending=window.look_pending_state()
            self.assertIsNotNone(pending)
            if not isinstance(bad,dict):self.assertEqual(pending[1]['phase'],'UNREADABLE')
            self.assertEqual(window.look_editor.values(),[]);self.assertFalse(window.look_editor.isEnabled())


    @patch('desktopapp.paths.time.time_ns',return_value=123)
    def test_unreadable_settings_file_is_kept_aside(self,clock):
        from desktopapp.paths import load_settings
        config=data_root()/'desktop.json';config.parent.mkdir(parents=True,exist_ok=True)
        for text in ('{truncated','null','[1]'):
            config.write_text(text,encoding='utf-8')
            self.assertEqual(load_settings(),{});self.assertFalse(config.exists())
        self.assertEqual(sorted(p.read_text(encoding='utf-8') for p in config.parent.glob('desktop.invalid-*.json')),['[1]','null','{truncated'])

    def test_malformed_phase_cannot_unlock_a_pending_write(self):
        for phase in ([], {}, 1):
            root,state=self.pending(phase)
            window=self.window()
            self.assertEqual(window.look_pending_state()[1]['phase'],'UNREADABLE')
            self.assertFalse(window.look_editor.isEnabled())
            with patch.object(jobs,'new_job') as job, patch.object(W.QMessageBox,'warning'), \
                    patch('desktopapp.window.QtGui.QDesktopServices.openUrl'):
                window.look_button.click()
            job.assert_not_called()


    def test_malformed_journal_is_not_treated_as_read_only(self):
        from desktopapp.lookbatch import read_only_failure
        stage=dict(event='native_stage_intent',stage='a',mode=0)
        for journal in ('x','',False,{},[None],[{}],[1,dict(event='native_stage_intent')],
                        [dict(event='native_intent',mode='1')],[dict(event='native_intent')],
                        [stage,dict(event='native_cleanup_verified',stage='b',mode=0)],
                        [stage,dict(event='native_cleanup_verified',stage='a',mode=2)]):
            self.assertFalse(read_only_failure(dict(phase='NEEDS_REVIEW',failed_during='READING',journal=journal)))
        self.assertTrue(read_only_failure(dict(phase='NEEDS_REVIEW',failed_during='READING',journal=None)))

    def test_invalid_saved_row_never_becomes_a_restore_or_a_partial_retry(self):
        for bad in (dict(slot=True),dict(slot=0),dict(slot=-1),dict(slot=19),dict(slot=2**45),
                    dict(slot=1,action='typo'),dict(slot=2,action=None),dict(slot=1,path=[])):
            with self.subTest(bad=bad):
                root,state=self.pending('NEEDS_REVIEW')
                state.update(failed_during='READING',journal=[])
                state['bundle_options']['slot_operations'].append(bad)
                record=root/'direct.private.json'
                write_json(record,state)
                before=record.read_bytes()
                window=self.window()
                self.assertFalse(window.look_editor.isEnabled())
                self.assertEqual(window.look_editor.values(),[])
                with patch.object(window,'launch') as launch,patch.object(W.QMessageBox,'warning'), \
                        patch('desktopapp.window.QtGui.QDesktopServices.openUrl'):
                    window.launch_look_changes()
                launch.assert_not_called()
                self.assertEqual(record.read_bytes(),before)

    def test_legacy_single_slot_and_reset_lists_must_also_be_valid(self):
        for state in (dict(mode='slot_default',slot='1'),dict(mode='look_import',slot=False),
                      dict(bundle_options=dict(reset_slots=[True])),
                      dict(bundle_options=dict(reset_slots=[2,2])),
                      dict(bundle_options=dict(looks=[dict(slot=2,action='restore')]))):
            with self.assertRaises(ValueError):
                Window.pending_look_operations(self.root,state)
