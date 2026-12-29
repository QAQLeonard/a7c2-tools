"""Power confirmations and progress display; no camera or driver is touched."""
import io
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from contextlib import redirect_stdout

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')
from PySide6 import QtCore, QtWidgets as W
from desktopapp import jobs, worker
from desktopapp.platforms import usb_drivers as drivers
from desktopapp.window import Window
from looktool.power import require_power


class PowerProgressTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = W.QApplication.instance() or W.QApplication([])

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        env = patch.dict(os.environ, {'A7C2_DESKTOP_DATA': str(self.root / 'app')})
        env.start()
        self.addCleanup(env.stop)
        # An outdated action mock must never fall through to a real process.
        for owner, method in ((QtCore.QProcess,'start'), (drivers,'prepare'),
                              (drivers,'install'), (drivers,'elevate_request')):
            guard = patch.object(owner, method, side_effect=AssertionError('offline UI test'))
            guard.start()
            self.addCleanup(guard.stop)

    def window(self):
        value = Window()
        value.timer.stop()
        def close():
            value.process = None
            value.close()
        self.addCleanup(close)
        return value

    def test_confirmation_does_not_invent_a_battery_percentage(self):
        value = require_power(confirmed=True)
        self.assertIsNone(value.get('battery_percent'))
        self.assertEqual(value, {'confirmed': True})
        for charge in (None, 0, 49, 101):
            with self.assertRaises(ValueError):
                require_power(charge)
        self.assertEqual(require_power(82)['battery_percent'], 82)

    def test_audition_cleanup_has_dedicated_confirmation_and_cancel_starts_nothing(self):
        window=self.window()
        button=window.findChild(W.QPushButton,'action_sound_prepare_audition')
        self.assertIsNotNone(button)
        with patch.object(W.QMessageBox,'question',return_value=W.QMessageBox.Cancel) as question, \
                patch.object(jobs,'new_job') as job:
            button.click()
            job.assert_not_called()
            self.assertIn('取下电池',question.call_args.args[2])
            self.assertIn('shutter.custom.lease',question.call_args.args[2])
            self.assertEqual(question.call_args.args[-1],W.QMessageBox.Cancel)
        with patch.object(W.QMessageBox,'question',return_value=W.QMessageBox.Yes), \
                patch('desktopapp.window.QtCore.QProcess') as process:
            button.click()
            process.return_value.start.assert_called_once()
        request=json.loads((window.current_job/'request.private.json').read_text(encoding='utf-8'))
        self.assertEqual(request['action'],'sound_prepare_audition')
        self.assertEqual(request['arguments']['workspace'],window.text('sound_work'))
        self.assertIs(request['arguments']['audition_cleanup_confirmed'],True)
        self.assertIs(request['arguments']['power_confirmed'],True)
        self.assertFalse(window.stop.isEnabled())

    def test_firmware_defaults_to_six_looks_without_selecting_files(self):
        from desktopapp import presets
        window = self.window()
        args = window.firmware_args()
        self.assertTrue(window.local_looks.isChecked())
        self.assertTrue(window.local_presets.isChecked())
        self.assertEqual(args['preset_pack'], presets.PACK)
        self.assertEqual(args['looks'], [])
        for slot, name in enumerate(presets.NAMES, 1):
            label = window.findChild(W.QLabel, 'firmwareDefaultLookName%d' % slot)
            self.assertIn(name, label.text())
        window.firmware_look_editor.add_row(5).set_file('old-hidden-selection.a7look')
        self.assertEqual(window.firmware_args()['looks'], [])

    def test_firmware_custom_mode_selects_only_requested_slots(self):
        from desktopapp import presets
        window = self.window()
        window.local_custom_looks.setChecked(True)
        path = presets.catalog()[4]['path']
        window.firmware_look_editor.add_row(5).set_file(path)
        options = window.firmware_args()
        self.assertIsNone(options['preset_pack'])
        self.assertEqual(options['looks'], [dict(slot=5, path=path, name='')])
        window.local_looks.setChecked(False)
        disabled = window.firmware_args()
        self.assertIsNone(disabled['preset_pack'])
        self.assertEqual(disabled['looks'], [])

    def test_look_page_starts_empty_and_supports_sparse_mixed_choices(self):
        from desktopapp import presets
        window=self.window()
        self.assertEqual(window.look_batch_args()['operations'],[])
        first=window.look_editor.add_row(2);first.action.setCurrentIndex(1)
        first.set_file(presets.catalog()[1]['path']);first.name.setText('My CC')
        window.look_editor.add_row(5)
        rows=window.look_batch_args()['operations']
        self.assertEqual([r['slot'] for r in rows],[2,5])
        self.assertEqual(rows[0]['name'],'My CC')
        self.assertEqual(rows[1],dict(slot=5,action='restore'))

    def test_empty_batch_does_not_prompt_power_or_start_a_job(self):
        window=self.window()
        with patch.object(W.QMessageBox,'warning') as warning,patch.object(W.QMessageBox,'question') as question,patch.object(jobs,'new_job') as job:
            window.launch('direct_looks_import',window.look_batch_args())
        warning.assert_called_once();question.assert_not_called();job.assert_not_called()

    def test_batch_button_starts_one_job_and_uses_look_verification_workspace(self):
        from desktopapp import presets
        window=self.window()
        window.look_editor.add_row(4)
        write=window.look_editor.add_row(6);write.action.setCurrentIndex(1);write.set_file(presets.catalog()[5]['path'])
        with patch.object(W.QMessageBox,'question',return_value=W.QMessageBox.Yes) as question,patch('desktopapp.window.QtCore.QProcess'):
            next(b for b in window.buttons if b.objectName()=='action_direct_looks_import').click()
        request=json.loads((window.current_job/'request.private.json').read_text())
        self.assertEqual(request['action'],'direct_looks_import')
        self.assertEqual(len(request['arguments']['operations']),2)
        self.assertEqual(request['arguments']['operations'][0],dict(slot=4,action='restore'))
        self.assertEqual(window.settings['look_direct_work'],request['arguments']['workspace'])
        self.assertIn('未添加的槽位保持原样',question.call_args.args[2])
        self.assertIn('恢复 ST 默认',question.call_args.args[2])
        self.assertTrue(window.camera_operation)
        self.assertFalse(window.stop.isEnabled())

    def test_old_pending_setup_is_preserved_and_never_replayed(self):
        from desktopapp.paths import write_json, data_root
        from desktopapp import presets
        root = self.root / 'pending'
        record = root / 'setup.private.json'
        options = dict(fl23=True, sound=False, vertical=False, looks=[])
        write_json(record, dict(phase='WAIT_RELOAD', options=options))
        before = record.read_bytes()
        write_json(data_root() / 'desktop.json', dict(setup_work=str(root)))
        with patch.object(jobs, 'new_job') as job:
            pending = self.window()
            self.assertIsNone(pending.findChild(W.QPushButton, 'action_setup_all'))
            self.assertEqual(pending.look_editor.values(), [])
            self.assertEqual(pending.firmware_args()['preset_pack'], presets.PACK)
            job.assert_not_called()
        self.assertEqual(record.read_bytes(), before)

    def test_header_has_no_battery_input_and_cancel_opens_no_job(self):
        window = self.window()
        self.assertFalse(hasattr(window, 'battery'))
        self.assertNotIn('battery', window.common())
        with patch.object(W.QMessageBox, 'question', return_value=W.QMessageBox.Cancel) as question, \
             patch.object(jobs, 'new_job') as job:
            window.look_editor.add_row(2)
            window.launch('direct_looks_import', window.look_batch_args())
        self.assertIn('电量充足', question.call_args.args[2])
        job.assert_not_called()

    def test_vertical_off_is_shared_with_firmware_configuration(self):
        window = self.window()
        self.assertNotIn('action_vertical_remove', [b.objectName() for b in window.buttons])
        window.local_vertical.setChecked(False)
        self.assertFalse(window.feature_settings_args()['vertical'])
        self.assertFalse(window.firmware_args()['vertical'])
        window.config_vertical.setChecked(True)
        self.assertTrue(window.firmware_args()['vertical'])
        self.assertTrue(window.feature_settings_args()['vertical'])

    def test_each_write_requires_a_fresh_popup_and_records_confirmation(self):
        window = self.window()
        with patch.object(W.QMessageBox, 'question', return_value=W.QMessageBox.Yes) as question, \
             patch('desktopapp.window.QtCore.QProcess') as process:
            window.look_editor.add_row(2)
            for action, args in [('direct_looks_import', window.look_batch_args()),
                                 ('sound_off', {'workspace': 'offline-mocked'})]:
                window.launch(action, args)
                request = json.loads((window.current_job / 'request.private.json').read_text())
                self.assertTrue(request['arguments']['power_confirmed'])
                self.assertNotIn('battery', request['arguments'])
                window.process = None
        self.assertEqual(question.call_count, 2)
        self.assertEqual(process.return_value.start.call_count, 2)

    def test_worker_keeps_confirmation_without_fake_battery_report_or_duplicate_file(self):
        args = dict(workspace=str(self.root / 'look'), power_confirmed=True,
                    operations=[dict(slot=2, action='restore')])
        with patch('desktopapp.cameraoperations.run', return_value={'phase':'AWAITING_RELOAD'}) as operation, \
                redirect_stdout(io.StringIO()) as output:
            result = worker.run('direct_looks_import', args, self.root)
        operation.assert_called_once_with('direct_looks_import', args, self.root)
        self.assertIs(operation.call_args.args[1]['power_confirmed'], True)
        self.assertNotIn('battery', operation.call_args.args[1])
        self.assertEqual(result['phase'], 'AWAITING_RELOAD')
        self.assertNotIn('Power:', output.getvalue())
        self.assertFalse((self.root/'power-confirmation.private.json').exists())

    def test_missing_confirmation_stops_before_any_camera_dispatch(self):
        for action in jobs.POWER_ACTIONS:
            with self.subTest(action=action), self.assertRaises(ValueError):
                worker.run(action, {}, self.root)

    def test_cancelled_direct_action_keeps_previous_verification_job(self):
        window = self.window()
        window.look_editor.add_row(3)
        previous = dict(look_direct_work='previous-completed-job', look_job_dir='prior-request')
        window.settings.update(previous)
        with patch.object(W.QMessageBox, 'question', return_value=W.QMessageBox.Cancel), \
                patch.object(jobs, 'new_job') as job:
            window.launch('direct_looks_import', window.look_batch_args())
        job.assert_not_called()
        for key, value in previous.items():
            self.assertEqual(window.settings[key], value)

    def test_look_button_starts_write_directly_without_pre_restart_or_verify(self):
        window = self.window()
        window.look_editor.add_row(5)
        with patch.object(W.QMessageBox, 'question', return_value=W.QMessageBox.Yes), \
             patch.object(window, 'show_reload_guide') as reload_popup, \
             patch('desktopapp.window.QtCore.QProcess') as process:
            window.look_button.click()
            request = json.loads((window.current_job / 'request.private.json').read_text())
            self.assertEqual(request['action'], 'direct_looks_import')
            self.assertEqual(request['arguments']['operations'], [dict(slot=5,action='restore')])
            self.assertTrue(request['arguments']['power_confirmed'])
            reload_popup.assert_not_called()
            process.return_value.start.assert_called_once()

    def check_new_recovery_request(self, window, prior):
        before = (prior/'direct.private.json').read_bytes()
        window.settings['factory_direct_work'] = str(prior)
        with patch.object(W.QMessageBox, 'question', return_value=W.QMessageBox.Yes) as question, \
                patch('desktopapp.window.QtCore.QProcess') as process:
            window.factory_button.click()
        question.assert_called_once()
        self.assertIn('随后手动卡刷恢复包', question.call_args.args[2])
        process.return_value.start.assert_called_once()
        request = json.loads((window.current_job / 'request.private.json').read_text())
        self.assertEqual(request['action'], 'usb_restore_version')
        args = request['arguments']
        self.assertEqual(args['workspace'], window.settings['factory_usb_version_work'])
        self.assertNotEqual(args['workspace'], str(prior))
        self.assertNotIn('failed_workspace', args)
        self.assertTrue(args['power_confirmed'])
        self.assertEqual((prior/'direct.private.json').read_bytes(), before)

    def test_main_factory_button_keeps_old_failure_separate(self):
        from desktopapp.paths import write_json
        prior = self.root / 'original-failure'
        write_json(prior/'direct.private.json', dict(mode='factory_reset', phase='NEEDS_REVIEW', journal=[]))
        self.check_new_recovery_request(self.window(), prior)

    def test_cancelled_recovery_preserves_original_selection(self):
        from desktopapp.paths import write_json
        window = self.window()
        prior = self.root / 'previous-recovery'
        record = prior / 'version-restore.private.json'
        write_json(record, dict(phase='AWAITING_CARD_UPDATE'))
        before = record.read_bytes()
        window.settings['factory_usb_version_work'] = str(prior)
        with patch.object(W.QMessageBox, 'question', return_value=W.QMessageBox.Cancel) as question, \
                patch.object(jobs, 'new_job') as new_job:
            window.factory_button.click()
        question.assert_called_once()
        new_job.assert_not_called()
        self.assertEqual(window.settings['factory_usb_version_work'], str(prior))
        self.assertEqual(record.read_bytes(), before)

    def test_windows_first_install_starts_with_drivers_upgrade_with_firmware(self):
        with patch('desktopapp.window.sys.platform', 'win32'), patch.object(W.QDialog, 'open'), \
                patch.object(jobs, 'new_job') as job:
            guide = self.window().install_guide
            for choice, upgrade in ((2, False), (1, True), (0, True)):
                guide.ask_route()
                dialog = guide.choice
                guide.ask_route()
                self.assertIs(guide.choice, dialog)
                dialog.finished.emit(choice)
                self.assertIsNone(guide.choice)
                self.assertEqual(guide.upgrading, upgrade)
                expected = guide.firmware_pane if upgrade else guide.driver_pane
                self.assertIs(guide.steps.currentWidget(), expected.parentWidget())
            guide.pending = 'in-progress'
            guide.ask_route()
            self.assertIsNone(guide.choice)
            job.assert_not_called()
        with patch('desktopapp.window.sys.platform', 'darwin'):
            self.assertIsNone(self.window().install_guide.driver_pane)

    def test_zadig_guide_sits_beside_automatic_driver_install_on_windows(self):
        from desktopapp import zadigguide
        with patch('desktopapp.window.sys.platform', 'win32'):
            window = self.window()
        zadig = window.findChild(W.QPushButton, 'zadig_guide')
        automatic = window.findChild(W.QPushButton, 'action_usb_prepare')
        self.assertTrue(zadig.property('primary'))
        self.assertIs(zadig.parentWidget(), automatic.parentWidget())
        self.assertIn('0336', zadigguide.TEXT); self.assertIn('libusbK', zadigguide.TEXT)
        with patch.object(W.QDialog, 'exec', return_value=0) as shown:
            zadig.click()
        shown.assert_called_once()
        with patch('desktopapp.window.sys.platform', 'darwin'):
            self.assertIsNone(self.window().findChild(W.QPushButton, 'zadig_guide'))

    def test_legacy_factory_verify_stops_before_any_camera_dispatch(self):
        from desktopapp.paths import write_json
        prior = self.root / 'factory'
        record = prior / 'direct.private.json'
        write_json(record, dict(mode='factory_reset', phase='AWAITING_RELOAD'))
        before = record.read_bytes()
        with patch('desktopapp.cameraoperations.run') as camera, \
                self.assertRaisesRegex(ValueError, '不能继续旧恢复流程'):
            worker.run('direct_verify', dict(workspace=str(prior)), self.root)
        camera.assert_not_called()
        self.assertEqual(record.read_bytes(), before)

    def test_completed_old_task_does_not_redirect_new_restore_to_verification(self):
        from desktopapp.paths import write_json
        completed = self.root / 'completed'
        write_json(completed/'direct.private.json', dict(mode='factory_reset',phase='AWAITING_RELOAD',
                   resume_from=str(self.root/'old-failure')))
        self.check_new_recovery_request(self.window(), completed)

    def test_restore_after_loaded_recovery_starts_fresh_request(self):
        from desktopapp.paths import data_root,write_json
        work=data_root()/'work';old=work/'old-failure';loaded=work/'loaded-recovery'
        identity=dict(model='ILCE-7CM2',usb_serial_sha256='test-body')
        write_json(old/'direct.private.json',dict(mode='factory_reset',phase='NEEDS_REVIEW',identity=identity,
            journal=[dict(event='native_intent',mode=2)]))
        write_json(loaded/'direct.private.json',dict(mode='factory_reset',phase='LOADED',identity=identity,
            resume_from=str(old),readonly_after_reload_verified=True,physical_checks_accepted=False))
        before=(old/'direct.private.json').read_bytes()
        self.check_new_recovery_request(self.window(), loaded)
        self.assertEqual((old/'direct.private.json').read_bytes(), before)

    def test_version_preparation_never_reports_full_recovery_or_replays(self):
        window = self.window()
        window.settings['factory_usb_version_work'] = str(self.root)
        record = self.root / 'version-restore.private.json'
        with patch.object(jobs, 'new_job') as job:
            for value, expected in [('{"phase":"AWAITING_CARD_UPDATE"}', '机身程序尚未恢复'),
                                    ('{"phase":"NEEDS_REVIEW_NO_AUTOMATIC_REPLAY"}', '不要重复未知写入'),
                                    ('[]', '完成版本准备后'), ('{', '完成版本准备后')]:
                record.write_text(value)
                window.refresh_factory_controls()
                self.assertIn(expected, window.factory_status.text())
                self.assertEqual(record.read_text(), value)
            job.assert_not_called()

    def test_live_log_streams_partial_utf8_without_duplicates(self):
        path = self.root / 'log'
        tail = drivers.LiveLog(path)
        text = '正在卸载相机驱动\n'
        raw = text.encode('utf-8')
        output = io.StringIO()
        with redirect_stdout(output):
            path.write_bytes(raw[:5])
            tail.forward()
            with path.open('ab') as stream:
                stream.write(raw[5:])
            tail.forward()
            tail.forward(final=True)
        self.assertEqual(output.getvalue(), text)

    def test_driver_output_decode_and_raw_record(self):
        message = '驱动卸载完成'
        self.assertEqual(drivers.decode_windows_output(message.encode('utf-8')), message)
        self.assertEqual(drivers.decode_windows_output(message.encode('utf-16')), message)
        result = SimpleNamespace(stdout=message.encode('utf-8'), stderr=b'', returncode=0)
        with patch.object(drivers.subprocess, 'run', return_value=result) as command:
            drivers.run_pnputil(['/scan-devices'], log_dir=self.root)
        self.assertEqual(command.call_args.kwargs['timeout'], 180)
        self.assertEqual(next(self.root.glob('*stdout.raw')).read_bytes(), message.encode('utf-8'))

    def test_finished_worker_clears_busy_indicator_even_without_signal(self):
        window = self.window()
        window.current_job = jobs.new_job('driver_uninstall', {})
        (window.current_job / 'status.private.json').write_text('{"phase":"SUCCEEDED"}')
        process = Mock()
        process.state.return_value = QtCore.QProcess.NotRunning
        process.exitCode.return_value = 0
        window.process = process
        window.progress.setRange(0, 0)
        with patch.object(W.QMessageBox, 'information') as notice:
            window.poll_job()
            window.poll_job()
        notice.assert_called_once()
        self.assertIsNone(window.process)
        self.assertEqual(window.progress.value(), 100)
        self.assertIn('驱动卸载步骤已结束', window.status.text())

    def test_bad_completion_preserves_record_clears_busy_and_never_advances_guide(self):
        window = self.window()
        guide = window.install_guide
        action = 'firmware_build'
        for text in (None, '{', 'null', '[]', '{"phase":"SUCCEEDED","result":null}',
                     '{"phase":"SUCCEEDED","result":{"phase":[]}}',
                     '{"phase":"SUCCEEDED","result":{"signed":true}}',
                     '{"phase":"SUCCEEDED","action":"other","result":{}}'):
            with self.subTest(text=text), patch.object(window, 'show_reload_guide') as popup:
                window.current_job = jobs.new_job(action, {})
                path = window.current_job/'status.private.json'
                if text is None:
                    path.unlink()
                else:
                    path.write_text(text)
                guide.pending = action
                window.process = Mock()
                window.progress.setRange(0,0)
                window.finished(0, None)
                window.finished(0, None)
                self.assertIsNone(window.process)
                self.assertIsNone(guide.pending)
                self.assertIsNone(guide.built)
                self.assertEqual(window.progress.value(), 0)
                self.assertIn('操作停止', window.status.text())
                popup.assert_not_called()
                self.assertEqual(path.read_text() if path.exists() else None, text)

    def test_completion_rejects_matching_files_for_a_different_pending_action(self):
        window = self.window()
        for wrong in ('sound_import', '', '  '):
            with self.subTest(action=wrong):
                job = jobs.new_job('firmware_build', {})
                (job/'request.private.json').write_text(json.dumps(dict(action=wrong)))
                (job/'status.private.json').write_text(json.dumps(dict(
                    phase='SUCCEEDED', action=wrong, result=dict(message='unexpected'))))
                window.current_job = job
                window.install_guide.pending = 'firmware_build'
                window.process = Mock()
                window.finished(0, None)
                self.assertIsNone(window.install_guide.pending)
                self.assertIsNone(window.process)
                self.assertEqual(window.progress.value(), 0)
                self.assertIn('操作停止', window.status.text())
                if not wrong.strip():
                    self.assertEqual(jobs.completion(job)['phase'], 'FAILED')

    def test_completion_rejects_invalid_success_fields(self):
        for action, result in (
                ('sound_volume', {'volume_gain_db': 'loud'}),
                ('sound_import', {'volume_gain_db': True}),
                ('sound_volume', {'volume_gain_db': float('nan')}),
                ('sound_import', {'volume_gain_db': 10**400}),
                ('firmware_trust_verify', {}),
                ('firmware_build', {'baseline': ['bad']}),
                ('firmware_build', {'signed': 'no', 'candidate': 'bad'})):
            with self.subTest(action=action, result=result):
                job = jobs.new_job(action, {})
                (job/'status.private.json').write_text(json.dumps(dict(
                    phase='SUCCEEDED', action=action, result=result)))
                self.assertEqual(jobs.completion(job)['phase'], 'FAILED')

    def test_waiting_reload_popup_is_after_worker_cleanup_and_never_accepts_photos(self):
        for action, phase, mode in (('direct_looks_import','AWAITING_RELOAD','install_all'),
                                    ('setup_all','WAIT_RELOAD','install_all'),
                                    ('direct_fl23_enable','AWAITING_RELOAD','fl23_enable'),
                                    ('restore','RESTORED_AWAITING_RELOAD','restore'),
                                    ('sound_on','written',None),
                                    ('sound_install','installed_cold_test_pending',None)):
            with self.subTest(action=action):
                window = self.window()
                window.current_job = jobs.new_job(action, {})
                (window.current_job / 'status.private.json').write_text(json.dumps(dict(
                    phase='SUCCEEDED', action=action, result=dict(phase=phase, mode=mode))))
                window.process = Mock()
                def dialog(**kwargs):
                    self.assertIsNone(window.process)
                    self.assertFalse(hasattr(window, 'fl23_accept'))
                    self.assertEqual(kwargs, dict(mode=action if action.startswith('sound_') else mode))
                with patch.object(window, 'show_reload_guide', side_effect=dialog) as popup:
                    window.finished(0, None)
                    window.finished(0, None)
                popup.assert_called_once()
                self.assertIn('读写已结束', window.status.text())
                self.assertEqual(window.progress.value(), 100)
                status = json.loads((window.current_job / 'status.private.json').read_text())
                self.assertEqual(status['result'], dict(phase=phase, mode=mode))

    def test_failed_or_already_loaded_job_does_not_prompt_power_removal(self):
        for phase, code in (('FAILED', 2), ('SUCCEEDED', 0)):
            window = self.window()
            window.current_job = jobs.new_job('direct_fl23_enable', {})
            (window.current_job / 'status.private.json').write_text(json.dumps(dict(
                phase=phase, action='direct_fl23_enable', result=dict(phase='LOADED'))))
            window.process = Mock()
            with patch.object(window, 'show_reload_guide') as popup:window.finished(code, None)
            popup.assert_not_called()

    def test_audition_and_save_prerequisites_popup_after_process_exit_exactly_once(self):
        for action,phase in (('sound_audition','temporary_pcm_registered_cold_reload_required_after_test'),
                ('sound_install','sound_conversion_required')):
            with self.subTest(phase=phase):
                window=self.window()
                window.current_job=jobs.new_job(action,{})
                (window.current_job/'status.private.json').write_text(json.dumps(dict(
                    phase='SUCCEEDED',action=action,result=dict(phase=phase))))
                window.process=Mock()
                def popup(*args):
                    self.assertIsNone(window.process)
                    self.assertIn('试听' if action=='sound_audition' else '保存尚未开始',args[1])
                    self.assertIn('保持相机开机' if action=='sound_audition' else '本次没有',args[2])
                with patch.object(W.QMessageBox,'information',side_effect=popup) as notice, \
                     patch.object(window,'show_reload_guide') as cold:
                    window.finished(0,None)
                    window.finished(0,None)
                    notice.assert_called_once()
                    cold.assert_not_called()
                self.assertIn('试听已准备好' if action=='sound_audition' else '等待操作',window.status.text())

    def test_reload_guide_has_order_wait_and_readonly_explanation(self):
        from desktopapp import reloadguide
        text = reloadguide.text(mode='fl23_enable')
        steps = ['1. 拔掉相机 USB', '2. 等待相机存取灯停止闪烁', '3. 将相机电源拨到 OFF',
                 '4. 取下电池', '5. 装回电池并开机']
        self.assertEqual(sorted(text.index(step) for step in steps), [text.index(step) for step in steps])
        self.assertIn('至少等待 1 分钟', text)
        self.assertIn('重开后即可', text)
        self.assertIn('无需在软件中记录完成', text)
        self.assertIn('临时试听音效会消失', reloadguide.text(mode='sound_install'))
        self.assertIn('不自动续写旧任务', reloadguide.text(mode='resource_reload'))

    def test_names_only_pause_shows_exact_instructions_and_never_claims_installed(self):
        from desktopapp import reloadguide
        window=self.window();window.current_job=jobs.new_job('setup_all',{})
        (window.current_job/'status.private.json').write_text(json.dumps(dict(phase='SUCCEEDED',action='setup_all',
            result=dict(phase='WAIT_RESOURCE_RELOAD',mode='install_all'))))
        window.process=Mock()
        with patch.object(window,'show_reload_guide') as popup:window.finished(0,None)
        popup.assert_called_once_with(mode='resource_reload')
        self.assertEqual(window.progress.value(),40)
        self.assertIn('程序尚未写入',window.status.text())
        text=reloadguide.text(mode='resource_reload')
        self.assertIn('先不用拍照',text);self.assertIn('不重复写名称',text)


if __name__ == '__main__':
    unittest.main()
