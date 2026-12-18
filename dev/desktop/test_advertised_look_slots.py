"""Use the actual advertised slots without changing an unsent target."""
import os
from pathlib import Path
import shlex
import tempfile
import unittest
from unittest.mock import Mock,patch

os.environ.setdefault('QT_QPA_PLATFORM','offscreen')
from PySide6 import QtWidgets as W
from desktopapp import cameraapi,cameraoperations,presets,worker
from desktopapp.lookeditor import LookEditor
from desktopapp.usbapi import Connection


class AdvertisedSlotsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):cls.app=W.QApplication.instance() or W.QApplication([])

    def test_seven_slots_can_be_selected_and_old_target_survives_capability_change(self):
        editor=LookEditor();self.addCleanup(editor.close)
        editor.set_slots(list(range(1,8)))
        row=editor.add_row(7);row.action.setCurrentIndex(1)
        row.set_file('example.a7look');row.name.setText('My look')
        before=editor.values()
        self.assertFalse(editor.errors())
        editor.set_slots(list(range(1,7)))
        self.assertEqual(editor.values(),before)
        self.assertIn('7 未启用',' '.join(editor.errors()))
        self.assertEqual(row.slot.value(),7)
        editor.set_slots(list(range(1,8)))
        self.assertEqual(editor.values(),before)
        self.assertFalse(editor.errors())

    def test_empty_capabilities_do_not_restore_the_default_six(self):
        editor=LookEditor();self.addCleanup(editor.close)
        row=editor.add_row(4)
        editor.set_slots([])
        self.assertEqual(row.value()['slot'],4)
        self.assertTrue(editor.errors());self.assertFalse(editor.add.isEnabled())
        self.assertIsNone(editor.add_row())

    def test_down_increases_up_decreases_and_boundary_buttons_follow_the_direction(self):
        editor=LookEditor();self.addCleanup(editor.close)
        editor.set_slots(range(1,19))
        field=editor.add_row().slot
        flags=W.QAbstractSpinBox.StepEnabledFlag
        self.assertEqual(field.value(),1)
        self.assertFalse(field.stepEnabled() & flags.StepUpEnabled)
        self.assertTrue(field.stepEnabled() & flags.StepDownEnabled)
        field.stepUp();self.assertEqual(field.value(),1)
        field.stepDown();self.assertEqual(field.value(),2)
        field.stepUp();self.assertEqual(field.value(),1)
        field.setValue(18)
        self.assertTrue(field.stepEnabled() & flags.StepUpEnabled)
        self.assertFalse(field.stepEnabled() & flags.StepDownEnabled)
        field.stepDown();self.assertEqual(field.value(),18)
        field.stepUp();self.assertEqual(field.value(),17)

    def test_seventh_item_and_saved_plan_use_real_slot_values(self):
        editor=LookEditor();self.addCleanup(editor.close)
        editor.set_slots(list(range(1,8)))
        for _ in range(7):editor.add_row()
        self.assertEqual([row['slot'] for row in editor.values()],list(range(1,8)))
        self.assertFalse(editor.add.isEnabled());self.assertFalse(editor.errors())
        editor.set_slots([2,4,7])
        editor.set_operations([dict(slot=7,action='write',path='seven.a7look',name='Seven')])
        self.assertEqual(editor.values(),[dict(slot=7,action='write',path='seven.a7look',name='Seven')])
        self.assertFalse(editor.errors())
        row=editor.add_row();self.assertEqual(row.value()['slot'],2)

    def test_device_capacity_is_checked_before_any_write(self):
        for slots,allowed in [(list(range(1,7)),False),(list(range(1,8)),True),([],False)]:
            with self.subTest(slots=slots),tempfile.TemporaryDirectory() as tmp:
                channel=Mock();channel.execute_api.side_effect=lambda command,data=None: (
                    dict(api_protocol=2,state='idle',slots=slots,menu_icons_protocol=2)
                    if command.endswith(' info') else dict(state='pending_reload'))
                args=dict(operations=[dict(slot=7,action='restore')],workspace=tmp)
                if allowed:
                    result=cameraoperations.run('direct_looks_import',args,Path(tmp),connection=channel)
                    self.assertEqual(result['available_slots'],slots)
                    self.assertEqual(result['slots'],[7])
                    self.assertEqual(channel.execute_api.call_count,2)
                else:
                    with self.assertRaisesRegex(ValueError,'未启用'):
                        cameraoperations.run('direct_looks_import',args,Path(tmp),connection=channel)
                    self.assertEqual(channel.execute_api.call_count,1)

    def test_invalid_slot_syntax_still_stops_before_connection(self):
        for slot in (0,-1,True,'7',None):
            with self.subTest(slot=slot),self.assertRaises(ValueError):
                cameraoperations.look_rows('direct_looks_import',dict(operations=[dict(slot=slot,action='restore')]))

    def test_fifteenth_slot_stops_the_whole_batch_for_twelve_slots_before_any_write(self):
        source=presets.catalog()[0]['path']
        for action in ('direct_looks_import','ssh_save_looks'):
            with self.subTest(action=action),tempfile.TemporaryDirectory() as tmp:
                channel=Mock()
                channel.execute_api.return_value=dict(api_protocol=2,state='idle',slots=list(range(1,13)),
                    menu_icons_protocol=2,native_photo=True,native_look_protocol=2)
                args=dict(operations=[dict(slot=slot,action='write',path=source)for slot in (1,15)],workspace=tmp)
                with self.assertRaisesRegex(ValueError,'此槽位未启用：15'):
                    cameraoperations.run(action,args,Path(tmp),connection=channel)
                channel.execute_api.assert_called_once_with(cameraapi.COMMAND+' info',None)

    def test_all_twelve_and_eighteen_slots_submit_actual_look_payloads_on_both_transports(self):
        source=presets.catalog()[0]['path']
        title,payload=cameraapi.prepare_look(source)
        for action in ('direct_looks_import','ssh_save_looks'):
            for count in (12,18):
                with self.subTest(action=action,count=count),tempfile.TemporaryDirectory() as tmp:
                    slots=list(range(1,count+1))
                    info=dict(api_protocol=2,state='idle',slots=slots,menu_icons_protocol=2,
                              native_photo=True,native_look_protocol=2)
                    channel=Mock()
                    channel.execute_api.side_effect=lambda command,data=None:(
                        info if command.endswith(' info') else dict(state='pending_reload'))
                    args=dict(operations=[dict(slot=slot,action='write',path=source)for slot in slots],workspace=tmp)
                    result=cameraoperations.run(action,args,Path(tmp),connection=channel)
                    self.assertEqual(result['slots'],slots)
                    calls=channel.execute_api.call_args_list[1:]
                    self.assertEqual(len(calls),count)
                    for slot,call in zip(slots,calls):
                        self.assertEqual(shlex.split(call.args[0]),[cameraapi.COMMAND,'look',str(slot),title])
                        self.assertEqual(call.args[1],payload)

    def test_connect_reuses_camera_and_stock_connect_needs_no_api(self):
        with tempfile.TemporaryDirectory() as tmp:
            camera=Mock();camera.identity={'model':'ILCE-7CM2'}
            camera.__enter__=Mock(return_value=camera);camera.__exit__=Mock(return_value=False)
            for present in (False,True):
                camera.read.return_value=b'api' if present else None
                with patch('looktool.devicesession.Camera',return_value=camera), \
                        patch('desktopapp.usbapi.Connection') as session, \
                        patch('desktopapp.cameraapi.call',return_value={'slots':list(range(1,8))}) as call:
                    result=worker.run('connect',{},Path(tmp))
                    self.assertTrue(result['service_connected'])
                    self.assertEqual(result['available_slots'],list(range(1,8)) if present else [])
                    if present:
                        self.assertIs(session.call_args.kwargs['camera'],camera)
                        self.assertEqual(call.call_args.args[1],'info')
                    else:session.assert_not_called();call.assert_not_called()

    def test_borrowed_usb_session_does_not_reopen_or_close_camera(self):
        with tempfile.TemporaryDirectory() as tmp:
            camera=Mock()
            camera.__exit__=Mock()
            def compile_worker(source,config,output,*args,**kwargs):output.write_bytes(b'worker')
            with patch('looktool.nativebuild.compile_worker',side_effect=compile_worker), \
                    patch('looktool.devicesession.Camera') as factory, \
                    patch('desktopapp.platforms.usb_drivers.prepare') as drivers:
                with Connection(tmp,camera=camera) as channel:self.assertIs(channel.camera,camera)
                factory.assert_not_called();drivers.assert_not_called()
                camera.__exit__.assert_not_called()
                self.assertEqual(channel.blob,b'worker')

