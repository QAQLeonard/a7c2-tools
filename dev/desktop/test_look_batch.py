"""Look-page batches use one simulated session, without unrelated toggles."""
import os
import shlex
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from desktopapp import lookbatch, presets, worker

AVAILABLE = Path(presets.catalog()[0]['path']).is_file()


class LookBatchTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        env=patch.dict(os.environ,{'A7C2_DESKTOP_DATA':str(self.root/'app')})
        env.start();self.addCleanup(env.stop)
        # The current worker no longer goes through DirectJob. Block both
        # transports at the boundary, before driver preparation or USB access.
        for target in ('looktool.direct.DirectJob','desktopapp.platforms.usb_drivers.prepare'):
            guard=patch(target,side_effect=AssertionError('unexpected device access'))
            guard.start();self.addCleanup(guard.stop)
        connection=patch('desktopapp.usbapi.Connection')
        self.factory=connection.start();self.addCleanup(connection.stop)
        self.channel=self.factory.return_value.__enter__.return_value
        self.calls=[]
        self.slots=list(range(1,7))
        def execute(command,payload):
            _,operation,*args=shlex.split(command)
            self.calls.append((operation,args,payload))
            if operation=='info':
                return dict(state='idle',api_protocol=2,slots=self.slots,native_photo=True,
                            native_look_protocol=2,menu_icons_protocol=2)
            self.assertEqual(operation,'look')
            self.assertTrue(payload)
            return dict(state='pending_reload')
        self.channel.execute_api.side_effect=execute

    def assert_batch(self,result,slots):
        self.factory.assert_called_once()
        self.factory.return_value.__enter__.assert_called_once()
        self.factory.return_value.__exit__.assert_called_once()
        self.assertEqual([op for op,_,_ in self.calls],['info']+['look']*len(slots))
        self.assertEqual([int(args[0]) for _,args,_ in self.calls[1:]],slots)
        self.assertEqual(result['slots'],slots)
        self.assertEqual(result['phase'],'AWAITING_RELOAD')
        self.assertTrue(result['reload_required'])

    def test_empty_or_bad_input_stops_before_constructing_camera_job(self):
        for rows in ([],[dict(slot=5,path='not-a-file.a7look')]):
            with self.subTest(rows=rows):
                with self.assertRaises((ValueError,FileNotFoundError)):
                    worker.run('direct_looks_import',dict(workspace=str(self.root/'work'),firmware='2.01',
                        power_confirmed=True,looks=rows),self.root)
                self.factory.assert_not_called()

    def test_restore_only_needs_no_file_and_uses_one_combined_writer(self):
        operations=[dict(slot=2,action='restore'),dict(slot=6,action='restore')]
        result=worker.run('direct_looks_import',dict(workspace=str(self.root/'restore'),firmware='2.01',
            power_confirmed=True,operations=operations),self.root)
        self.assert_batch(result,[2,6])
        self.assertEqual(result['operations'],[dict(slot=i,name='ST') for i in (2,6)])
        options=lookbatch.options(operations)
        self.assertEqual(options['reset_slots'],[2,6]);self.assertEqual(options['looks'],[])
        self.assertFalse(options['fl23'] or options['sound'] or options['vertical_persistent'])

    def test_extra_slot_needs_advertised_capacity_before_any_write(self):
        operations=[dict(slot=i,action='restore') for i in (1,7)]
        with self.assertRaises(ValueError):lookbatch.options(operations,custom_slots=6)
        with self.assertRaisesRegex(ValueError,'未启用'):
            worker.run('direct_looks_import',dict(workspace=str(self.root/'extra'),
                power_confirmed=True,operations=operations),self.root)
        self.assertEqual([op for op,_,_ in self.calls],['info'])

    def test_invalid_operations_do_not_construct_camera_job(self):
        bad_rows=[[],[dict(slot=0,action='restore')],[None],
            [dict(slot=True,action='restore')],[dict(slot='2',action='restore')],
            [dict(slot=2,action='restore'),dict(slot=2,action='restore')],
            [dict(slot=2,action='restore'),dict(slot=2,action='write',path='absent.a7look')],
            [dict(slot=2,action='unknown')],[dict(slot=2,action='write')],
            [dict(slot=2,action='write',path='absent.a7look')],
            [dict(slot=2,action='write',path='absent.a7look',name=42)]]
        for operations in bad_rows:
            with self.subTest(operations=operations):
                with self.assertRaises((ValueError,FileNotFoundError)):
                    worker.run('direct_looks_import',dict(workspace=str(self.root/'bad'),firmware='2.01',
                        power_confirmed=True,operations=operations),self.root)
                self.factory.assert_not_called()

    @unittest.skipUnless(AVAILABLE,'Distribution preset asset')
    def test_mixed_operations_keep_requested_order_and_one_backend_transaction(self):
        rows=[dict(presets.catalog()[5],action='write',name='  My GR  '),
              dict(slot=4,action='restore'),dict(presets.catalog()[1],action='write')]
        result=worker.run('direct_looks_import',dict(workspace=str(self.root/'mixed'),firmware='2.01',
            power_confirmed=True,operations=rows,options=dict(fl23=True,sound=True)),self.root)
        self.assert_batch(result,[6,4,2])
        self.assertEqual(self.calls[1][1][1],'My GR')
        options=lookbatch.options(rows,allow_menu_icons=True)
        self.assertEqual(options['reset_slots'],[4])
        self.assertEqual([r['slot'] for r in options['looks']],[6,2])
        self.assertEqual(options['looks'][0]['name'],'My GR')
        self.assertEqual(result['slots'],[6,4,2])
        self.assertFalse(options['fl23']);self.assertFalse(options['sound'])

    def test_bundle_documents_rejects_reset_write_collisions_before_file_access(self):
        from looktool import bundle
        for resets,looks in (([2,2],[]),([False],[]),([7],[]),('2',[]),
                             ([2],[dict(slot=2,path='absent.a7look')])):
            with self.subTest(resets=resets),patch('looktool.lookfile.read') as reader:
                with self.assertRaises(ValueError):bundle.documents(dict(reset_slots=resets,looks=looks))
                reader.assert_not_called()

    @unittest.skipUnless(AVAILABLE,'Distribution preset asset')
    def test_defaults_keep_six_order_without_enabling_fl23_or_sound(self):
        result=lookbatch.options(presets.catalog(),allow_menu_icons=True)
        self.assertFalse(result['fl23']);self.assertFalse(result['sound'])
        self.assertEqual([r['name'] for r in result['looks']],list(presets.NAMES))
        self.assertEqual([r['slot'] for r in result['looks']],list(range(1,7)))

    @unittest.skipUnless(AVAILABLE,'Distribution preset asset')
    def test_sparse_selected_slots_and_custom_name_are_not_filled_in(self):
        rows=[presets.catalog()[1],dict(presets.catalog()[4],name='My GR')]
        result=lookbatch.options(rows,allow_menu_icons=True)
        self.assertEqual([r['slot'] for r in result['looks']],[2,5])
        self.assertEqual(result['looks'][1]['name'],'My GR')
        for bad in ([rows[0],rows[0]],[dict(rows[0],name='x'*64)]):
            with self.assertRaises(ValueError):lookbatch.options(bad,allow_menu_icons=True)

    @unittest.skipUnless(AVAILABLE,'Distribution preset asset')
    def test_one_backend_transaction_for_all_six_and_no_mid_install_verify(self):
        result=worker.run('direct_looks_import',dict(workspace=str(self.root/'batch'),firmware='2.01',
            power_confirmed=True,looks=presets.catalog(),options=dict(fl23=True,sound=True)),self.root)
        self.assert_batch(result,list(range(1,7)))
