"""Captured short IDs route RAW profiles independently of slot/time history."""
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from looktool import rawauto,rawidentity,rawimportcli,rawprofiles as raw
from test_rawprofiles import profile


def exif_row(text,mode=0,marker=16):
    row={'SourceFile':'photo.ARW','IFD0:Model':{'id':'272','val':'ILCE-7CM2'},
         'Sony:CreativeStyle':{'id':'55','val':str(marker)},
         'Sony:Copy1:CreativeStyle':{'id':'45088','val':text}}
    if mode is not None:row['Sony:ColorMode']={'id':'45097','val':str(mode)}
    return row


class CapturedIDTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name);self.registry=raw.Registry(self.root/'registry')
        self.nc=self.root/'nc.dcp';self.nc.write_bytes(profile('NC source'))
        self.cc=self.root/'cc.dcp';self.cc.write_bytes(profile('CC source'))

    def test_bind_normalizes_short_id_without_slot_or_date_and_keeps_registry_schema(self):
        first=self.registry.bind(None,self.nc,a7look_id=' nc ')
        self.assertEqual(first,self.registry.bind(None,self.nc,a7look_id='NC'))
        data=self.registry.read()
        self.assertEqual(data['schema'],raw.SCHEMA)
        self.assertEqual(data['look_ids'],{'NC':first['id']})
        self.assertEqual(self.registry.match_id(' nc ')['profile'],'NC source')
        self.assertIsNone(self.registry.match(None,raw.camera_time('2026-12-07')))
        for value in ('','FIVE5','N-C','中',None,1):
            with self.subTest(value=value),self.assertRaises(ValueError):raw.normalize_look_id(value)

    def test_same_id_color_update_retains_previous_records_and_other_look(self):
        first=self.registry.bind(1,self.nc,'2026-10-18',a7look_id='NC')
        self.registry.bind(None,self.cc,a7look_id='CC')
        updated=self.root/'updated.dcp';updated.write_bytes(profile('NC updated'))
        self.registry.bind(18,updated,a7look_id='NC')
        self.assertEqual(self.registry.match_id('NC')['profile'],'NC updated')
        self.assertEqual(self.registry.match_id('CC')['profile'],'CC source')
        self.assertEqual(self.registry.match(1,raw.camera_time('2026-11-01')),first)
        self.assertEqual((self.registry.root/first['dcp']).read_bytes(),self.nc.read_bytes())
        self.assertEqual(len(self.registry.read()['entries']),3)

    def test_existing_dated_binding_can_gain_id_without_recreating_history(self):
        first=self.registry.bind(7,self.nc,'2026-11-01')
        self.assertEqual(first,self.registry.bind(7,self.nc,'2026-11-01',a7look_id='NC'))
        self.assertEqual(len(self.registry.read()['entries']),1)
        self.assertEqual(self.registry.match_id('NC'),first)

    def test_metadata_selects_text_tag_over_encrypted_numeric_creative_style(self):
        for identity in ('NC','K400','5207','0001','A'):
            source=exif_row(identity)
            for item in (source,dict(reversed(list(source.items())))):
                with self.subTest(identity=identity):
                    parsed=raw.captured_metadata(item)
                    self.assertEqual(parsed['a7look_id'],identity)
                    self.assertEqual(parsed['CreativeStyle'],'16')

    def test_native_short_names_require_zero_colormode_to_be_custom_ids(self):
        for text in ('BW','FL','IN','SH','VV2','FL2','FL3'):
            for mode in (0,18,22,None):
                with self.subTest(text=text,mode=mode):
                    result=raw.captured_metadata(exif_row(text,mode))
                    self.assertEqual(result.get('a7look_id'),text if mode==0 else None)
        for text in ('Standard','Deep','Vivid','Portrait','nc','K-40','ABCDE',''):
            self.assertNotIn('a7look_id',raw.captured_metadata(exif_row(text)))

    def test_sr2_colormode_is_only_a_fallback_when_b020_is_absent(self):
        item=exif_row('Standard');item['SR2DataIFD:ColorMode']={'id':'30576','val':'NC'}
        self.assertNotIn('a7look_id',raw.captured_metadata(item))
        del item['Sony:Copy1:CreativeStyle']
        self.assertEqual(raw.captured_metadata(item)['a7look_id'],'NC')

    def test_id_routing_survives_replacement_clock_changes_and_missing_time(self):
        self.registry.bind(1,self.nc,'2026-12-07',a7look_id='NC')
        self.registry.bind(1,self.cc,'2026-12-08',a7look_id='CC')
        rows=[]
        for marker in (16,249,237,None):
            for stamp in (None,'2000:01:01 00:00:00','2099:01:01 00:00:00'):
                row=raw.captured_metadata(exif_row('NC',marker=marker))
                if stamp:row['DateTimeOriginal']=stamp
                rows.append(row)
        with patch.object(raw,'metadata',return_value=rows):planned=raw.plan([],self.registry,'unused')
        self.assertTrue(all(row['action']=='profile'and row['profile']=='NC source'and row['look_id']=='NC'for row in planned))

    def test_unknown_id_never_falls_back_to_a_dated_slot_profile(self):
        self.registry.bind(1,self.nc,'2026-12-01')
        row=raw.captured_metadata(exif_row('K400',marker=249));row['DateTimeOriginal']='2026:12:07 00:00:00'
        with patch.object(raw,'metadata',return_value=[row]):planned=raw.plan([],self.registry,'unused')[0]
        self.assertEqual(planned['action'],'skip');self.assertEqual(planned['reason'],'look_id_not_registered')

    def test_foreign_camera_is_not_matched_even_when_id_exists(self):
        self.registry.bind(None,self.nc,a7look_id='NC')
        row=raw.captured_metadata(exif_row('NC'));row['Model']='ILCE-7RM5'
        with patch.object(raw,'metadata',return_value=[row]):planned=raw.plan([],self.registry,'unused')[0]
        self.assertEqual(planned['reason'],'different_camera')

    def test_cli_binds_id_without_date_or_slot(self):
        with contextlib.redirect_stdout(io.StringIO()):
            code=rawimportcli.main(['--registry',str(self.registry.root),'bind','--id',' nc ','--dcp',str(self.nc)])
        self.assertEqual(code,0);self.assertEqual(self.registry.match_id('NC')['profile'],'NC source')
        with self.assertRaisesRegex(ValueError,'Legacy bindings'):
            rawimportcli.main(['--registry',str(self.registry.root),'bind','--dcp',str(self.cc)])

    def test_worker_emits_short_id_for_plugin_and_keeps_raw_untouched(self):
        self.registry.bind(None,self.nc,a7look_id='0001')
        photo=self.root/'照片.ARW';photo.write_bytes(b'original raw samples')
        job=self.root/'job';job.mkdir();(job/'files.tsv').write_text('123\t'+str(photo).encode().hex()+'\n')
        settings=self.root/'settings.json';raw.write_json(settings,dict(registry=str(self.registry.root),exiftool='unused',adobe_profiles=str(self.root/'Adobe')))
        item=raw.captured_metadata(exif_row('0001'));item['SourceFile']=str(photo)
        with patch.object(raw,'metadata',return_value=[item]):rawauto.worker(job,settings)
        fields=(job/'result.tsv').read_text().strip().split('\t')
        self.assertEqual(fields[:2],['123','apply']);self.assertEqual(bytes.fromhex(fields[3]).decode(),'0001')
        self.assertEqual(photo.read_bytes(),b'original raw samples')
        self.assertFalse(photo.with_suffix('.xmp').exists())

    def test_activation_registers_id_without_inventing_legacy_capture_time(self):
        settings=self.root/'settings.json';raw.write_json(settings,dict(library=str(self.root/'library'),registry=str(self.registry.root),adobe_profiles=str(self.root/'Adobe')))
        document=dict(name='NC',id=' nc ',raw_profile=rawidentity.descriptor(self.nc,'NC'))
        receipt=rawidentity.activated([document],[18],'id-save',None,settings)
        self.assertEqual(receipt['slots'][0]['a7look_id'],'NC')
        self.assertIsNone(receipt['effective_camera_local_time'])
        self.assertEqual(self.registry.match_id('NC')['profile'],document['raw_profile']['adobe_profile'])
        self.assertIsNone(self.registry.match(18,raw.camera_time('2026-12-07')))
        self.assertEqual(receipt,rawidentity.activated([document],[18],'id-save',None,settings))

    def test_attach_source_accepts_format2_and_preserves_id_and_color(self):
        source=self.root/'source.a7look';destination=self.root/'with-source.a7look'
        document=dict(schema='a7c2-creative-look/2',id='NC',name='NC',color={'existing':'unchanged'})
        raw.write_json(source,document)
        with contextlib.redirect_stdout(io.StringIO()):rawauto.main(['attach-source',str(source),'--dcp',str(self.nc),'--output',str(destination)])
        attached=json.loads(destination.read_text())
        self.assertEqual({key:value for key,value in attached.items()if key!='raw_profile'},document)
        self.assertEqual(rawidentity.source_bytes(attached['raw_profile']),self.nc.read_bytes())


if __name__=='__main__':unittest.main()
