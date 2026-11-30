"""Host transaction guards;synthetic filesystem/receipts,no camera access."""
import json,struct,tempfile,unittest,zlib
from pathlib import Path
from support.joint_host import backups,decode_program,decode_sdk,decode_snapshot,rebase,ProgramTransactionError
from support.joint_host import sha
from joint_deployment import install,load,main
from unittest.mock import patch

class Host(unittest.TestCase):
    def test_retired_candidate_stops_before_manifest_or_device_access(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);(p/'retired.private.json').write_text('{}')
            with self.assertRaisesRegex(ValueError,'Retired'):
                load(None,p,None)
            with self.assertRaisesRegex(ValueError,'Retired'):
                install(None,p,True)
            for command in ('load','install','status'):
                argv=['joint_deployment.py',command,'--package',str(p),'--zig','unused']
                with patch('sys.argv',argv),patch('joint_deployment.Device') as device,patch('joint_deployment.verify_package') as verify:
                    with self.assertRaisesRegex(ValueError,'Retired'):main()
                    device.assert_not_called();verify.assert_not_called()
    def test_rebase_preserves_later_unrelated_edits_and_exact_inverse(self):
        old=[b'AAoriginalZZ-later-voice',b'BBotherCC'];w=[(0,0,2,b'original',b'precapt!')]
        new=rebase(old,w);self.assertEqual(new[0],b'AAprecapt!ZZ-later-voice')
        self.assertEqual(rebase(new,w,True),old)
        with self.assertRaises(ValueError):rebase(new,w)
        with self.assertRaises(ValueError):rebase(old,w+w)
    def test_independent_reconstructable_body_backups(self):
        with tempfile.TemporaryDirectory() as d:
            identity={'model':'ILCE-7CM2','serial_sha256':'a'*64}
            backups(d,identity,[b'CP'*800,b'AP'*900],[b'persistent',b'runtime'])
            (Path(d)/'backup-a/cp.z').write_bytes(b'broken')
            self.assertEqual(zlib.decompress((Path(d)/'backup-b/cp.z').read_bytes()),b'CP'*800)
    def test_native_program_receipt_requires_closed_terminal_exact_operation(self):
        args=[b'PCPAIR01',1,152,7,1,6,4,4,3,0,0,518,0,1,2,3,4,8192,8192,bytes(32)]
        raw=struct.pack('<8sIIQ6I3q6Q32s',*args)
        self.assertEqual(decode_program(raw,7,1,4)['completed'],4)
        for index,value in ((3,8),(5,5),(7,3),(8,1),(9,1),(10,-5)):
            changed=args.copy();changed[index]=value
            with self.assertRaises(ValueError):decode_program(struct.pack('<8sIIQ6I3q6Q32s',*changed),7,1,4)
    def test_boot_identity_and_sdk_version_cannot_be_inferred(self):
        boot=b'11111111-1111-4111-8111-111111111111\n'+bytes(3)
        raw=struct.pack('<8sIIQqqq40sII',b'PCSNAP01',1,96,7,0,518,0,boot,37,0)
        self.assertFalse(decode_snapshot(raw,7)['binding_loaded'])
        with self.assertRaises(ValueError):decode_snapshot(raw,8)
        with self.assertRaises(ValueError):decode_sdk(bytes(7824),7,1)
    def test_mount_report_and_known_zero_write_refusal(self):
        prefix=struct.pack('<8sIIQ6I3q6Q32s',b'PCPAIR02',2,184,7,1,6,4,4,3,0,0,519,0,1,2,3,4,8192,8192,bytes(32))
        raw=prefix+struct.pack('<qq4I',0,0,1,1,0,0)
        self.assertEqual(decode_program(raw,7,1,4)['usr_initial_ro'],1)
        failed=bytearray(raw);struct.pack_into('<I',failed,28,2);struct.pack_into('<II',failed,32,0,0);struct.pack_into('<q',failed,48,-30)
        with self.assertRaises(ProgramTransactionError) as error:decode_program(bytes(failed),7,1,4)
        self.assertTrue(error.exception.no_program_write)
        struct.pack_into('<q',failed,160,-5)
        with self.assertRaises(ProgramTransactionError) as error:decode_program(bytes(failed),7,1,4)
        self.assertFalse(error.exception.no_program_write)
    def test_trace_export_keeps_real_file_and_cp_fields_after_ABI_change(self):
        raw=bytearray(8344);struct.pack_into('<8sIIQiI',raw,0,b'PCBOOT04',4,5,7,1,1)
        struct.pack_into('<4IiIQ4I',raw,32,1,6,1,1,0,0,7,1,1,1,0)
        struct.pack_into('<8IQ8I',raw,80,4,0,2,2,1,1,0,1,7,1,0,0x80000001,0,1,1,192,192)
        row=[0]*32;row[0]=1;row[1]=1;row[2]=0x8400;row[4]=row[5]=1;row[12]=7;row[13]=101;row[20]=1;row[22]=77;row[24]=100;row[28]=row[29]=row[30]=1
        struct.pack_into('<32I',raw,152,*row)
        report=decode_sdk(bytes(raw),7,5)
        self.assertEqual(report['trace']['retired_records'],192)
        self.assertEqual(report['records'][0]['files'],[dict(media=7,record=101)])
        self.assertEqual(report['records'][0]['cp_sequence'],[77,0])
    def test_unknown_apply_stops_without_readback_or_inverse_or_replay(self):
        class Fake:
            identity={'model':'ILCE-7CM2','serial_sha256':'a'*64}
            def __init__(self):self.calls=[]
            def read(self,path,*args):self.calls.append(('read',path));return b'CP' if path.endswith('cpapp-b.bin') else b'AP'
            def settings(self):self.calls.append(('settings',));return [b'persist',b'runtime']
            def unknown(self):self.calls.append(('unknown',))
            def invoke(self,blob,path,folder,tag):
                self.calls.append(('invoke',tag))
                if tag=='program-1':return b'broken'
                return struct.pack('<8sIIQ6I3q6Q32s',b'PCPAIR01',1,152,7,0,6,0,0,3,0,0,519,0,1,2,3,4,2,2,bytes(32))
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)
            for n,b in [('cp-target.private.bin',b'NEWCP'),('ap-target.private.bin',b'NEWAP'),('program-0.so',b'preflight'),('program-1.so',b'apply')]: (p/n).write_bytes(b)
            m=dict(schema='BODY_BOUND_NATIVE_PRECAPTURE_TEST/1',identity=Fake.identity,nonce=7,prefix='pc-0000000000000007',operation=1,
                source_boot='11111111-1111-4111-8111-111111111111',boot_binding_required=False,window_count=4,
                files={n:sha((p/n).read_bytes()) for n in ('program-0.so','program-1.so')},
                source_sha256=list(map(sha,[b'CP',b'AP'])),target_sha256=list(map(sha,[b'NEWCP',b'NEWAP'])))
            (p/'deployment.private.json').write_text(json.dumps(m))
            f=Fake()
            with self.assertRaises(ValueError):install(f,p,False)
            self.assertEqual(f.calls,[])
            with self.assertRaises(ValueError):install(f,p,True)
            self.assertEqual(f.calls[-3:],[('invoke','program-0'),('invoke','program-1'),('unknown',)])

if __name__=='__main__':unittest.main()
