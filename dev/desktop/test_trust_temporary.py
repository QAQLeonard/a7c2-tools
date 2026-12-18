"""An inert old probe is handled before the first fresh trust runtime query."""
from types import SimpleNamespace
from unittest.mock import Mock,patch

from desktopapp import trustinstall
from desktopapp.worker import setup_runtime


def test_new_trust_session_archives_inert_temporary_files_before_runtime_probe(tmp_path):
    setup_runtime()
    events=[]
    camera=Mock()
    camera.__enter__=Mock(return_value=camera)
    camera.__exit__=Mock(return_value=False)
    camera.identity=dict(model='ILCE-7CM2')
    def read(path):
        events.append('read-current-program')
        return b'program'
    camera.read.side_effect=read
    job=SimpleNamespace(root=tmp_path,record=Mock())
    def cleanup(*args,**kwargs):events.append('cleanup')
    def probe(*args):
        events.append('probe')
        return dict(boot_id='fixture')
    with patch('looktool.checkpointjob.CheckpointCamera',return_value=camera), \
            patch('looktool.requestcleanup.supersede_temporary',side_effect=cleanup)as supersede, \
            patch('looktool.devicejob.Job._invoke',side_effect=probe):
        backend=trustinstall.UsbPartition()
        with backend.session(job):assert backend.camera is camera
    assert events[0]=='cleanup'
    assert events[-1]=='probe'
    supersede.assert_called_once_with(camera,tmp_path/'evidence/superseded-temporary',job.record,keep=trustinstall.TRUST_TEMPS)
