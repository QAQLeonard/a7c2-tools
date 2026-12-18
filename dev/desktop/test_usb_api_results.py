"""Closed USB child failures and malformed replies preserve their evidence."""
import json
from pathlib import Path
import struct
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from desktopapp import cameraapi,usbapi


class Link:
    def __init__(self,files):
        self.files=files
        self.selected=None
        self.writes=[]

    def read(self,path,missing=False):return self.files.get(Path(path).name)
    def select(self,path):self.selected=Path(path).name
    def jiritsu(self,command,data):
        if command==18:self.files.pop(self.selected,None)
        elif command==16:
            self.files[self.selected]=data[3:]
            self.writes.append(self.selected)
            if self.selected=='libJit.so':
                self.files.update({'a7c2.api.result':struct.pack('<q',0),
                    'a7c2.api.stdout':b'{"state":"idle","slots":[1,2,3,4,5,6]}',
                    'a7c2.api.stderr':b''})


def connection(tmp_path,files):
    link=Link(files)
    camera=SimpleNamespace(link=link,read=lambda *args:None,mark_unknown=Mock())
    channel=usbapi.Connection(tmp_path,camera=camera);channel.blob=b'fixture-worker'
    return channel


@pytest.mark.parametrize('status',[126<<8,127<<8])
def test_old_unexecuted_api_can_be_collected_before_fresh_read_only_query(tmp_path,status):
    channel=connection(tmp_path,{'a7c2.api.result':struct.pack('<q',status),
        'a7c2.api.stdout':b'','a7c2.api.stderr':b'exec failed','a7c2.api.request':b'old'})
    result=channel.execute_api(cameraapi.COMMAND+' info')
    assert result['state']=='idle'
    evidence=json.loads(next(tmp_path.glob('invalid-api-response-*.private.json')).read_text(encoding='utf-8'))
    assert evidence['wait_status']==status and bytes.fromhex(evidence['stderr_hex'])==b'exec failed'
    assert channel.camera.link.writes.count('a7c2.api.request')==1
    channel.camera.mark_unknown.assert_not_called()


def test_old_unexecuted_api_never_resubmits_a_direct_write(tmp_path):
    channel=connection(tmp_path,{'a7c2.api.result':struct.pack('<q',127<<8),'a7c2.api.stdout':b''})
    with pytest.raises(usbapi.ApiNotStarted):channel.execute_api(cameraapi.COMMAND+' look 1 Name',b'look')
    assert not channel.camera.link.writes


@pytest.mark.parametrize('output',[b'',b'not json',b'[]',b'\xff'])
def test_unknown_malformed_reply_is_archived_and_camera_files_are_preserved(tmp_path,output):
    files={'a7c2.api.result':struct.pack('<q',0),'a7c2.api.stdout':output,'a7c2.api.request':b'prior'}
    before=dict(files);channel=connection(tmp_path,files)
    with pytest.raises(RuntimeError,match='原始回复已保存'):
        channel.execute_api(cameraapi.COMMAND+' info')
    assert files==before and not channel.camera.link.writes
    assert list(tmp_path.glob('invalid-api-response-*.private.json'))


def test_incomplete_command_is_rejected_before_any_camera_access(tmp_path):
    channel=connection(tmp_path,{})
    with pytest.raises(ValueError):channel.execute_api(cameraapi.COMMAND)
    assert not channel.camera.link.writes
