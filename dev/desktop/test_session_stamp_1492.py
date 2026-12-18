"""Regression for the #49 stamp exception lost while integrating #97."""
from collections import namedtuple
import importlib
import json
from pathlib import Path

import pytest

Property=namedtuple('Property','data attr resetData')


@pytest.mark.parametrize('module',['camera_runtime.core','fl23.core'])
def test_reported_1492_zero_to_nonzero_stamp_is_accepted(module):
    core=importlib.import_module(module)
    before=[{0x02cf1492:Property(bytes(4),0,None)},{}]
    after=[{0x02cf1492:Property(b'\1\0\0\0',0,None)},{}]
    result=core.verify_preservation(before,after,{})
    assert result['runtime_counters']==['0x2cf1492']


@pytest.mark.parametrize('module',['camera_runtime.core','fl23.core'])
@pytest.mark.parametrize('key',[0x02cf1289,0x02cf1493,0x02cf191e])
def test_unreported_stamp_fields_still_require_exact_preservation(module,key):
    core=importlib.import_module(module)
    before=[{key:Property(bytes(4),0,None)},{}]
    after=[{key:Property(b'\1\0\0\0',0,None)},{}]
    with pytest.raises(ValueError):core.verify_preservation(before,after,{})


@pytest.mark.parametrize('module',['camera_runtime.core','fl23.core'])
@pytest.mark.parametrize('key',[0x02cf191c,0x02cf191d,0x02cf196f,0x02cf1970])
def test_owner_observed_counters_keep_their_existing_transitions(module,key):
    core=importlib.import_module(module)
    before=[{key:Property(b'\1\0\0\0',0,None)},{}]
    after=[{key:Property(b'\2\0\0\0',0,None)},{}]
    assert core.verify_preservation(before,after,{})['runtime_counters']==[hex(key)]


@pytest.mark.parametrize('module',['camera_runtime.core','fl23.core'])
@pytest.mark.parametrize('before_value,after_value,chip,attr',[
    (bytes(4),b'\1\0\0\0',1,0),
    (b'\1\0\0\0',b'\2\0\0\0',0,0),
    (bytes(2),b'\1\0',0,0),
    (bytes(4),b'\1\0\0\0',0,1),
])
def test_1492_exception_rejects_other_chips_shapes_and_attribute_changes(module,before_value,after_value,chip,attr):
    core=importlib.import_module(module)
    before=[{},{}];after=[{},{}]
    before[chip][0x02cf1492]=Property(before_value,0,None)
    after[chip][0x02cf1492]=Property(after_value,attr,None)
    with pytest.raises(ValueError):core.verify_preservation(before,after,{})


@pytest.mark.parametrize('module',['camera_runtime.core','fl23.core'])
def test_core_save_retries_transient_replace(module,tmp_path,monkeypatch):
    core=importlib.import_module(module)
    target=tmp_path/'state.json';original=Path.replace;attempts=[]
    def replace(path,destination):
        attempts.append(str(destination))
        if len(attempts)<3:raise PermissionError('temporarily occupied')
        return original(path,destination)
    monkeypatch.setattr(Path,'replace',replace)
    monkeypatch.setattr(core.time,'sleep',lambda delay:None)
    core.save_json(target,{'phase':'COMPLETE'})
    assert len(attempts)==3 and json.loads(target.read_text())=={'phase':'COMPLETE'}


@pytest.mark.parametrize('module',['camera_runtime.core','fl23.core'])
def test_core_save_preserves_complete_unpublished_record(module,tmp_path,monkeypatch):
    core=importlib.import_module(module)
    target=tmp_path/'state.json';target.write_text('{"phase":"OLD"}')
    attempts=[]
    def replace(path,destination):
        attempts.append(str(destination));raise PermissionError('still occupied')
    monkeypatch.setattr(Path,'replace',replace)
    monkeypatch.setattr(core.time,'sleep',lambda delay:None)
    with pytest.raises(PermissionError):core.save_json(target,{'phase':'COMPLETE'})
    assert len(attempts)==6 and json.loads(target.read_text())=={'phase':'OLD'}
    assert json.loads(target.with_suffix('.json.tmp').read_text())=={'phase':'COMPLETE'}
