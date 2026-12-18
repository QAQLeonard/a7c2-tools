"""A generic pending-reload state cannot certify the final slot of a batch."""
import json
from unittest.mock import Mock

import pytest
from desktopapp import cameraoperations,presets
from desktopapp.paths import write_json


@pytest.mark.parametrize('action',['direct_looks_import','ssh_save_looks'])
@pytest.mark.parametrize('completed',[0,5])
def test_known_prewrite_rejection_keeps_batch_results_and_allows_an_explicit_fresh_attempt(tmp_path,action,completed):
    source=presets.catalog()[0]['path']
    slots=list(range(1,13))
    info=dict(api_protocol=2,state='pending_reload',slots=slots,menu_icons_protocol=2,
              native_photo=True,native_look_protocol=2)
    responses=[dict(state='pending_reload')for _ in range(completed)]
    responses.append(dict(state='failed',error='undo-create',errno=28,write_attempted=False))
    channel=Mock()
    channel.execute_api.side_effect=lambda command,data=None:info if command.endswith(' info')else responses.pop(0)
    args=dict(workspace=str(tmp_path),operations=[dict(slot=n,action='write',path=source)for n in range(1,completed+2)])
    with pytest.raises(RuntimeError,match='undo-create.*errno 28'):
        cameraoperations.run(action,args,tmp_path,connection=channel)
    state=json.loads((tmp_path/'command.private.json').read_text(encoding='utf-8'))
    assert state['phase']==('PARTIALLY_APPLIED'if completed else'REJECTED')
    assert len(state['results'])==completed+1
    channel.execute_api.reset_mock()
    channel.execute_api.side_effect=lambda command,data=None:info if command.endswith(' info')else dict(state='pending_reload')
    args['operations']=args['operations'][-1:]
    result=cameraoperations.run(action,args,tmp_path,connection=channel)
    assert result['phase']=='AWAITING_RELOAD' and channel.execute_api.call_count==2


@pytest.mark.parametrize('query',[False,True])
def test_unknown_batch_is_observed_without_inferring_all_slots_completed(tmp_path,query):
    previous=dict(schema='a7c2-camera-api-job/1',mode='install_all',phase='NEEDS_REVIEW',
        pending=dict(operation='look',arguments=[6,'Last']),results=[dict(response=dict(state='pending_reload'))])
    write_json(tmp_path/'command.private.json',previous)
    channel=Mock()
    channel.execute_api.return_value=dict(api_protocol=2,state='pending_reload',operation='look',slots=list(range(1,13)))
    args=dict(workspace=str(tmp_path),operations=[dict(slot=6,action='restore')])
    result=cameraoperations.run('api_task'if query else'direct_looks_import',args,tmp_path,connection=channel)
    assert result['phase']=='NEEDS_REVIEW'
    assert result['result_reconciled']is False and result['write_resubmitted']is False
    assert result['pending']==previous['pending']and result['results']==previous['results']
    assert channel.execute_api.call_count==1


def test_query_after_a_known_partial_batch_preserves_that_batch_phase(tmp_path):
    write_json(tmp_path/'command.private.json',dict(schema='a7c2-camera-api-job/1',phase='PARTIALLY_APPLIED',results=[dict(slot=1)]))
    channel=Mock();channel.execute_api.return_value=dict(state='pending_reload',operation='look')
    result=cameraoperations.run('api_task',dict(workspace=str(tmp_path)),tmp_path,connection=channel)
    assert result['phase']=='PARTIALLY_APPLIED'and result['result_reconciled']is False
