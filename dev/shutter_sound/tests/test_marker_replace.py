"""Replace a completed owned lease, and retire an EEXIST no-op accurately."""
import json
from pathlib import Path
import struct
import sys
from unittest.mock import Mock, patch

import pytest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import buffer_trial as bt
import sound_cli as cli
import trial


def successful_report():
    raw=bytearray(208)
    struct.pack_into('<8sIIq',raw,0,b'A7PCM001',1,10,0)
    for at,handle in ((24,1),(56,0x8001)):
        struct.pack_into('<IIQIIII',raw,at,0x70817,handle,0x400000+handle*64,51200,0,0,0)
    struct.pack_into('<6I',raw,88,0,0xffffffff,1,1,1,0)
    struct.pack_into('<8I',raw,112,0,0,0,0,1,3776,1,0)
    raw[144:192]=bytes(48)
    struct.pack_into('<4I',raw,192,0,0,0xffffffff,1)
    return bytes(raw)


@pytest.fixture
def scenario(tmp_path):
    root,state=cli.workspace(tmp_path/'sound',True,tmp_path/'backup')
    previous=tmp_path/'legacy';previous.mkdir()
    identity=dict(model='ILCE-7CM2',serial_sha256='synthetic')
    completed=successful_report()
    result=bt.parse(completed)
    assert result['temporary_pcm_registered']
    old=dict(schema='a7c2-empty-sound-buffer-trial/1',identity=identity,result=result,
             lease_token_hex=bytes(range(16)).hex())
    trial.save(previous,old)
    (previous/'report.private.bin').write_bytes(completed)
    marker=bt.initial_marker(old)
    failed=root/'jobs'/'failed';failed.mkdir(parents=True)
    raw=bytearray(marker[:208]);struct.pack_into('<8sIIq',raw,0,b'A7PCM001',1,1,-17)
    rejected=bt.parse(raw)
    events=[dict(event=kind,stage='shutter.staged.so',mode=0) for kind in (
        'native_stage_intent','native_intent','native_result_verified','native_cleanup_verified')]
    events[2]['result']=rejected
    record=dict(schema='a7c2-empty-sound-buffer-trial/1',phase='needs_review',
        camera_firmware_written=False,result=rejected,journal=events,identity=identity)
    trial.save(failed,record);(failed/'report.private.bin').write_bytes(raw)
    state.update(audio_job=str(failed),pending=dict(command='audition',job=str(failed)),
                 legacy_audio_jobs=[str(previous)])
    cli.save(root,state)
    memory={'marker':marker}
    camera=Mock(identity=identity)
    camera.read.side_effect=lambda *a:memory['marker']
    camera.temp_read.return_value=None
    camera.temp_remove.side_effect=lambda name:memory.update(marker=None)
    return root,state,previous,failed,record,bytes(raw),camera,memory


def test_exact_current_eexist_is_proven_before_any_allocation(scenario):
    root,state,previous,failed,record,raw,camera,memory=scenario
    before=(failed/'job.private.json').read_bytes()
    assert bt.preallocation_marker_rejection(record,raw)
    assert cli.retire_readonly_failure(root,state)
    assert state['pending'] is None and state['audio_job'] is None
    assert (failed/'job.private.json').read_bytes()==before
    assert not camera.read.called


@pytest.mark.parametrize('damage',['cleanup','status','AP_called','CP_called','transfer_called','report'])
def test_mutating_or_unknown_attempt_is_not_retried(scenario,damage):
    root,state,previous,failed,record,raw,camera,memory=scenario
    raw=bytearray(raw)
    if damage=='cleanup':record['journal'].pop()
    elif damage=='status':struct.pack_into('<q',raw,16,-5)
    elif damage=='report':raw=raw[:60]
    else:
        at=dict(AP_called=96,CP_called=100,transfer_called=136)[damage]
        struct.pack_into('<I',raw,at,1)
    trial.save(failed,record);(failed/'report.private.bin').write_bytes(raw)
    assert not cli.retire_readonly_failure(root,state)
    assert state['pending']


def test_completed_owned_marker_is_replaced_without_cold_confirmation_or_buffer_release(scenario):
    root,state,previous,failed,record,raw,camera,memory=scenario
    before=(previous/'job.private.json').read_bytes();marker=memory['marker']
    result=bt.replace_completed_marker(camera,root,[failed,previous])
    assert result['completed_prior_marker_replaced']
    assert result['previous_cp_handle_released'] is False
    camera.temp_remove.assert_called_once_with('shutter.custom.lease')
    assert (root/'replaced-marker.before.private.bin').read_bytes()==marker
    assert (previous/'job.private.json').read_bytes()==before
    assert memory['marker'] is None
    camera.temp_write.assert_not_called()


@pytest.mark.parametrize('damage',['token','body','missing_report','incomplete_report','active_worker'])
def test_unknown_or_active_marker_is_preserved(scenario,damage):
    root,state,previous,failed,record,raw,camera,memory=scenario
    if damage=='token':memory['marker']=memory['marker'][:-1]+b'X'
    elif damage=='body':camera.identity=dict(camera.identity,serial_sha256='different')
    elif damage=='missing_report':(previous/'report.private.bin').unlink()
    elif damage=='incomplete_report':(previous/'report.private.bin').write_bytes(raw)
    else:camera.temp_read.return_value=b'ongoing-worker'
    with pytest.raises(ValueError):bt.replace_completed_marker(camera,root,[previous])
    camera.temp_remove.assert_not_called()
    assert memory['marker']


def test_absent_marker_needs_no_previous_job(scenario):
    root,state,previous,failed,record,raw,camera,memory=scenario
    memory['marker']=None
    assert bt.replace_completed_marker(camera,root,[])['previous_marker_absent']
    camera.temp_remove.assert_not_called()


@pytest.fixture
def cleanup_case(scenario):
    root,state,previous,_,_,_,camera,memory=scenario
    native=root/'native';native.mkdir()
    trial.save(native,dict(phase='written',identity=camera.identity,
        complete_readback_and_settings_verified=True,electronic_only_gate=True))
    prior=cli.load_job(previous)
    prior.update(phase='temporary_pcm_registered_cold_reload_required_after_test',
                 camera_firmware_written=False,wire_format=0)
    trial.save(previous,prior)
    state.update(native_job=str(native),pending=None,audio_job=str(previous))
    cli.save(root,state)
    camera.__enter__=Mock(return_value=camera)
    camera.__exit__=Mock(return_value=False)
    camera.read.side_effect=lambda name,*args:memory.get(name,
        memory['marker'] if name=='/tmp/jiritsu/shutter.custom.lease' else None)
    with patch.object(trial,'factory',return_value=camera) as connect,patch.object(bt.candidate,'guard'), \
            patch.object(bt,'run',side_effect=AssertionError('Must not register new audio')):
        yield root,state,previous,camera,memory,connect


@pytest.mark.parametrize('absent',[True,False])
def test_cleanup_command_reports_absence_or_confirmed_removal_only(cleanup_case,absent):
    root,state,previous,camera,memory,connect=cleanup_case
    if absent:memory['marker']=None
    before=(previous/'job.private.json').read_bytes()
    marker=memory['marker']
    public={}
    assert cli.main(['prepare-audition','--workspace',str(root)],report=public.update)==0
    connect.assert_called_once_with(camera.identity)
    assert public['audio_registration_started'] is public['camera_firmware_written'] is False
    assert public['phase']=='sound_audition_prepared' and 'previous_job' not in public
    after=cli.workspace(root)[1]
    assert after['pending'] is None and after['audio_job']==str(previous)
    assert (previous/'job.private.json').read_bytes()==before
    camera.temp_write.assert_not_called()
    if absent:
        assert public['previous_marker_absent'] and state==after
        camera.temp_remove.assert_not_called()
    else:
        assert public['completed_prior_marker_replaced'] and not public['previous_cp_handle_released']
        camera.temp_remove.assert_called_once_with('shutter.custom.lease')
        assert memory['marker'] is None
        assert (Path(after['history'][-1]['job'])/'replaced-marker.before.private.bin').read_bytes()==marker


@pytest.mark.parametrize('damage',['wrong_camera','pending','pending_file','missing_token',
    'incomplete','unmatched_report','foreign','preload','active','changed'])
def test_cleanup_never_removes_unknown_changing_or_active_marker(cleanup_case,damage):
    root,state,previous,camera,memory,connect=cleanup_case
    prior=cli.load_job(previous)
    if damage=='wrong_camera':camera.identity=dict(camera.identity,serial_sha256='another-body')
    if damage=='pending':state['pending']=dict(command='install',outcome='needs_review')
    if damage=='pending_file':(root/'sound.pending').write_bytes(b'keep')
    if damage=='missing_token':
        prior.pop('lease_token_hex')
        memory['marker']=bt.initial_marker(prior)
    if damage=='incomplete':prior['phase']='needs_review'
    if damage=='unmatched_report':prior['result']['ap']['handle']+=1
    if damage=='foreign':memory['/tmp/jiritsu/a7c2.api.result']=b'ongoing'
    if damage=='preload':memory['/etc/ld.so.preload']=b'busy'
    if damage=='active':camera.temp_read.return_value=b'busy'
    if damage=='changed':
        markers=iter([memory['marker'],b'different task'])
        camera.read.side_effect=lambda path,*args:next(markers) if path.endswith('.lease') else None
    trial.save(previous,prior)
    if damage!='pending_file':cli.save(root,state)
    with pytest.raises(ValueError):cli.prepare_audition(root,state)
    if damage in ('pending','pending_file'):connect.assert_not_called()
    if damage=='pending_file':assert (root/'sound.pending').read_bytes()==b'keep'
    if damage=='pending':assert state['pending']['command']=='install'
    camera.temp_remove.assert_not_called()
    camera.temp_write.assert_not_called()


def test_explicit_reaudition_may_still_replace_the_completed_owned_marker(cleanup_case):
    import replacement
    root,state,previous,camera,memory,connect=cleanup_case
    with replacement.CurrentRequest(root,state,'audition') as request:
        assert request.open(None) is camera
    camera.temp_remove.assert_called_once_with('shutter.custom.lease')
    assert memory['marker'] is None


def test_reaudition_checks_expected_body_before_touching_marker(cleanup_case):
    import replacement
    root,state,previous,camera,memory,connect=cleanup_case
    with replacement.CurrentRequest(root,state,'audition') as request:
        with pytest.raises(ValueError,match='机身绑定'):
            request.open(dict(camera.identity,serial_sha256='different'))
    camera.temp_remove.assert_not_called()
    assert memory['marker']


def test_failed_reaudition_cleanup_cannot_run_twice_in_one_request(cleanup_case):
    import replacement
    root,state,previous,camera,memory,connect=cleanup_case
    camera.temp_remove.side_effect=TimeoutError('unknown')
    with replacement.CurrentRequest(root,state,'audition') as request:
        with pytest.raises(TimeoutError):request.open(None)
        with pytest.raises(RuntimeError,match='未完成准备'):request.open(None)
    camera.temp_remove.assert_called_once_with('shutter.custom.lease')
    camera.mark_unknown.assert_called_once()


@pytest.mark.parametrize('failure',['timeout','readback','disconnect'])
def test_uncertain_cleanup_keeps_intent_and_is_not_retried(cleanup_case,failure):
    import replacement
    root,state,previous,camera,memory,connect=cleanup_case
    def remove(name):
        pending=cli.workspace(root)[1]['pending']
        assert pending['command']=='prepare-audition'
        if failure=='timeout':raise TimeoutError('unknown')
        if failure=='disconnect':memory['marker']=None
    camera.temp_remove.side_effect=remove
    if failure=='disconnect':camera.__exit__.side_effect=OSError('unknown')
    with pytest.raises((ValueError,OSError)):cli.prepare_audition(root,state)
    after=cli.workspace(root)[1]
    assert after['pending']['outcome']=='needs_review'
    with pytest.raises(ValueError,match='unresolved'):cli.prepare_audition(root,after)
    with pytest.raises(ValueError,match='unresolved'):
        with replacement.CurrentRequest(root,after,'audition'):pytest.fail('cleanup replayed')
    connect.assert_called_once()
    camera.temp_remove.assert_called_once_with('shutter.custom.lease')


def test_cli_uses_new_job_and_passes_completed_evidence_after_noop_failure(scenario):
    root,state,previous,failed,record,raw,camera,memory=scenario
    native=root/'native';native.mkdir()
    trial.save(native,dict(phase='written',identity=camera.identity,complete_readback_and_settings_verified=True,electronic_only_gate=True))
    state['native_job']=str(native)
    converted=root/'converted';converted.mkdir()
    (converted/'custom-native.private.bin').write_bytes(bytes(64));state['conversion']=str(converted)
    def adopt(job,*args,**kwargs):
        value=dict(phase='written',identity=camera.identity,complete_readback_and_settings_verified=True,
                   adopted_existing_enabled=True)
        Path(job).mkdir(parents=True);trial.save(job,value);return value
    with patch.object(trial,'preflight',side_effect=adopt),patch.object(bt,'run',return_value=dict(phase='temporary_pcm_registered_cold_reload_required_after_test')) as run:
        cli.audition(root,state)
    assert run.call_args.args[0]!=failed
    assert run.call_args.kwargs['replace_jobs']==()
    assert state['pending'] is None
