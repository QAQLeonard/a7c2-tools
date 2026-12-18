"""All desktop sound buttons act on current data, not old task eligibility."""
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import json
import re
import sys

import pytest
from desktopapp import worker
from desktopapp.actions import sound_state
from looktool import direct,checkpointworker

sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'src/shutter_sound'))
import boot_sound,boot_trial,sound_cli


@pytest.fixture(scope='module')
def stock_ap():
    ap=bytearray(boot_sound.PATH+len(boot_sound.OLD_PATH)+8)
    for at,old,new in boot_sound.expected_windows():ap[at:at+len(old)]=old
    ap[-1]=71
    return bytes(ap)


@pytest.mark.parametrize('kind',['stock','installed','partial'])
def test_restore_sound_reconstructs_only_owned_ap_windows_from_current_bytes(stock_ap,kind):
    current=bytearray(stock_ap)
    for i,(at,old,new) in enumerate(boot_sound.expected_windows()):
        if kind=='installed' or kind=='partial' and i%2:current[at:at+len(new)]=new
    before={'appFw.so':bytes(current),'cpapp-b.bin':b'current switch and unrelated CP bytes'}
    target,wanted,names=direct.plan(before,[{},{}],'sound_restore')
    assert target['appFw.so']==stock_ap and target['cpapp-b.bin']==before['cpapp-b.bin']
    assert wanted==[{},{}] and names is None


def test_restore_disables_boot_call_before_restoring_reader_windows(stock_ap,tmp_path):
    before={'appFw.so':boot_sound.patch(stock_ap,boot_sound.expected_windows()),'cpapp-b.bin':b'keep'}
    target={'appFw.so':stock_ap,'cpapp-b.bin':b'keep'}
    def compile(source,header,path,*args,**kwargs):Path(path).write_bytes(b'compiled')
    with patch.object(checkpointworker,'compile_worker',side_effect=compile):
        checkpointworker.build_programs(before,target,tmp_path,window_priority=boot_sound.restore_priority)
    text=(tmp_path/'program-0.private.h').read_text()
    rows=re.search(r'windows\[\]=\{(.*?)\};',text).group(1)
    offsets=[int(n) for n in re.findall(r'\{(\d+)UL,',rows)]
    assert boot_sound.BOOT<=offsets[0]<boot_sound.BOOT+16


@pytest.mark.parametrize('custom',[False,True])
def test_current_state_probe_compiles_and_reads_stock_or_custom_without_a_job(stock_ap,tmp_path,custom):
    sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'shutter_sound'))
    from verify_probe import execute
    ap=boot_sound.patch(stock_ap,boot_sound.expected_windows()) if custom else stock_ap
    path=boot_trial.current_probe(ap,tmp_path/'probe')
    headers={at:ap[at:at+len(old)] for at,old,new in boot_sound.expected_windows()}
    result=execute(path,ap,extra_headers=headers,decode=boot_trial.candidate.parse_probe)
    assert result['model_index']==16


@pytest.mark.parametrize('action,scope,mode',[
    ('sound_on','electronic','on'),('sound_off','electronic','off'),
    ('sound_restore_sound','both','reset'),('sound_mechanical_on','mechanical','on'),
    ('sound_mechanical_off','mechanical','off')])
def test_desktop_switch_and_restore_ignore_missing_or_unreadable_old_job(tmp_path,action,scope,mode):
    import shlex
    root=tmp_path/'sound';root.mkdir();(root/'sound.private.json').write_text('unreadable old state')
    job=tmp_path/'run';job.mkdir();calls=[]
    class Channel:
        def __enter__(self):return self
        def __exit__(self,*args):return False
        def execute_api(self,command,data=None):
            args=shlex.split(command)[1:];calls.append(args)
            if args==['info']:
                return dict(api_protocol=2,state='idle',sound_operations=['on','off','reset'])
            return dict(state='pending_reload')
    with patch('desktopapp.usbapi.Connection',return_value=Channel()):
        result=worker.run(action,dict(workspace=str(root),power_confirmed=True),job)
    assert calls==[['info'],['sound',scope,mode]]
    assert result['reload_required'] and result['uses_camera_api']
    assert result['phase']=='AWAITING_RELOAD' and not result['runtime_verified']
    assert (root/'sound.private.json').read_text()=='unreadable old state'


def test_current_verify_uses_no_saved_installation_record(tmp_path):
    root=tmp_path/'sound';root.mkdir();(root/'sound.private.json').write_text('unreadable old state')
    calls=[]
    class Channel:
        def __enter__(self):return self
        def __exit__(self,*args):return False
        def execute_api(self,command,data=None):
            calls.append((command,data))
            return dict(state='active',operation='sound')
    with patch('desktopapp.usbapi.Connection',return_value=Channel()):
        result=worker.run('sound_verify',dict(workspace=str(root),accepted=False),tmp_path)
    assert calls==[('/usr/bin/a7c2-api task',None)]
    assert result['phase']=='LOADED' and result['uses_camera_api']
    assert not result['cp_file_updated'] and not result['runtime_verified']
    assert (root/'sound.private.json').read_text()=='unreadable old state'


@pytest.mark.parametrize('options',[['--decibels','3'],['--decibels','-3'],['--reset']])
def test_volume_buttons_ignore_unresolved_camera_tasks(tmp_path,options):
    import native_codec
    source=tmp_path/'sound.wav'
    native_codec.write_wav(source,[0,3000,-3000,6000]*600,24000)
    root=tmp_path/'sound';sound_cli.import_audio(root,None,source,duration=.08)
    state=dict(schema=sound_cli.SCHEMA,pending=dict(command='install',job='missing-old-job'),history=[])
    sound_cli.save(root,state);before=(root/'sound.private.json').read_bytes();reports=[]
    assert sound_cli.main(['volume','--workspace',str(root),*options],report=reports.append)==0
    assert reports[0]['camera_io'] is False and (root/'sound.private.json').read_bytes()==before


def test_manual_confirmation_commands_are_removed():
    assert not hasattr(sound_cli,'confirm_audio')
    assert not hasattr(sound_cli,'confirm_recovery')
    assert 'confirm-recovery' not in sound_cli.parser().format_help()
