"""Private job files, complete exception logs and support-bundle export."""
from datetime import datetime, timezone
from pathlib import Path
import json
import math
import os
import platform
import sys
import uuid
import zipfile
from .paths import data_root, write_json
from . import VERSION

from .actions.catalog import CAMERA_ACTIONS, POWER_ACTIONS, DIRECT_ACTIONS


def new_job(action, arguments):
    root = data_root() / 'runs' / (datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
                                 + '-' + action + '-' + uuid.uuid4().hex[:6])
    root.mkdir(parents=True)
    request = {'schema': 'a7c2-desktop-job/1', 'action': action, 'arguments': arguments,
               'job_dir': str(root), 'version': VERSION}
    write_json(root / 'request.private.json', request)
    write_json(root / 'status.private.json', {'phase': 'QUEUED', 'action': action})
    return root


def completion(root, pending=None):
    """A worker exit is not success evidence if its report cannot be read."""
    action = pending
    try:
        request = json.loads((root/'request.private.json').read_text(encoding='utf-8'))
        if (not isinstance(request, dict) or not isinstance(request.get('action'), str)
                or not request['action'].strip()):
            raise ValueError('任务请求格式无效')
        if pending is not None and request['action'] != pending:
            # Return the pending action on failure so the guide can leave
            # its busy state without accepting a different worker's result.
            raise ValueError('任务请求与向导当前步骤不符')
        action = request['action']
        status = json.loads((root/'status.private.json').read_text(encoding='utf-8'))
        if not isinstance(status, dict) or status.get('action', action) != action:
            raise ValueError('任务状态与请求不符')
        result = status.get('result', {})
        if not isinstance(result, dict) or not isinstance(status.get('phase'), str):
            raise ValueError('任务结果格式无效')
        if not isinstance(status.get('error', ''), str):
            raise ValueError('任务错误描述无效')
        if status['phase'] == 'SUCCEEDED':
            for key in ('phase','mode','message'):
                if result.get(key) is not None and not isinstance(result[key], str):
                    raise ValueError('任务结果字段无效：'+key)
            slots = result.get('available_slots', [])
            if not isinstance(slots, list) or any(type(slot) is not int or not 1 <= slot <= 18 for slot in slots):
                raise ValueError('任务返回的槽位列表无效')
            if action in ('sound_import', 'sound_volume'):
                gain = result.get('volume_gain_db', 0)
                if type(gain) not in (float, int) or not math.isfinite(gain):
                    raise ValueError('任务返回的音量无效')
            if action == 'firmware_trust_verify' and not (
                    isinstance(result.get('workspace'), str) and result['workspace'].strip()):
                raise ValueError('缺少验证工作目录')
            for key in ('baseline', 'next_baseline'):
                if result.get(key) is not None and not isinstance(result[key], str):
                    raise ValueError('任务返回的路径无效：'+key)
            if action in ('firmware_build','firmware_factory_build'):
                if type(result.get('signed', False)) is not bool:
                    raise ValueError('输出文件状态无效')
                if result.get('signed') and not (
                        isinstance(result.get('candidate'), str) and result['candidate'].strip()):
                    raise ValueError('缺少输出文件记录')
        return dict(status, action=action)
    except (OSError, ValueError, OverflowError) as exc:
        return dict(phase='FAILED', action=action, error='无法确认任务结果，请保留原记录并核对日志：'+str(exc))


def worker_command(request):
    if getattr(sys, 'frozen', False):
        return [sys.executable, '--worker', str(request)]
    from .paths import ROOT
    return [sys.executable, '-u', str(ROOT / 'desktop.py'), '--worker', str(request)]


def sound_summary(root):
    """Which sound operation is unresolved, without audio or camera buffers."""
    path=root/'sound.private.json'
    if not path.is_file():return {}
    state=json.loads(path.read_text(encoding='utf-8'))
    def plain(values):
        return {k:v for k,v in values.items() if v is None or isinstance(v,(bool,int,float))
                or (isinstance(v,str) and len(v)<=600)}
    summary=plain(state)
    summary.update(pending=state.get('pending'),history=[plain(h) for h in state.get('history',[])[-10:]])
    jobs={}
    for key in ('pending_job','audio_job','native_job','boot_job'):
        folder=(state.get('pending') or {}).get('job') if key=='pending_job' else state.get(key)
        record=Path(folder or '','job.private.json')
        if not folder or not record.is_file():continue
        value=json.loads(record.read_text(encoding='utf-8'))
        row=plain(value)
        events=value.get('journal') or value.get('events') or []
        row['events']=[e.get('event') for e in events[-30:] if isinstance(e,dict)]
        row['files']=sorted(p.name for p in Path(folder).iterdir())[:50]
        jobs[key]=row
    summary['jobs']=jobs
    return {'sound-summary.json':summary}


def trust_restore_summary(root,source):
    """Inspect saved failure images on the PC; never reconnect to the camera."""
    from . import updaterimage
    paths=(root/'original-updater.private.img',Path(source)/'candidate-updater.private.img',
           root/'current-updater.private.img')
    if not all(p.is_file() for p in paths):
        return dict(available=False,reason='本地恢复对照镜像不完整；原始文件未放入诊断包。')
    if any(p.stat().st_size!=updaterimage.PARTITION_BYTES for p in paths):
        return dict(available=False,reason='本地恢复对照镜像长度不符；原始文件未放入诊断包。')
    _,report=updaterimage.restore_plan(*(p.read_bytes() for p in paths))
    return dict(available=True,**report)


def transaction_summaries(job):
    """Include original failure stages, never program/settings snapshots."""
    request_path=Path(job)/'request.private.json'
    if not request_path.is_file():return {}
    request=json.loads(request_path.read_text(encoding='utf-8'))
    folder=request.get('arguments',{}).get('workspace')
    if not folder:return {}
    if request.get('action','').startswith('sound_'):
        return sound_summary(Path(folder))
    root=Path(folder);result={};children=[root]
    pointer=Path(job)/'backend-workspace.private.json'
    if pointer.is_file():
        children=[Path(json.loads(pointer.read_text(encoding='utf-8'))['workspace'])]
    elif request.get('action') in ('vertical_enable','vertical_disable') and not (root/'direct.private.json').is_file():
        # Persistent vertical actions use a fresh child below the page's root.
        # Include the actual child; the old export omitted its native result.
        children=[p.parent for p in sorted(root.glob('persistent-*/direct.private.json'),key=lambda p:p.stat().st_mtime_ns)[-3:]]
    fields=('schema','phase','mode','failed_during','error','error_type','completed_steps',
            'install_workspace','failed_install_workspaces','names_cleanup_pending',
            'readonly_after_reload_verified','private_sound_files_removed','native_portrait','restore_voice')
    setup=root/'setup.private.json'
    if setup.is_file():
        state=json.loads(setup.read_text(encoding='utf-8'))
        result['setup-summary.json']={k:state[k] for k in fields if k in state}
        children=[Path(state.get('install_workspace') or root/'install')]
        children.extend(Path(p) for p in state.get('failed_install_workspaces',[])[-5:])
    for i,child in enumerate(dict.fromkeys(children)):
        trust=child/'trust-install.private.json'
        if trust.is_file():
            try:
                state=json.loads(trust.read_text(encoding='utf-8'))
                keys=(*fields,'write_attempted','current_window','backup_verified','partition_readback_verified',
                    'new_boot_observed','updater_boot_verified','camera_io','physical_tested')
                result['trust-summary-%d.json'%i]=direct_summary(state,keys)
                source=state.get('source_workspace') or request.get('arguments',{}).get('source_workspace')
                if state.get('mode')=='trust_restore' and source:
                    try:
                        result['trust-restore-comparison-%d.json'%i]=trust_restore_summary(child,source)
                    except (OSError,ValueError) as exc:
                        result['trust-restore-comparison-%d.json'%i]=dict(available=False,error=str(exc))
            except (OSError,ValueError,TypeError) as exc:
                result['trust-summary-%d.json'%i]={'read_error':str(exc)}
        version=child/'version-restore.private.json'
        if version.is_file():
            try:
                state=json.loads(version.read_text(encoding='utf-8'))
                keys=(*fields,'target_version','version_before_hex','version_after_hex',
                    'version_write_attempted','version_write_bytes','normal_usb_returned',
                    'program_writes','setting_writes','wbi_writes','reboot_performed',
                    'card_update_required','factory_restored','updater_trust_restored')
                result['version-restore-summary-%d.json'%i]=direct_summary(state,keys)
            except (OSError,ValueError,TypeError) as exc:
                result['version-restore-summary-%d.json'%i]={'read_error':str(exc)}
        path=child/'direct.private.json'
        if path.is_file():
            try:
                state=json.loads(path.read_text(encoding='utf-8'))
                result['direct-summary-%d.json'%i]=direct_summary(state,fields)
            except (OSError,ValueError,TypeError) as exc:
                result['direct-summary-%d.json'%i]={'read_error':str(exc)}
        for n,temporary in enumerate(sorted(child.glob('direct.private.json.*.new'),key=lambda p:p.stat().st_mtime_ns)[-3:]):
            try:
                pending=json.loads(temporary.read_text(encoding='utf-8'))
                summary=direct_summary(pending,fields)
            except (OSError,ValueError,TypeError) as exc:
                summary={'read_error':str(exc)}
            summary['record_status']='unpublished-host-journal'
            result['direct-pending-%d-%d.json'%(i,n)]=summary
    return result


def direct_summary(state,fields):
    summary={k:state[k] for k in fields if k in state}
    summary['journal']=[]
    for event in state.get('journal',[]):
        row={k:event[k] for k in ('event','stage','mode') if k in event}
        if isinstance(event.get('result'),dict):
            row['result']={k:event['result'][k] for k in ('phase','status','windows','mode',
                'staged','linked','committed','restored','rollback','remount','readonly','cleanup',
                'failure_group','failure_step','progress_bytes','available_bytes','required_bytes',
                'created','removed','source_sizes',
                'resource_kind','resource_file','index','requested_offset','requested_bytes',
                'program','expected_bytes','actual_bytes','first_difference') if k in event['result']}
            # These are public look indices/values, not program or sensor
            # bytes. Keep the binding report that older exports discarded.
            native=event['result']
            targets=native.get('targets')
            if isinstance(targets,list) and targets and all(isinstance(t,dict)
                    and t.get('key') in {*(0x02cf0cd0+2*i for i in range(6)),0x02cf1287,0x02cf1289}
                    and type(t.get('index')) is int and t['index'] in range(10,18)
                    and type(t.get('value')) is int and t['value'] in range(12) for t in targets):
                row['result']['targets']=[{k:t[k] for k in ('key','index','value')} for t in targets]
                for key in ('before','after'):
                    value=native.get(key)
                    if isinstance(value,list) and len(value)==18 and all(type(v) is int and 0<=v<=0xffffffff for v in value):
                        row['result'][key]=value
                for key in ('current','changed_mask'):
                    if type(native.get(key)) is int:row['result'][key]=native[key]
        summary['journal'].append(row)
    return summary


def export_support(job, destination):
    """Export diagnostic text only; never programs, sensor calibration or photos."""
    job = Path(job)
    destination = Path(destination)
    if destination.exists():
        raise FileExistsError(str(destination))
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_name(destination.name + '.' + uuid.uuid4().hex[:8] + '.new')
    summary = {'app_version': VERSION, 'platform': platform.platform(),
               'python': sys.version, 'camera_binaries_included': False,
               'contains_local_paths': True}
    try:
        with zipfile.ZipFile(temporary, 'x', zipfile.ZIP_DEFLATED) as archive:
            archive.writestr('environment.json', json.dumps(summary, indent=2))
            for name in ['request.private.json', 'status.private.json', 'worker.log',
                         'process.log', 'result.private.json', 'driver-report.private.json',
                         'authorization.private.json','authorization.stdout.log','authorization.stderr.log',
                         'privilege.private.json','usb-stability.private.json','backend-workspace.private.json']:
                path = job / name
                if path.is_file():
                    archive.write(path, 'diagnostics/' + name)
            try:
                for name,value in transaction_summaries(job).items():
                    archive.writestr('diagnostics/transactions/'+name,json.dumps(value,ensure_ascii=False,indent=2))
            except (OSError,ValueError,TypeError) as exc:
                archive.writestr('diagnostics/transactions/read-error.txt',str(exc))
            # SetupAPI is particularly useful for driver installation failures.
            setupapi = Path(os.environ.get('WINDIR', 'C:/Windows')) / 'INF/setupapi.dev.log'
            if sys.platform == 'win32' and setupapi.exists():
                try:
                    with setupapi.open('rb') as stream:
                        stream.seek(max(0, setupapi.stat().st_size - 512000))
                        archive.writestr('diagnostics/setupapi-tail.log', stream.read())
                except OSError as exc:
                    archive.writestr('diagnostics/setupapi-read-error.txt', str(exc))
        if destination.exists():
            raise FileExistsError(str(destination))
        os.replace(temporary, destination)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise
    return str(destination)
