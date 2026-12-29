"""Daily look/sound actions share the camera API across USB and Wi-Fi."""
from contextlib import nullcontext
import json
from pathlib import Path

from . import cameraapi
from .paths import write_json

LOOK_ACTIONS={'direct_looks_import','direct_look_import','direct_slot_default','ssh_save_looks'}
SWITCHES={
    'sound_on':('electronic','on'),'sound_off':('electronic','off'),
    'sound_mechanical_on':('mechanical','on'),'sound_mechanical_off':('mechanical','off'),
    'direct_sound_enable':('electronic','on'),'direct_sound_disable':('electronic','off'),
    'direct_sound_mechanical_enable':('mechanical','on'),'direct_sound_mechanical_disable':('mechanical','off'),
    'sound_restore_sound':('both','reset'),'direct_sound_reset':('both','reset'),
    'direct_sound_restore':('both','reset')}
SOUND_ACTIONS={'sound_install','sound_verify','ssh_sound_custom','ssh_sound_switch','ssh_sound_task',*SWITCHES}
SSH_WRITES={'ssh_save_looks','ssh_sound_custom','ssh_sound_switch'}
UNRESOLVED_PHASES={'ATTEMPTED','REPLIED','NEEDS_REVIEW'}


def _rejected_before_write(state):
    rows=state.get('results')
    # The camera emits this exact reply when it cannot take the resource lock.
    # A later busy reply in a partially committed batch still needs review.
    return (state.get('phase') in ('REPLIED','NEEDS_REVIEW','NOT_STARTED')
            and state.get('pending') is None and not state.get('partial_commits')
            and isinstance(rows,list) and len(rows)==1 and isinstance(rows[0],dict)
            and rows[0].get('response')=={'state':'failed','error':'busy'})


def require_resolved_previous_ssh(args):
    for key in ('previous_look_update','previous_sound_update'):
        if not args.get(key):
            continue
        record=Path(args[key])/'command.private.json'
        try:
            previous=json.loads(record.read_text(encoding='utf-8'))
        except FileNotFoundError:
            continue
        if not isinstance(previous,dict):
            raise ValueError('相机写入记录格式错误：'+str(record))
        if previous.get('phase') in UNRESOLVED_PHASES and not _rejected_before_write(previous):
            raise RuntimeError('上次写入结果仍待核对。请保留原记录：'+str(record))


# Camera error codes stay in the message for diagnostics; known pre-write codes get a hint.
CAMERA_ERRORS={
    'undo-create':'相机无法在 /setting 新建撤销记录，本次没有写入。旧版机内 API 不会清理已完成的撤销记录，'
                  '多次保存后可能占满该分区；请用当前版本重新生成并刷入固件，新版使用 RAM 撤销缓存并清理已完成的旧记录。'}


def camera_error(response):
    code=response.get('error')
    if not code:return '相机未确认写入完成；没有重试。'
    hint=CAMERA_ERRORS.get(code)
    return f'{hint}（{code}）' if hint else str(code)


def look_rows(action,args,*,documents=None):
    rows=args.get('operations',args.get('looks',[]))
    if action=='direct_look_import':rows=[dict(slot=args['slot'],path=args['look'],name=args.get('name'),action='write')]
    if action=='direct_slot_default':rows=[dict(slot=args['slot'],action='restore')]
    if not rows:raise ValueError('请至少添加一个槽位操作。')
    prepared=[];seen=set()
    for row in rows:
        if not isinstance(row,dict):raise ValueError('外观操作项格式不正确。')
        slot=row.get('slot')
        if type(slot)is not int or slot<1 or slot in seen:raise ValueError('槽位需为正整数，每个槽位只添加一次。')
        seen.add(slot)
        if row.get('action','write')=='restore':
            from looktool.iconfile import from_text
            from .iconprotocol import pack
            title,payload='ST',pack(bytes(1324),from_text('ST'))
        elif row.get('action','write')=='write':
            source=row.get('path')or row.get('file')
            if not source:raise ValueError('请先选择 A7Look 文件。')
            name=row.get('name')
            if name is not None and not isinstance(name,str):raise ValueError('外观名称必须是文字。')
            name=(name or '').strip() or None
            if documents is None:title,payload=cameraapi.prepare_look(source,name)
            else:
                title,payload,document=cameraapi.prepare_look(source,name,include_document=True)
                documents.append((slot,document))
        else:raise ValueError('Unknown slot action')
        if not isinstance(title,str) or not 1<=len(title.encode('utf-8'))<=63 or any(ord(c)<32 for c in title):
            raise ValueError('外观名称需为 1–63 UTF-8 字节。')
        prepared.append((slot,title,payload))
    return prepared


def run(action,args,job,*,connection=None):
    if action in SSH_WRITES:
        require_resolved_previous_ssh(args)
    look=action in LOOK_ACTIONS
    query=action in ('sound_verify','ssh_sound_task','api_task')
    documents=[]
    rows=look_rows(action,args,documents=documents) if look else []
    payload=None
    if not look and not query:
        if action in SWITCHES:selection,operation=SWITCHES[action]
        else:
            selection=args.get('sound_target',args.get('selection','electronic'))
            operation='custom' if action in ('sound_install','ssh_sound_custom') else 'on' if args['enabled'] else 'off'
        if selection not in ('electronic','mechanical','both'):raise ValueError('请选择快门声音的应用范围。')
        if operation=='custom':
            from .actions.sound import converted_file
            payload=converted_file(args.get('sound_workspace')or args['workspace']).read_bytes()
            if not payload or len(payload)>51136 or len(payload)%64 or any(v>8 for v in payload[::32]):
                raise ValueError('音效数据格式或长度不符。')
    output=Path(args.get('workspace')or job);output.mkdir(parents=True,exist_ok=True)
    record=output/'command.private.json'
    had_unknown=False;previous={}
    if record.is_file():
        previous=json.loads(record.read_text(encoding='utf-8'))
        if not isinstance(previous,dict):raise ValueError('历史机内 API 任务记录格式无效，请保留原记录')
    known_rejection=_rejected_before_write(previous)
    had_unknown=previous.get('phase') in UNRESOLVED_PHASES and not known_rejection
    if connection is None:
        if action.startswith('ssh_') or args.get('_api_transport')=='ssh':
            from .sshupdates import Connection
            session=nullcontext(Connection(args['bind_ip'],args.get('client_private'),args.get('host_public'),Path(job)/'ssh-connection'))
        else:
            from .usbapi import Connection
            session=Connection(Path(job)/'usb-api',zig=args.get('zig'),drivers_prepared=args.get('drivers_prepared',False))
    else:session=nullcontext(connection)
    results=[]
    state=dict(schema='a7c2-camera-api-job/1',action=action,workspace=str(output),results=results,
        camera_io=True,physical_tested=False,mode='install_all' if look else 'sound_update')
    if query and previous:
        if previous.get('schema')=='a7c2-camera-api-job/1':state.update(previous,action=action)
    def observe_incomplete(response):
        phase=previous.get('phase')
        state.update(previous,action=action,phase='NOT_STARTED'if known_rejection else phase if phase in ('PARTIALLY_APPLIED','REJECTED','NOT_STARTED')else'NEEDS_REVIEW',
            observed_task=response,write_resubmitted=False,result_reconciled=False,
            message='已读取相机任务状态。上次批次结果需要逐槽核对，详情已保留在任务记录中。')
        if 'slots'in response:state['available_slots']=response['slots']
        write_json(record,state)
        return state
    with session as channel:
        if had_unknown or (query and known_rejection):
            return observe_incomplete(cameraapi.call(channel,'task'))
        if query:
            response=cameraapi.call(channel,'task')
            if had_unknown or previous.get('phase')in ('PARTIALLY_APPLIED','REJECTED','NOT_STARTED'):
                return observe_incomplete(response)
        else:
            info=cameraapi.preflight(channel,look=look)
            state['available_slots']=info.get('slots',[])
            if info.get('api_protocol')!=2:raise ValueError('请先使用含最新版机内 API 的 3.10 固件；本次没有写入。')
            if look:
                for slot,_,packet in rows:
                    if slot not in info.get('slots',[]):raise ValueError('此槽位未启用：'+str(slot))
                    cameraapi.require_look(info,packet)
            elif operation not in info.get('sound_operations',[]):raise ValueError('机内 API 不支持此音效操作。')
            elif operation=='custom' and info.get('sound_loader_max_buffers')!=2:
                raise ValueError('请先更新含声音缓冲共享修复的 3.10 固件或机内 API，再保存自定义声音。')
            try:
                requests=[('look',(slot,title),packet)for slot,title,packet in rows] if look else [('sound',(selection,operation),payload)]
                for op,arguments,packet in requests:
                    state.update(phase='ATTEMPTED',pending=dict(operation=op,arguments=arguments));write_json(record,state)
                    response=cameraapi.call(channel,op,*arguments,payload=packet)
                    results.append(dict(operation=op,arguments=arguments,response=response))
                    state.update(phase='REPLIED',pending=None);write_json(record,state)
                    if response.get('state')!='pending_reload':
                        reason=camera_error(response)
                        if type(response.get('errno'))is int:reason+=' (errno %d)'%response['errno']
                        raise RuntimeError(reason)
            except BaseException as exc:
                replied=state.get('phase')=='REPLIED'
                committed=sum(1 for row in results if isinstance(row.get('response'),dict) and row['response'].get('state')=='pending_reload')
                phase='ROLLED_BACK'if replied and not committed and response.get('rollback_complete')else'NEEDS_REVIEW'
                if replied and response.get('write_attempted')is False:
                    phase='PARTIALLY_APPLIED'if committed else'REJECTED'
                if _rejected_before_write(state):phase='NOT_STARTED'
                state.update(phase=phase,error=str(exc))
                if committed:state['partial_commits']=committed
                if not replied:
                    try:state['observed_task']=cameraapi.call(channel,'task')
                    except Exception:pass
                write_json(record,state);raise
    phase={'pending_reload':'AWAITING_RELOAD','active':'LOADED','idle':'IDLE','rolled_back':'ROLLED_BACK','running':'RUNNING','failed':'NEEDS_REVIEW'}.get(response.get('state'),'NEEDS_REVIEW')
    state.update(response,phase=phase,reload_required=response.get('state')=='pending_reload',
        runtime_verified=False,full_program_replacement=False,ap_program_written=False,cp_file_updated=not query,uses_camera_api=True)
    if look:state.update(slots=[r[0]for r in rows],operations=[dict(slot=s,name=t)for s,t,_ in rows])
    if not look and not query:state.update(selection=selection,command=operation)
    write_json(record,state)
    sources=[(slot,doc)for slot,doc in documents if doc.get('id')is not None and doc.get('raw_profile')]
    if look and phase=='AWAITING_RELOAD'and sources:
        # These are ID-to-DCP associations. Running camera color/ID memory
        # remains unchanged until the already required cold reload.
        try:
            from looktool import rawidentity
            state['raw_profile_sync']=rawidentity.activated([doc for _,doc in sources],
                [slot for slot,_ in sources],Path(job).name,None)
        except (OSError,ValueError,KeyError)as exc:
            state['raw_profile_sync']=dict(status='profile_sync_failed',error=str(exc))
        write_json(record,state)
    return state
