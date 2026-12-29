"""Compose selected imports and ST resets without unrelated feature toggles."""


def options(rows,*,allow_menu_icons=False,custom_slots=6):
    from looktool import bundle
    if not rows:
        raise ValueError('请至少添加一个操作项；未添加的槽位保持原样。')
    writes,resets,operations,seen=[],[],[],set()
    for row in rows:
        slot=row.get('slot');action=row.get('action','write')
        if type(slot) is not int or slot not in range(1,custom_slots+1) or slot in seen:
            raise ValueError('每个目标槽位只能有一个操作，范围为 1–%d。'%custom_slots)
        seen.add(slot)
        if action=='restore':
            resets.append(slot);operations.append(dict(slot=slot,action=action))
        elif action=='write':
            path=row.get('path') or row.get('file')
            if not path:raise ValueError('请为自订 %s 选择 A7Look 文件。'%slot)
            name=row.get('name') or ''
            if not isinstance(name,str):raise ValueError('外观名称必须是文字。')
            value=dict(slot=slot,path=path,name=name.strip())
            writes.append(value);operations.append(dict(value,action=action))
        else:raise ValueError('Unknown slot operation: '+str(action))
    result, _ = bundle.documents(dict(looks=writes,reset_slots=resets,slot_operations=operations,
        fl23=False,sound=False,vertical_persistent=False),allow_menu_icons=allow_menu_icons,custom_slots=custom_slots)
    resolved={r['slot']:r for r in result['looks']}
    result['slot_operations']=[dict(resolved[r['slot']],action='write') if r['action']=='write' else r for r in operations]
    return result


def read_only_failure(state):
    """Only retry a failure with evidence that persistent writing never began."""
    if state.get('phase')!='NEEDS_REVIEW' or state.get('failed_during') not in ('READING','PLANNED','PREFLIGHT_VERIFIED'):
        return False
    events=state.get('journal')
    if events is None:events=[]
    # A malformed journal cannot prove that writing never began.
    if not isinstance(events,list):return False
    pending=None
    for entry in events:
        if not isinstance(entry,dict):return False
        event=entry.get('event')
        if not isinstance(event,str) or not event:return False
        if event not in ('native_stage_intent','native_intent','native_cleanup_verified'):continue
        mode=entry.get('mode')
        if type(mode) is not int or mode!=0:return False
        stage=entry.get('stage')
        if not isinstance(stage,str) or not stage:return False
        if event=='native_stage_intent':
            if pending is not None:return False
            pending=stage
        elif stage!=pending:return False
        elif event=='native_cleanup_verified':pending=None
    return pending is None
