"""Prepare/install/load a body-bound pre-capture test candidate explicitly.

No device access on import or build. acquire/install/load/status are separate
commands;program writes require the explicit confirmation argument. Unknown
outcomes retain their transaction and never trigger inverse or retransmission.
"""
import argparse,json,secrets,time,zlib
from pathlib import Path
from build_joint_program_worker import build as program_build,ordered_windows
from build_native_ap_binding import build as binding_build
from build_native_bootstrap import build as sdk_build
from build_native_snapshot import build as snapshot_build
from support.joint_host import (Device,PROGRAMS,acquire,compact,decode_program,decode_sdk,
    decode_snapshot,journal,rebase,save,save_json,sha,ProgramTransactionError)

def read_json(path):return json.loads(Path(path).read_text())

def require_not_retired(folder):
    if (Path(folder)/'retired.private.json').exists():
        raise ValueError('Retired physical-test candidate;retain evidence,no reload')
def prepare(snapshot,ap_layout,cp_layout,core,zig,out,*,inverse=False,nonce=None,boot_receipt=None,boot_receipt_nonce=None,target_paths=None):
    snapshot,out=Path(snapshot),Path(out)
    source=read_json(snapshot/('snapshot.private.json' if (snapshot/'snapshot.private.json').exists() else 'source.private.json'))
    if boot_receipt is not None:
        proof_nonce=boot_receipt_nonce if boot_receipt_nonce is not None else nonce
        if proof_nonce is None:raise ValueError('Existing native boot proof requires its exact receipt nonce')
        source.update(decode_snapshot(boot_receipt,proof_nonce))
    if source.get('schema') not in ('FRESH_BODY_PRECAPTURE_SNAPSHOT/1','CURRENT_BODY_PROGRAMS_BACKED_UP/1') or source['binding_loaded']:raise ValueError('Verified current-body snapshot required')
    if cp_layout.get('high_image_version')!=5:raise ValueError('Native-S1 admission CP image v5 required')
    current=[(snapshot/(n+'.private.bin')).read_bytes() for n in ('cp','ap')]
    for label in ('backup-a','backup-b'):
        manifest=read_json(snapshot/label/'manifest.private.json')
        if manifest['identity']!=source['identity']:raise ValueError('Backup body identity mismatch')
        for name,raw in zip(('cp','ap'),current):
            if zlib.decompress((snapshot/label/(name+'.z')).read_bytes())!=raw:raise ValueError('Independent program backup differs')
            if manifest['files'][name]['sha256']!=sha(raw):raise ValueError('Backup program manifest differs')
    windows=ordered_windows(ap_layout,cp_layout);wanted=rebase(current,windows,inverse)
    if rebase(wanted,windows,not inverse)!=current:raise ValueError('Exact joint inverse did not reconstruct current programs')
    out.mkdir(exist_ok=False)
    if nonce is None:nonce=(secrets.randbits(32)<<32)|(secrets.randbelow(0x7ffffffe)+1)
    if not 0<nonce<1<<64 or not 0<nonce&0xffffffff<=0x7fffffff:raise ValueError('S1 preparation nonce domain refused')
    prefix='pc-%016x'%nonce
    targets={n:Path(target_paths[n]) if target_paths and n in target_paths else out/(n+'-target.private.bin') for n in ('cp','ap')}
    for name,blob in zip(('cp','ap'),wanted):
        if target_paths and name in target_paths:
            if targets[name].read_bytes()!=blob:raise ValueError('Reused immutable target differs from current body plan')
        else:save(targets[name],blob)
    save_json(out/'windows.private.json',[dict(priority=p,file=f,offset=a,before=b.hex(),after=c.hex()) for p,f,a,b,c in windows])
    operations=(2,) if inverse else (0,1)
    for operation in (operations if source['boot_id'] else ()):
        _,predicted,_=program_build(zig,current,windows,out/('program-'+str(operation)),boot_id=source['boot_id'],nonce=nonce,
            operation=operation,report_path='/tmp/jiritsu/'+prefix+'-program-'+str(operation)+'.bin')
        if predicted!=(wanted if operation else current):raise ValueError('Native program plan differs from host inverse')
        compact(zig,out/('program-'+str(operation))/'joint-program-worker.so',out/('program-'+str(operation)+'.so'))
    profile=None
    if not inverse:
        compact(zig,core,out/'a7c2-precapture.so')
        binding,profile=binding_build(zig,out/'a7c2-precapture.so',targets['ap'],out/'binding-build',ap_layout=ap_layout)
        compact(zig,binding,out/'a7c2-precapture-binding.so')
        profile['binding_sha256']=sha((out/'a7c2-precapture-binding.so').read_bytes())
        save_json(out/'binding.private.json',profile)
        for op in range(1,10):
            blob=sdk_build(zig,out/'a7c2-precapture-binding.so',profile,out/('sdk-'+str(op)),operation=op,nonce=nonce,
                binding_path='/tmp/jiritsu/'+prefix+'-binding.so',core_path='/tmp/jiritsu/'+prefix+'-core.so',
                report_path='/tmp/jiritsu/'+prefix+'-sdk-'+str(op)+'.bin')
            compact(zig,blob,out/('sdk-'+str(op)+'.so'))
    manifest=dict(schema='BODY_BOUND_NATIVE_PRECAPTURE_TEST/1',private_body_programs=True,
        hardware_validated=False,identity=source['identity'],source_snapshot=str(snapshot.resolve()),
        source_boot=source['boot_id'],source_AP_pid=source['AP_pid'],boot_binding_required=not bool(source['boot_id']),nonce=nonce,prefix=prefix,operation=2 if inverse else 1,
        window_count=len(windows),source_sha256=list(map(sha,current)),target_sha256=list(map(sha,wanted)),
        binding_profile=profile,CP_image_version=5,trace_ABI=4,SDK_ABI=4,
        manual_in_camera_enable_required=True,automatic_inverse=False,
        target_paths={n:str(path.resolve()) for n,path in targets.items()},
        files={p.name:sha(p.read_bytes()) for p in out.glob('*.so')})
    save_json(out/'deployment.private.json',manifest);journal(out,'PREPARED_EXACT_BODY_WINDOWS_AND_INVERSE')
    return manifest

def verify_package(folder):
    folder=Path(folder);m=read_json(folder/('deployment.bound.private.json' if (folder/'deployment.bound.private.json').exists() else 'deployment.private.json'))
    if m['schema']!='BODY_BOUND_NATIVE_PRECAPTURE_TEST/1':raise ValueError('Unexpected deployment recipe')
    for name,h in m['files'].items():
        if '/' in name or '\\' in name or sha((folder/name).read_bytes())!=h:raise ValueError('Own executable package changed')
    for name,h in zip(('cp','ap'),m['target_sha256']):
        target=Path(m.get('target_paths',{}).get(name,folder/(name+'-target.private.bin')))
        if sha(target.read_bytes())!=h:raise ValueError('Target program changed')
    return m
def install(device,folder,confirmed):
    folder=Path(folder);require_not_retired(folder);m=verify_package(folder)
    if not confirmed:raise ValueError('Concrete program-write confirmation required')
    if not m['source_boot'] or m.get('boot_binding_required'):raise ValueError('Fresh native boot binding required before program writes')
    if device.identity!=m['identity']:raise ValueError('Wrong body')
    current=[device.read(p) for p in PROGRAMS]
    if list(map(sha,current))!=m['source_sha256']:raise ValueError('Current programs changed;prepare from a new snapshot')
    settings=device.settings();operation=m['operation']
    for op in ((0,1) if operation==1 else (2,)):
        report='/tmp/jiritsu/'+m['prefix']+'-program-'+str(op)+'.bin'
        local=folder/('program-'+str(op)+'.receipt.bin')
        if op==0 and local.exists():
            raw=device.read(report)
            if raw!=local.read_bytes():raise ValueError('Saved read-only preflight receipt differs;no replay')
        else:raw=device.invoke((folder/('program-'+str(op)+'.so')).read_bytes(),report,folder,'program-'+str(op))
        try:proof=decode_program(raw,m['nonce'],op,m['window_count'])
        except ProgramTransactionError as error:
            if not error.no_program_write:device.unknown()
            journal(folder,'NATIVE_PROGRAM_REFUSED',**error.report);raise
        except BaseException:device.unknown();raise
        journal(folder,'PROGRAM_RECEIPT',**proof)
    actual=[device.read(p) for p in PROGRAMS]
    if list(map(sha,actual))!=m['target_sha256']:
        device.unknown();raise ValueError('Full program readback differs;retain and stop,no inverse')
    try:preserved=device.settings_equal(settings,device.settings())
    except BaseException:device.unknown();raise
    if not preserved:
        device.unknown();raise ValueError('Settings changed during program transaction;retain and stop')
    journal(folder,'PROGRAMS_FULL_READBACK_SETTINGS_PRESERVED_AWAITING_COLD_BOOT')
    return dict(phase='AWAITING_COLD_BOOT',programs_read_back=True,settings_preserved=True)

def preflight(device,folder):
    folder=Path(folder);m=verify_package(folder)
    if m['operation']!=1 or not m['source_boot'] or m.get('boot_binding_required') or device.identity!=m['identity']:
        raise ValueError('Boot-bound matching-body installation package required')
    report='/tmp/jiritsu/'+m['prefix']+'-program-0.bin'
    raw=device.invoke((folder/'program-0.so').read_bytes(),report,folder,'program-0')
    proof=decode_program(raw,m['nonce'],0,m['window_count'])
    journal(folder,'READ_ONLY_NATIVE_PROGRAM_PREFLIGHT_PASSED',**proof)
    return dict(**proof,transaction_phase='NATIVE_PREFLIGHT_PASSED_NO_PROGRAM_OR_SETTINGS_WRITE')

def bind_boot(device,folder,zig,after_cold_boot):
    folder=Path(folder);m=verify_package(folder)
    if not after_cold_boot:raise ValueError('Owner cold-boot confirmation required before releasing old SDK staging')
    if device.identity!=m['identity']:raise ValueError('Wrong body')
    if (folder/'deployment.bound.private.json').exists():raise ValueError('Boot binding already consumed;retain,no replay')
    old=device.read('/tmp/jiritsu/libJit.so',True)
    if old is not None:
        source=Path(m['source_snapshot'])
        if not (source/'existing-sdk.private.so').exists() or old!=(source/'existing-sdk.private.so').read_bytes():
            raise ValueError('Existing SDK entry is not the archived known transaction;no replacement')
        for name in ('a7c2.dex.request','a7c2.dex.result'):
            if device.camera.read('/tmp/jiritsu/'+name,True)!=(source/(name+'.private.bin')).read_bytes():
                raise ValueError('Retained foreign request/receipt changed;no cleanup')
        journal(folder,'EXACT_ARCHIVED_OLD_SDK_UNLINK_INTENT',sha256=sha(old))
        if device.read('/tmp/jiritsu/libJit.so')!=old:raise ValueError('Old SDK changed before unlink')
        device.camera.link.select('/tmp/jiritsu/libJit.so');device.camera.link.jiritsu(18,b'\0\xff')
        if device.read('/tmp/jiritsu/libJit.so',True) is not None:device.unknown();raise ValueError('SDK unlink not verified')
        journal(folder,'OLD_SDK_EXACT_UNLINKED_OTHER_EXPERIMENT_FILES_PRESERVED')
    tag='boot-snapshot';output='/tmp/jiritsu/'+m['prefix']+'-'+tag+'.bin'
    worker=snapshot_build(zig,folder/tag,m['nonce'],output)
    proof=decode_snapshot(device.invoke(worker.read_bytes(),output,folder,tag),m['nonce'])
    if proof['binding_loaded']:raise ValueError('An experimental resident is still loaded;no program replacement')
    current=[device.read(p) for p in PROGRAMS]
    if list(map(sha,current))!=m['source_sha256']:raise ValueError('Programs changed since the two backups;prepare a fresh package')
    rows=read_json(folder/'windows.private.json')
    windows=[(w['priority'],w['file'],w['offset'],bytes.fromhex(w['before']),bytes.fromhex(w['after'])) for w in rows]
    for operation in ((0,1) if m['operation']==1 else (2,)):
        _,predicted,_=program_build(zig,current,windows,folder/('program-'+str(operation)),boot_id=proof['boot_id'],nonce=m['nonce'],
            operation=operation,report_path='/tmp/jiritsu/'+m['prefix']+'-program-'+str(operation)+'.bin')
        if list(map(sha,predicted))!=(m['target_sha256'] if operation else m['source_sha256']):raise ValueError('Boot-bound program plan mismatch')
        target=compact(zig,folder/('program-'+str(operation))/'joint-program-worker.so',folder/('program-'+str(operation)+'.so'))
        m['files'][target.name]=sha(target.read_bytes())
    m.update(source_boot=proof['boot_id'],source_AP_pid=proof['AP_pid'],boot_binding_required=False)
    save_json(folder/'boot-proof.private.json',proof)
    save_json(folder/'deployment.bound.private.json',m);journal(folder,'NATIVE_BOOT_BOUND_FULL_CURRENT_PROGRAMS_MATCH_BACKUPS')
    return dict(phase='BODY_BOUND_READY_FOR_PROGRAM_WRITE_REVIEW',program_or_setting_write=False)

def sdk(device,folder,m,op,*,query_id=None,zig=None):
    folder=Path(folder);tag='sdk-'+str(op) if query_id is None else 'query-'+query_id
    output='/tmp/jiritsu/'+m['prefix']+'-'+tag+'.bin'
    if query_id is None:blob=(folder/('sdk-'+str(op)+'.so')).read_bytes()
    else:
        built=sdk_build(zig,folder/'a7c2-precapture-binding.so',m['binding_profile'],folder/tag,operation=op,nonce=m['nonce'],
            binding_path='/tmp/jiritsu/'+m['prefix']+'-binding.so',core_path='/tmp/jiritsu/'+m['prefix']+'-core.so',report_path=output)
        blob=compact(zig,built,folder/(tag+'.so')).read_bytes()
    raw=device.invoke(blob,output,folder,tag)
    try:r=decode_sdk(raw,m['nonce'],op)
    except BaseException:device.unknown();raise
    journal(folder,'SDK_RECEIPT',operation=op,**r);return r
def wait(device,folder,m,op,phase,zig):
    # Each observation has a new fixed report. Only read-only observations
    # repeat;PREPARE,CONFIRM and menu installation never get retransmitted.
    for _ in range(20):
        r=sdk(device,folder,m,op,query_id=secrets.token_hex(8),zig=zig)
        if op==4:
            if r['nonce']!=m['nonce'] or r['binding_status'] or r['phase']==2:raise ValueError('Resident binding requires review')
            if r['phase']==phase:return r
        else:
            if r['menu_nonce']!=m['nonce'] or r['menu_status'] or r['menu_phase']==7:raise ValueError('Native menu requires review')
            if r['menu_phase']==phase:return r
        time.sleep(.25)
    raise ValueError('Resident operation still pending;retain and use status,never resend control')
def load(device,folder,zig):
    folder=Path(folder)
    require_not_retired(folder)
    m=verify_package(folder)
    if m['operation']!=1 or device.identity!=m['identity']:raise ValueError('Wrong body or inverse package')
    nonce=secrets.randbits(64)|1;tag='load-snapshot-'+secrets.token_hex(4)
    output='/tmp/jiritsu/'+m['prefix']+'-'+tag+'.bin'
    worker=snapshot_build(zig,folder/tag,nonce,output)
    proof=decode_snapshot(device.invoke(worker.read_bytes(),output,folder,tag),nonce)
    if proof['boot_id']==m['source_boot'] or proof['binding_loaded']:raise ValueError('A new cold boot with no active binding is required;no hot replacement')
    if list(map(sha,[device.read(p) for p in PROGRAMS]))!=m['target_sha256']:raise ValueError('Installed programs differ')
    device.upload('/tmp/jiritsu/'+m['prefix']+'-core.so',(folder/'a7c2-precapture.so').read_bytes())
    device.upload('/tmp/jiritsu/'+m['prefix']+'-binding.so',(folder/'a7c2-precapture-binding.so').read_bytes())
    r=sdk(device,folder,m,1)
    if r['phase']!=1 or r['nonce']!=m['nonce'] or r['binding_status']:raise ValueError('AP original-call binding did not qualify')
    sdk(device,folder,m,2);wait(device,folder,m,4,4,zig)
    sdk(device,folder,m,3);wait(device,folder,m,4,6,zig)
    sdk(device,folder,m,6);wait(device,folder,m,7,4,zig)
    save_json(folder/'loaded.private.json',dict(**proof,nonce=m['nonce'],default_OFF=True))
    journal(folder,'LOADED_DEFAULT_OFF_MY_MENU_INSTALLED_AWAITING_OWNER_CAPTURE_TEST')
    return dict(phase='LOADED_DEFAULT_OFF_AWAITING_CAPTURE_TEST')

def main():
    p=argparse.ArgumentParser(description=__doc__);s=p.add_subparsers(dest='command',required=True)
    a=s.add_parser('acquire');a.add_argument('--zig',type=Path,required=True);a.add_argument('--output',type=Path,required=True)
    b=s.add_parser('build')
    for n in ('snapshot','ap-layout','cp-layout','core','zig','output'):b.add_argument('--'+n,type=Path,required=True)
    b.add_argument('--inverse',action='store_true')
    for name in ('bind-boot','preflight','install','load','status'):
        c=s.add_parser(name);c.add_argument('--package',type=Path,required=True);c.add_argument('--zig',type=Path,required=True)
        if name=='install':c.add_argument('--confirmed-program-write',action='store_true')
        if name=='bind-boot':c.add_argument('--after-cold-boot',action='store_true')
    args=p.parse_args()
    if args.command=='build':
        r=prepare(args.snapshot,read_json(args.ap_layout),read_json(args.cp_layout),args.core,args.zig,args.output,inverse=args.inverse)
        print(json.dumps(dict(phase='PREPARED_FOR_REVIEW',operation=r['operation'],output=str(args.output))));return
    if args.command=='acquire':
        nonce=secrets.randbits(64)|1
        with Device('pc-%016x'%nonce) as device:r=acquire(device,args.zig,args.output,nonce)
        print(json.dumps(dict(phase='ACQUIRED_TWO_BACKUPS_VERIFIED',output=str(args.output))));return
    require_not_retired(args.package)
    m=verify_package(args.package)
    with Device(m['prefix'],m['identity']) as device:
        if args.command=='bind-boot':r=bind_boot(device,args.package,args.zig,args.after_cold_boot)
        elif args.command=='preflight':r=preflight(device,args.package)
        elif args.command=='install':r=install(device,args.package,args.confirmed_program_write)
        elif args.command=='load':r=load(device,args.package,args.zig)
        else:r=sdk(device,args.package,m,5,query_id=secrets.token_hex(8),zig=args.zig)
    print(json.dumps(r))
if __name__=='__main__':main()
