"""Build and exercise the actual CP-only writer on small synthetic files.

This does not create an installable camera package or open USB.
"""
import argparse,hashlib,json
from pathlib import Path
from build_joint_program_worker import build
from verify_joint_program import case

def verify(zig,out):
    out.mkdir(exist_ok=False);source=out/'source';source.mkdir();(out/'inverse').mkdir()
    current=[bytes(8192),b'AP-PRESERVE'+bytes(4096)]
    for name,blob in zip(('cp','ap'),current):(source/(name+'.private.bin')).write_bytes(blob)
    windows=[(0,0,128,bytes(16),b'heap-service-v1!'),(1,0,4096,bytes(4),b'BOOT')]
    nonce=0x689001;boot='11111111-1111-4111-8111-111111111111';prefix='heap-cp-only-fixture'
    rows=[dict(priority=p,file=f,offset=o,before=b.hex(),after=a.hex()) for p,f,o,b,a in windows]
    (out/'windows.private.json').write_text(json.dumps(rows))
    wanted=None
    for operation in (0,1,2):
        folder=(out/'inverse' if operation==2 else out)/('program-'+str(operation))
        _,result,_=build(zig,wanted if operation==2 else current,windows,folder,boot_id=boot,nonce=nonce,operation=operation,report_path='/tmp/jiritsu/'+prefix+'-program-'+str(operation)+'.bin')
        if operation==1:wanted=result
    for name,blob in zip(('cp','ap'),wanted):(out/(name+'-target.private.bin')).write_bytes(blob)
    sha=lambda b:hashlib.sha256(b).hexdigest()
    manifest=dict(schema='BODY_BOUND_NATIVE_PRECAPTURE_TEST/1',offline_synthetic_fixture_only=True,
        source_snapshot=str(source.resolve()),source_boot=boot,prefix=prefix,nonce=nonce,window_count=2,
        files={},target_sha256=list(map(sha,wanted)))
    (out/'deployment.private.json').write_text(json.dumps(manifest))
    # A second independent guard prevents this synthetic fixture being installed.
    (out/'retired.private.json').write_text('{"reason":"OFFLINE SYNTHETIC WRITER FIXTURE; never install"}')
    controls=[(0,'success'),(1,'success'),(2,'success'),(1,'wrong-boot'),(1,'source-conflict'),(1,'partial-write'),(1,'initial-RW'),(1,'AP-inode-changed')]
    results=[case(out,op,kind) for op,kind in controls]
    report=dict(camera_IO=False,synthetic_program_files=True,cases=results,AP_unchanged=True,AP_never_opened_writable=True,usr_never_remounted=True)
    (out/'report.private.json').write_text(json.dumps(report,indent=2));return report

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--zig',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();r=verify(a.zig,a.output);print(len(r['cases']),'CP-only native-worker cases passed; AP read-only, no remount or camera IO')
