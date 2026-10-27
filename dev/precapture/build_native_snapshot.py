"""Build a fixed SDK metadata transaction;no camera access."""
import json,subprocess
from pathlib import Path

def build(zig,out,nonce,report_path,self_path='/tmp/jiritsu/libJit.so'):
    if not 0<nonce<1<<64:raise ValueError('Nonzero u64 nonce required')
    for p in (report_path,self_path):
        if not p.startswith('/tmp/jiritsu/') or any(x in ('','.','..') for x in p.split('/')[1:]):raise ValueError('Owned temporary path required')
    out=Path(out);out.mkdir(exist_ok=False);root=Path(__file__).parent
    (out/'pc_snapshot_profile.private.h').write_text(
        '#define PC_SNAPSHOT_NONCE '+str(nonce)+'ull\n#define PC_SNAPSHOT_REPORT '+json.dumps(report_path)+
        '\n#define PC_SNAPSHOT_SELF '+json.dumps(self_path)+'\n')
    target=out/'snapshot.so'
    r=subprocess.run([str(zig),'cc','-target','aarch64-linux-gnu.2.25','-Os','-shared','-fPIC',
        '-fvisibility=hidden','-I',str(out),str(root/'native_snapshot.c'),'-ldl','-o',str(target)],capture_output=True,text=True,timeout=120)
    if r.returncode:raise RuntimeError(r.stderr[-3000:])
    if target.stat().st_size>65536:raise ValueError('SDK metadata worker exceeds upload extent')
    return target
