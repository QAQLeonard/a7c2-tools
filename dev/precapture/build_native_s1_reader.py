"""Build a retained read/detach client for the physically registered feature."""
import argparse,json
from pathlib import Path
from build_native_module_client import build


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('zig','profile','module','physical-result','output'):p.add_argument('--'+n,type=Path,required=True)
    for n in ('nonce','owner'):p.add_argument('--'+n,type=lambda s:int(s,0),required=True)
    p.add_argument('--prefix',required=True);a=p.parse_args()
    physical=json.loads(a.physical_result.read_text());feature=physical['passive_S1_feature']
    bound=dict(boot=physical['AP_boot_id'],owner=feature['owner'],nonce=feature['nonce'])
    print(build(a.zig,a.profile,a.module,a.output,nonce=a.nonce,owner=a.owner,
                old_boot=physical['AP_boot_id'],prefix=a.prefix,read_feature=bound))
