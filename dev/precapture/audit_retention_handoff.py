"""CLI and compatibility exports for the shared original handoff fixture.

No native writer, sensor or physical camera operations execute.
"""
import argparse
import hashlib
import json
from pathlib import Path
from support.native_handoff import (audit, QUEUE, POOL, CONTEXT, LOCK,
    CPU_TABLE, LOCK_TABLE, FRAME, HOLDER, STACK)
from support.reference import SPECS

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('cp','current-cp','output'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();cp=a.cp.read_bytes();current=a.current_cp.read_bytes()
    assert hashlib.sha256(cp).hexdigest()==SPECS['a7c2-2.01']['sha256']
    d=audit(cp)
    for s in d['source_spans']:
        at=int(s['offset'],16);assert current[at:at+s['bytes']]==cp[at:at+s['bytes']]
    d.update(schema='OFFLINE_NATIVE_RETENTION_HANDOFF/1',camera_io=False,current_FILE_spans_match=True)
    with a.output.open('x',encoding='utf-8') as f:json.dump(d,f,indent=2)
    print(len(d['cases']),'original handoff cases passed;no native writer or camera IO')


if __name__=='__main__':main()
