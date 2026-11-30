"""Execute original donor MR-input publication branches and native getter.

These are producer suffixes with explicit caller inputs. The complete parameter
application, C2 call-site binding and continuous scheduling remain outside.
"""
import argparse
import itertools
import json
from pathlib import Path

from audit_native_end_preclean import Native, STACK


def audit(donor,output):
    output.mkdir(exist_ok=False)
    n=Native(donor,output)
    owner,target=0x45000000,0x45002000
    for at,size in ((owner,0x2000),(target,0x1000),(0x121d4a0,4),(0x18eced0,0x20)):
        n.map(at,size)
    rows=[]
    for blocked,callback,initial,result,service_enabled,native_state in itertools.product(
            (0,1,255),(0,1),(0,1,255),(0,1,255),(0,1),(0,5,6)):
        n.cpu.mem_write(owner+0xdb4,bytes([blocked]))
        n.put(owner+0x1634,callback)
        n.cpu.mem_write(target+0x7ea,bytes([initial]))
        n.put(STACK+0x8000+0x20,result)
        n.put(0x121d4a0,service_enabled)
        n.put(0x18eced0+0x10,native_state)
        n.run(0x34d88c,0x34d8aa,((5,owner),(8,target)))
        actual=n.cpu.mem_read(target+0x7ea,1)[0]
        selected=native_state if service_enabled==1 else 0
        expected=(result if selected==5 else 1) if not blocked and callback else initial
        assert actual==expected,(blocked,callback,initial,result,service_enabled,native_state,actual)
        assert (0xb3299a in n.visits)==bool(not blocked and callback)
        rows.append(dict(blocked=blocked,callback=callback,initial=initial,result=result,
            native_service_enabled=service_enabled,native_state=native_state,output=actual))
    second=0
    for blocked,callback,initial in itertools.product((0,1,255),(0,1),(0,1,255)):
        n.cpu.mem_write(owner+0xdb4,bytes([blocked]));n.put(owner+0x1634,callback)
        n.cpu.mem_write(target+0x40d,bytes([initial]))
        n.run(0x34bba6,0x34bbba,((5,owner),(11,target)))
        assert n.cpu.mem_read(target+0x40d,1)[0]==(1 if not blocked and callback else initial)
        second+=1
    report=dict(camera_IO=False,production_changes=False,
        original_first_input_publication_cases=len(rows),original_second_input_publication_cases=second,
        original_state_getter_executed_conditionally=True,
        first_input_requires_native_unblocked_and_registered_MR_callback=True,
        native_state_5_preserves_caller_result_other_states_publish_1=True,
        second_input_requires_native_unblocked_and_registered_MR_callback=True,
        full_parameter_application_executed=False,C2_producer_fields_or_call_sites_bound=False,
        complete_precapture=False)
    (output/'first-cases.private.json').write_text(json.dumps(rows,indent=2))
    (output/'report.private.json').write_text(json.dumps(report,indent=2));return report


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('donor','output'):p.add_argument('--'+name,type=Path,required=True)
    args=p.parse_args();print(json.dumps(audit(args.donor,args.output),indent=2))
