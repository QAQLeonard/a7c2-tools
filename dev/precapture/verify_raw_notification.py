"""Original last-owner notifier return with explicit optional CPU models.

The physical camera CPU/time base is not inferred from emulator execution.
The Cortex-A9 unsupported-counter result remains a required negative control.
Neither optional return permits claiming SD durability or physical completion.
"""
import argparse
import hashlib
import json
from pathlib import Path

from unicorn import UcError
from unicorn import arm_const as R
from support.backing_config import audit
from support.capture_native import NativeCapture,BASE,STACK,STOP
from support.reference import SPECS


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('cp','current-cp','config','adapter','output'):
        p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();cp=a.cp.read_bytes();current=a.current_cp.read_bytes()
    assert hashlib.sha256(cp).hexdigest()==SPECS['a7c2-2.01']['sha256']
    assert len(current)==len(cp)
    a.output.mkdir(exist_ok=False)
    reports={}
    # No counter register,value,PC or API return is rewritten by these models.
    for model in ('cortex-a7','cortex-a15'):
        d=audit(cp,a.config.read_bytes(),retained_lease_adapter=a.adapter,
                retained_clock_model=model)
        result=d['optional_notifier_return']
        assert result['original_notifier_returned'] and result['compiled_drop_returned']
        assert result['busy_flag']==result['lock_word']==result['native_status']==0
        assert result['lease_phase']==2 and not result['irq_masked']
        assert not result['forced_register_or_completion_results']
        for s in d['source_spans']:
            at=s['offset'];assert current[at:at+s['bytes']]==cp[at:at+s['bytes']]
        (a.output/(model+'.private.json')).write_text(json.dumps(d,indent=2)+'\n',encoding='utf-8')
        reports[model]=result
    # Absent the optional CPU profile,the previous retained frame and its
    # UNKNOWN lease still stop at the original clock boundary.
    d=audit(cp,a.config.read_bytes(),retained_lease_adapter=a.adapter)
    assert d['native_notification']['stopped_before_file']=='0xb160da'
    assert d['compiled_retained_lease']['lease_phase']==3
    assert d['native_notification']['busy_flag']==1 and d['native_notification']['irq_masked']
    assert 'optional_notifier_return' not in d
    (a.output/'default-boundary.private.json').write_text(json.dumps(d,indent=2)+'\n',encoding='utf-8')
    n=NativeCapture(cp,cpu_model=R.UC_CPU_ARM_CORTEX_A9)
    try:
        n.run(0x4fdb34,(),((R.UC_ARM_REG_SP,STACK+0x8000),(R.UC_ARM_REG_LR,STOP)),thumb=False)
    except RuntimeError as error:
        assert isinstance(error.__cause__,UcError)
        assert n.u.reg_read(R.UC_ARM_REG_PC)==BASE+0x4fdb38
        unsupported=dict(CPU_model='cortex-a9',unsupported_FILE='0x4fdb38',
                         error=str(error.__cause__),native_return_invented=False)
    else:raise AssertionError('Unsupported counter negative changed;review engine capabilities')
    result=dict(schema='OFFLINE_ORIGINAL_RAW_NOTIFICATION_RETURN/1',camera_io=False,
        optional_models=reports,required_negative=unsupported,
        default_UNKNOWN_boundary_preserved=True,current_native_spans_match=True,
        adapter_sha256=hashlib.sha256(a.adapter.read_bytes()).hexdigest(),
        physical_CPU_identified=False,physical_clock_or_terminal_completion=False,
        physical_precapture=False,
        limits=['The emulator supplies its own generic timer;no camera frequency or exposure epoch is established',
                'CPU/task/IRQ/queue/node state are explicit synthetic inputs',
                'Only the uncontended selected-category path returns;other wait/message outcomes remain separate',
                'Returning from release is not native recording writer completion or SD durability'])
    (a.output/'report.private.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    print('Two original notifier returns and two required negative controls passed;no camera IO')


if __name__=='__main__':main()
