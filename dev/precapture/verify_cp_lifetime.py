"""Same linked lifetime observer around original allocator/AP-release/final drop.

Uses original DmmCfg and native instructions with explicit Frame/control/CPU
inputs. The A15 counter is an emulator facility;it is not camera acceptance.
"""
import argparse,json,hashlib
from pathlib import Path
from support.backing_config import audit
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('cp','config','adapter','runtime-elf','candidate','output'):
        p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();a.output.mkdir(exist_ok=False)
    cases={}
    for model in (None,'cortex-a15'):
        report=audit(a.cp.read_bytes(),a.config.read_bytes(),retained_lease_adapter=a.adapter,
            retained_clock_model=model,lifetime_observer=a.runtime_elf,lifetime_candidate=a.candidate)
        label=model or 'unsupported-clock';observation=report['CP_lifetime_observation']
        assert observation['final_reference_returned']==bool(model)
        assert observation['record_words'][0]==1 and observation['record_words'][1]==0x8400
        cases[label]=observation
        (a.output/(label+'.private.json')).write_text(json.dumps(report,indent=2)+'\n')
    result=dict(schema='OFFLINE_NATIVE_CP_FRAME_FINAL_REFERENCE_OBSERVER/1',camera_IO=False,
        cases=cases,runtime_sha256=hashlib.sha256(a.runtime_elf.read_bytes()).hexdigest(),
        physical_completion_or_backing_allocator_contract_proven=False,
        default_clock_boundary_never_marks_final=True)
    (a.output/'report.private.json').write_text(json.dumps(result,indent=2)+'\n')
    print('Original intermediate drop and final returned reference observed;unsupported clock remains nonterminal;no camera IO')
if __name__=='__main__':main()
