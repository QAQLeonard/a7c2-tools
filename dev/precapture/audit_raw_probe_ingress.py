"""Qualify conditional source paths around the retired RAW trial hook,offline.

The selector's return register is an explicit post-call fixture. No selector,
RAW getter,logger or camera service is replaced with a successful return.
Both paths stop before the original getter calls;live branch choice and loaded
CP instructions remain unobserved.
"""
import argparse,hashlib,json
from pathlib import Path
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_HOOK_CODE
from unicorn import arm_const as R
from support.reference import CP_LOAD_BASE as BASE,SPECS

START,TRIAL,OTHER=0x392e7c,0x392e92,0x392eb2


def audit(cp):
    if hashlib.sha256(cp).hexdigest()!=SPECS['a7c2-2.01']['sha256']:
        raise ValueError('Exact original source required')
    md=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    for at,target in ((TRIAL,0xa04f28),(OTHER,0xa04e24)):
        ins=next(md.disasm(cp[at:at+4],BASE+at))
        assert ins.mnemonic=='bl' and ins.op_str==f'#{BASE+target:#x}'
    cases=[]
    for selector in (0,1,2,0xffffffff):
        u=Uc(UC_ARCH_ARM,UC_MODE_THUMB);u.ctl_set_cpu_model(R.UC_CPU_ARM_CORTEX_A9)
        u.mem_map(BASE,(len(cp)+4095)&~4095);u.mem_write(BASE,cp)
        u.mem_map(0x1a53000,4096);u.mem_write(0x1a533a4+0x31,b'\0')
        stopped=[]
        def step(cpu,at,size,user):
            if at in (BASE+TRIAL,BASE+OTHER):stopped.append(at-BASE);cpu.emu_stop()
            elif not BASE+START<=at<BASE+OTHER:raise AssertionError('Unexpected native boundary')
        u.hook_add(UC_HOOK_CODE,step)
        u.reg_write(R.UC_ARM_REG_R0,selector);u.reg_write(R.UC_ARM_REG_R4,0x35000000)
        u.reg_write(R.UC_ARM_REG_R6,0x1a533a4)
        u.emu_start((BASE+START)|1,0xffffffff,count=100)
        assert stopped==[TRIAL if selector==1 else OTHER]
        assert u.reg_read(R.UC_ARM_REG_R0)==0x35000000
        cases.append(dict(selector_post_call_input=selector,getter_call_FILE=hex(stopped[0]),
            trial_hook_on_this_path=stopped[0]==TRIAL,native_getter_executed=False))
    return dict(schema='OFFLINE_RETIRED_RAW_HOOK_CONDITIONAL_INGRESS/1',camera_io=False,
        source_sha256=hashlib.sha256(cp).hexdigest(),cases=cases,
        trial_hook_covers_both_source_branches=False,
        real_shot_branch_observed=False,loaded_CP_call_bytes_verified=False,
        limitations=['The four selector values are explicit synthetic post-call inputs',
            'A single direct call to a getter does not make that call universal to ordinary photography',
            'ARMED after a reported shot does not distinguish path bypass,an incomplete original getter or entry refusal',
            'Next integration needs entry/return/guard evidence before native ownership mutation'])


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--cp',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();report=audit(a.cp.read_bytes())
    with a.output.open('x') as stream:json.dump(report,stream,indent=2)
    print('Four original conditional paths checked;trial hook covers only selector1;physical cause remains unresolved')


if __name__=='__main__':main()
