"""Compare missing sequence decisions/stages with original alpha1 II code.

Original native error classifiers, marker2 selection and sender wrappers run.
Processing leaves, transport queue and diagnostic sinks are explicit actors.
No descriptor hook, physical sensor or AP receiver completion is supplied.
"""
import argparse,itertools,json,struct
from pathlib import Path
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_HOOK_CODE
from unicorn import arm_const as R
from support.build import compile_shared
from support.elf import image_loader,MEM,STACK,STOP

FRAME,HOLDER=0x38000000,0x39000000
C2_LEAVES=(0x487214,0x49a970,0x4875d0,0xb158ee,0x49ae14,0x487e60)
A1_LEAVES=(0x4ce62c,0x4e2ae4,0x4ceaac,0xba992c,0x4e31b4,0x4cf454)

def verify(zig,cp,donor,out):
    out.mkdir(exist_ok=False);root=Path(__file__).parent;elf=out/'timeshift-sequence.elf'
    names=('precapture_timeshift_marker_route','precapture_native_pre_cap_stage',
        'precapture_native_first_single_sequence','precapture_native_first_multi_sequence',
        'precapture_timeshift_end_actions','precapture_native_pre_cap_end',
        'precapture_timeshift_C2_marker_route','precapture_native_special_sequence','pc_timeshift_special_wait')
    compile_shared(zig,'arm',elf,[root/n for n in ('cp_timeshift_sequence_policy.c','cp_native_timeshift_sequence.c',
        'cp_native_timeshift_auxiliary.c','cp_parameter_bindings.c','cp_native_parameter_sync.c')],optimization='-O2')
    u,symbols=image_loader(elf,'arm',names)
    models=[]
    for name,path,cpu,leaves,sender,error,debug in (
        ('C2',cp,u,(*C2_LEAVES,symbols['pc_timeshift_special_wait']),0x4b3c48,0xb4457a,0x1a53494),
        ('A1II',donor,Uc(UC_ARCH_ARM,UC_MODE_THUMB),(*A1_LEAVES,0xbabd38),0x4fd820,0xbd9e8c,0x193879c)):
        raw=path.read_bytes();cpu.mem_map(0x108000,(len(raw)+4095)&~4095);cpu.mem_write(0x108000,raw)
        for at,n in ((FRAME,0x7000),(HOLDER,4096),(STACK,0x4000),(STOP,4096),(debug&~4095,4096)):
            for page in range(at,at+n,4096):
                if not any(lo<=page<=hi for lo,hi,_ in cpu.mem_regions()):cpu.mem_map(page,4096)
        state=dict(name=name,leaves=leaves,sender=sender,log=error,debug=debug,
            calls=[],notices=[],errors=[],send_result=0,children=(0,0),stop_selector=False,release=False)
        def actor(cpu,at,size,s):
            if s.get('classifying') and at in (0x4a9efa,0x4a9f20):cpu.emu_stop();return
            if s['stop_selector'] and at==s.get('slice_stop',0x4ca8ee):cpu.emu_stop();return
            if at in s['leaves']:
                tag=s['leaves'].index(at);s['calls'].append(tag)
                assert cpu.reg_read(R.UC_ARM_REG_R0)==(FRAME if s['name']=='C2' and tag==6 else HOLDER)
                value=0x700+tag
                if s['release']:cpu.mem_unmap(FRAME,0x7000);cpu.mem_unmap(HOLDER,4096)
            elif s['name']=='C2' and at==0xb1e732:
                assert cpu.reg_read(R.UC_ARM_REG_R0)==HOLDER
                s['annotations']=s.get('annotations',0)+1;value=0
            elif at==s['sender']:
                data=bytes(cpu.mem_read(cpu.reg_read(R.UC_ARM_REG_R0),8))
                assert cpu.reg_read(R.UC_ARM_REG_R1)==8
                assert cpu.reg_read(R.UC_ARM_REG_R2)==0x80020002
                s['notices'].append((data[0],struct.unpack_from('<H',data,2)[0],struct.unpack_from('<I',data,4)[0]))
                value=s['send_result']&0xffffffff
            elif at==s['log']:
                s['errors'].append(at)
                if s['stop_selector']:cpu.emu_stop();return
                value=0
            elif s['name']=='A1II' and at==0xbd885c:value=0
            elif s['name']=='A1II' and at in (0xb9ee44,0xbaeef8):value=s['children'][at==0xbaeef8]
            else:return
            cpu.reg_write(R.UC_ARM_REG_R0,value);cpu.reg_write(R.UC_ARM_REG_PC,cpu.reg_read(R.UC_ARM_REG_LR))
        cpu.hook_add(UC_HOOK_CODE,actor,user_data=state);models.append((cpu,state))
    def put(cpu,at,value):cpu.mem_write(at,struct.pack('<I',value))
    def run(cpu,entry,args=(),selector=False):
        for reg,value in zip((R.UC_ARM_REG_R0,R.UC_ARM_REG_R1,R.UC_ARM_REG_R2,R.UC_ARM_REG_R3),args):cpu.reg_write(reg,value)
        cpu.mem_write(STACK+0x2000,bytes(0x1000));cpu.reg_write(R.UC_ARM_REG_SP,STACK+0x3000);cpu.reg_write(R.UC_ARM_REG_LR,STOP|1)
        cpu.emu_start(entry,STOP,count=2000)
        if not selector:assert cpu.reg_read(R.UC_ARM_REG_PC)==STOP,hex(cpu.reg_read(R.UC_ARM_REG_PC))
        return cpu.reg_read(R.UC_ARM_REG_R0)
    route_cases=invalid=0
    v,vs=models[1];vs['stop_selector']=True
    route_to_native={0:0,1:6,2:7,3:13,4:14,5:15}
    for children,counter,auxiliary in itertools.product(((1,0),(0,0),(0,1)),(0,1,0xffffffff),(0,1,32,33,0xffffffff)):
        profile=1 if children[0]==1 else 3 if children[1] else 2
        v.mem_write(FRAME,bytes(0x7000));put(v,HOLDER,FRAME);put(v,FRAME+0x68a8,2)
        put(v,FRAME+0x220,counter);put(v,FRAME+0xa04,auxiliary);vs['children']=children;vs['errors'].clear()
        run(v,0x4ca7d9,(MEM,HOLDER),True)
        native=v.reg_read(R.UC_ARM_REG_R4)
        actual=run(u,symbols['precapture_timeshift_marker_route'],(profile,counter,auxiliary))
        assert route_to_native[actual]==native,(profile,counter,auxiliary,native,actual)
        assert bool(vs['errors'])==(actual==0)
        invalid+=actual==0;route_cases+=1
    vs['stop_selector']=False
    C2_routes=0;cs=models[0][1]
    for profile,counter,auxiliary in itertools.product((1,2,3),(0,1,0xffffffff),(0,1,16,17,32,33,0xffffffff)):
        put(u,FRAME+0x9c0,auxiliary);u.reg_write(R.UC_ARM_REG_R10,FRAME)
        cs['classifying']=True;u.emu_start(0x4a9ef1,STOP,count=20)
        boundary=u.reg_read(R.UC_ARM_REG_PC);assert boundary in (0x4a9efa,0x4a9f20)
        special=boundary==0x4a9f20;cs['classifying']=False
        actual=run(u,symbols['precapture_timeshift_C2_marker_route'],(profile,counter,auxiliary))
        expected=(1 if profile==1 else 3) if not counter else ((5 if profile==3 else 0) if special else (2 if profile==1 else 4))
        assert actual==expected,(profile,counter,auxiliary,boundary,actual)
        C2_routes+=1
    stage_cases=notices=0
    for sequence,phase,error,ident,result,debug in itertools.product((0,1,2),range(8),
            (0,1,2,7,8,0xb8),(0,16,0xffffffff),(0,-1),(0,1)):
        outputs=[]
        for index,(cpu,state) in enumerate(models):
            cpu.mem_write(FRAME,bytes(0x7000));put(cpu,HOLDER,FRAME);cpu.mem_write(HOLDER+0x27,bytes([phase]))
            put(cpu,FRAME+(0x617c if index==0 else 0x633c),error)
            put(cpu,FRAME+(0x5c04 if index==0 else 0x5d9c),ident)
            cpu.mem_write(state['debug'],bytes([debug]));state.update(calls=[],notices=[],errors=[],send_result=result)
            entry=symbols[('precapture_native_first_single_sequence','precapture_native_first_multi_sequence','precapture_native_special_sequence')[sequence]] if index==0 else (0x4caaa5,0x4cabfd,0x4cac61)[sequence]
            value=run(cpu,entry,(HOLDER,))
            outputs.append((value,list(state['calls']),list(state['notices']),len(state['errors'])))
        assert outputs[0]==outputs[1],(sequence,phase,error,ident,result,debug,outputs)
        if outputs[0][2]:assert outputs[0][2]==[(4,0x101f,ident)];notices+=1
        stage_cases+=1
    end_cases=0
    for kind,early,late in itertools.product((0,8,10,255),(0,1,255),(0,1,255)):
        put(v,HOLDER+8,kind);v.mem_write(HOLDER+0xf3f,bytes([early]))
        v.reg_write(R.UC_ARM_REG_R4,HOLDER);vs.update(stop_selector=True,slice_stop=0x4bd2c8)
        run(v,0x4bd2b9,selector=True)
        ordinary=v.reg_read(R.UC_ARM_REG_R6)
        v.mem_write(HOLDER+0xf3f,bytes([late]));vs.update(slice_stop=0x4bd34a,notices=[],errors=[],send_result=0)
        v.reg_write(R.UC_ARM_REG_R4,HOLDER);v.reg_write(R.UC_ARM_REG_R10,16)
        run(v,0x4bd33f,selector=True)
        actual=run(u,symbols['precapture_timeshift_end_actions'],(kind,early,late))
        assert actual==(int(ordinary!=0)|(2 if vs['notices'] else 0))
        if vs['notices']:assert vs['notices']==[(4,0x1020,16)]
        end_cases+=1
    vs['stop_selector']=False
    for ident,result,debug in itertools.product((0,16,0xffffffff),(0,-1),(0,1)):
        results=[]
        for index,(cpu,state) in enumerate(models):
            cpu.mem_write(state['debug'],bytes([debug]));state.update(notices=[],errors=[],send_result=result)
            run(cpu,symbols['precapture_native_pre_cap_end'] if index==0 else 0x4c0f11,(ident,))
            results.append((state['notices'],len(state['errors'])))
        assert results[0]==results[1] and results[0][0]==[(4,0x1020,ident)]
    # Every reused processing leaf may destroy the input objects. None of
    # the new dispatch wrappers may read them after forwarding.
    cpu,state=models[0];state['release']=True
    unmap_cases=((0,0),(0,1),(0,2),(0,4),(0,5),(1,0),(1,1),(1,2),(1,3),(1,5),(1,6),
        (2,0),(2,1),(2,2),(2,3),(2,4),(2,5))
    for sequence,phase in unmap_cases:
        cpu.mem_write(FRAME,bytes(0x7000));put(cpu,HOLDER,FRAME);cpu.mem_write(HOLDER+0x27,bytes([phase]))
        entry=symbols[('precapture_native_first_single_sequence','precapture_native_first_multi_sequence','precapture_native_special_sequence')[sequence]]
        run(cpu,entry,(HOLDER,));cpu.mem_map(FRAME,0x7000);cpu.mem_map(HOLDER,4096)
    report=dict(camera_IO=False,installed=False,compiled_route_cases=route_cases,
        C2_routes_with_original_native_category=C2_routes,
        original_selector_diagnostic_boundaries=invalid,original_donor_sequence_cases=stage_cases,
        matched_pre_cap_notices=notices,native_error_getters_and_sender_wrappers_executed=True,
        native_diagnostic_call_counts_match_donor=True,
        native_early_and_late_end_decision_cases=end_cases,original_end_notify_cases=12,
        C2_processing_leaves_reused=True,processing_transport_and_diagnostics_are_actors=True,
        holder_and_Frame_unmapped_before_leaf_return_cases=len(unmap_cases),
        native_auxiliary_C2_source_binding_evidence='at1260/1267/1275',
        special_wait_body_evidence='at1277; wait and annotation are actors in this stage-order verifier',
        special_sequence_has_wait_and_five_native_leaves_without_multi_extra=True,
        selector_and_descriptor_hooks_not_installed=True,AP_receiver_not_executed=True,
        physical_corruption_cause_unconfirmed=True)
    (out/'report.private.json').write_text(json.dumps(report,indent=2));return report

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('zig','cp','donor','output'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();print(json.dumps(verify(a.zig,a.cp,a.donor,a.output),indent=2))
