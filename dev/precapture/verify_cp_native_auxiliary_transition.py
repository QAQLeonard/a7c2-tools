"""Native deferred reason4 requests: C2 queue/invoke/controller/403D vs A1.

The OS queue retains actual28-byte native frozen jobs until explicit delivery.
Message allocation/transport and metadata services are actors. No physical
capture, scheduler completion, pixel resource or card completion is supplied.
"""
import argparse,itertools,json,struct
from pathlib import Path
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_HOOK_CODE
from unicorn import arm_const as R
from support.elf import image_loader,MEM,STACK,STOP
from verify_cp_native_hook_pipeline import layout

FRAME,PARENT,JOB,PACKET,SERVICE=0x38000000,0x39000000,0x3a000000,0x3a001000,0x3a002000

def verify(component,cp,donor,out):
    out.mkdir(exist_ok=False)
    generated,symbols=image_loader(component,'arm',('pc_timeshift_publish_auxiliary','pc_parameter_bind_auxiliary'))
    _,fields=layout(component,'pc_parameter_bindings');models=[]
    def put(cpu,at,*values):cpu.mem_write(at,struct.pack('<'+'I'*len(values),*values))
    def word(cpu,at):return struct.unpack('<I',cpu.mem_read(at,4))[0]
    for a1,path,cpu in ((False,cp,generated),(True,donor,Uc(UC_ARCH_ARM,UC_MODE_THUMB))):
        raw=path.read_bytes();cpu.mem_map(0x108000,(len(raw)+4095)&~4095);cpu.mem_write(0x108000,raw)
        s=dict(a1=a1,pending=0x1923ea8 if a1 else 0x1a3ab00,
            active=0x1923eac if a1 else 0,owner=0x1923e58 if a1 else 0x1a3aae0,
            queue_os=0x63e830 if a1 else 0x5ecb84,
            construct=0x68a010 if a1 else 0x638176,
            destruct=0x68a054 if a1 else 0x6381ba,
            transport=0x5b5404 if a1 else 0x564b38,
            clear=0xba1aaf if a1 else 0xb0da59,
            parent_reasons=0x5b60 if a1 else 0x5a40,
            depth=0,next=MEM+0x1000,queue=[],packets=[],trace=[])
        for at,n in ((FRAME,0x7000),(PARENT,0x7000),(JOB,0x3000),(MEM,0x10000),
            (STACK,0x4000),(STOP,4096),(s['owner']&~4095,4096)):
            for page in range(at,at+n,4096):
                if not any(lo<=page<=hi for lo,hi,_ in cpu.mem_regions()):cpu.mem_map(page,4096)
        def actor(cpu,at,size,s):
            a=[cpu.reg_read(x) for x in (R.UC_ARM_REG_R0,R.UC_ARM_REG_R1,R.UC_ARM_REG_R2,R.UC_ARM_REG_R3)]
            if s['a1'] and at==0x4f30c0:cpu.emu_stop();return
            if at==s['queue_os']:
                assert a[0]==0x38 and a[2]==28
                job=tuple(struct.unpack('<7I',cpu.mem_read(a[1],28)))
                assert job[1]==job[3]==job[4]==0 and job[5:]==(4,0)
                s['queue'].append(job);value=0
            elif at==s['construct']:
                assert a[1:]==[0x90030001,0x90040193,16]
                cpu.mem_write(PACKET,bytes(16));put(cpu,a[0],0x111,0,0x222,0,PACKET,0,0)
                value=a[0]
            elif at==s['transport']:
                assert a[:2]==[0x222,0x111]
                packet=bytes(cpu.mem_read(PACKET,16))
                assert packet[0]==5 and struct.unpack_from('<H',packet,2)[0]==0x403d
                assert struct.unpack_from('<II',packet,4)==(0,0x10000)
                s['packets'].append(packet);value=0
            elif at==s['destruct']:value=0
            elif s['a1'] and at==0xbd88ac:s['trace'].append(tuple(a));value=0
            elif not s['a1'] and at==SERVICE:
                assert not s['depth'];value=s['next'];s['next']+=0x100
            elif not s['a1'] and at==SERVICE+8:
                assert not s['depth'];s['depth']=1;value=37
            elif not s['a1'] and at==SERVICE+12:
                assert s['depth']==1 and a[0]==37;s['depth']=0;value=0
            else:return
            cpu.reg_write(R.UC_ARM_REG_R0,value);cpu.reg_write(R.UC_ARM_REG_PC,cpu.reg_read(R.UC_ARM_REG_LR))
        cpu.hook_add(UC_HOOK_CODE,actor,user_data=s);models.append((cpu,s))
    def run(cpu,entry,*args,donor_slice=False):
        for reg,value in zip((R.UC_ARM_REG_R0,R.UC_ARM_REG_R1,R.UC_ARM_REG_R2,R.UC_ARM_REG_R3),args):cpu.reg_write(reg,value)
        cpu.reg_write(R.UC_ARM_REG_SP,STACK+0x3000);cpu.reg_write(R.UC_ARM_REG_LR,STOP|1)
        cpu.emu_start(entry,STOP,count=10000)
        expected=0x4f30c0 if donor_slice else STOP
        assert cpu.reg_read(R.UC_ARM_REG_PC)==expected
        assert cpu.reg_read(R.UC_ARM_REG_SP)==STACK+0x3000
        return cpu.reg_read(R.UC_ARM_REG_R0)
    cases=deliveries=0
    for pending,reasons,pair in itertools.product((0,1,2,4,5,0xffffffff),(0,1,4,0xffffffff),((0,8),(8,0),(16,33),(33,16),(0xffffffff,1),(1,0xffffffff))):
        old,new=pair;results=[]
        for cpu,s in models:
            for at,n in ((FRAME,0x7000),(PARENT,0x7000),(MEM,0x1000),(s['owner']&~4095,4096)):
                cpu.mem_write(at,bytes(n))
            s.update(depth=0,next=MEM+0x1000,queue=[],packets=[],trace=[])
            put(cpu,s['owner']+0x14,0x88,0x38);put(cpu,s['pending'],pending)
            put(cpu,PARENT+s['parent_reasons'],reasons)
            if s['a1']:
                put(cpu,FRAME+0x5c28,PARENT);put(cpu,FRAME+0xa04,old)
                cpu.reg_write(R.UC_ARM_REG_R4,0);cpu.reg_write(R.UC_ARM_REG_R8,FRAME+0x5c28)
                # Prior original comparison was covered separately against C2's
                # native1..16 range. Begin at original donor enqueue branch.
                run(cpu,0x4f306d,donor_slice=True)
            else:
                put(cpu,MEM+fields['memory'],SERVICE,SERVICE+4)
                put(cpu,MEM+fields['sync'],SERVICE+8,SERVICE+12)
                assert run(cpu,symbols['pc_parameter_bind_auxiliary'],MEM,PARENT,old)==0
                put(cpu,FRAME+0x66e8,2);put(cpu,FRAME+0x5aa0,PARENT)
                put(cpu,FRAME+0x9c0,old);put(cpu,FRAME+0x208,0x13579bdf)
                assert run(cpu,symbols['pc_timeshift_publish_auxiliary'],MEM,FRAME,new)==0
                assert word(cpu,FRAME+0x208)==0x13579bdf and word(cpu,FRAME+0x9c0)==old
            assert len(s['queue'])==1 and not s['packets']
            assert word(cpu,s['pending'])==pending,'Enqueue is not transition completion'
            assert word(cpu,PARENT+s['parent_reasons'])==reasons|4
            job=s['queue'][0];put(cpu,JOB,*job)
            for replay in range(2):
                run(cpu,job[0],JOB,*job[5:]);deliveries+=1
                assert word(cpu,s['pending'])==pending|4
                assert len(s['packets'])==int(pending==0)
            assert all(packet[12]==1 for packet in s['packets'])
            # Existing clear behavior matches donor for non-reason2 while its
            # new reason2-active flag is zero. Do not generalize to that case.
            run(cpu,s['clear'],reasons|4)
            assert word(cpu,s['pending'])==0 and s['packets'][-1][12]==0
            results.append(s['packets'])
        assert results[0]==results[1]
        cases+=1
    result=dict(camera_IO=False,native_reason4_lifecycle_cases=cases,
        original_frozen_queue_and_invoke_deliveries=deliveries,
        original_C2_controller_and_403D_packet_construction_executed=True,
        donor_original_enqueue_branch_and_controller_executed=True,
        requests_do_not_publish_completion_or_modify_inherited_auxiliary=True,
        parent_native_reason4_set_after_enqueue=True,
        duplicate_native_delivery_does_not_resend_enable=True,
        reason2_active_lifecycle_not_covered=True,
        OS_queue_metadata_services_and_message_transport_are_actors=True,
        gateway_attachment_and_physical_capture_not_validated=True)
    (out/'report.private.json').write_text(json.dumps(result,indent=2));return result

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('component','cp','donor','output'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();print(json.dumps(verify(a.component,a.cp,a.donor,a.output),indent=2))
