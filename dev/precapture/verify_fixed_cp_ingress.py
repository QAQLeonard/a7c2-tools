"""Execute fixed S1 wire ingress and real owner registration; OS endpoints are actors.

The state seeds are the same copied data tested by verify_fixed_cp_qemu.
This does not create a camera, emulate pixels, or complete a capture/save.
"""
import argparse,json,struct,re
from pathlib import Path
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_INVALID
from unicorn import arm_const as R

BASE,ROOT,STATE,CODE=0x108000,0x1a52b38,0x2881000,0x2700400
PACKET,STACK,STOP=0x33001000,0x34000000,0x35000000


def verify(bundle,out,*,scenario=None,cpu_model=R.UC_CPU_ARM_CORTEX_A9):
    out.mkdir(exist_ok=False)
    cp=(bundle/'cp-fixed-precapture.bin').read_bytes()
    report=json.loads((bundle/'report.private.json').read_text())
    meta=json.loads((bundle/'controller/feature.private.json').read_text())
    protocol=(Path(__file__).parent/'precapture_query_wire.h').read_text()
    query=int(re.search(r'REQUEST_MAGIC (0x[0-9a-f]+)',protocol)[1],16)
    reply=int(re.search(r'REPLY_MAGIC (0x[0-9a-f]+)',protocol)[1],16)
    u=Uc(UC_ARCH_ARM,UC_MODE_ARM);u.ctl_set_cpu_model(cpu_model)
    u.mem_map(BASE,(len(cp)+4095)&~4095);u.mem_write(BASE,cp)
    for at,size in ((0x2700000,0x400000),(0x1a52000,0x2000),(0x165a000,4096),
                    (0x1733000,4096),(0x171f000,8192),(0x1a3a000,4096),
                    (0x1ac5000,4096),(0x33000000,0x10000),(STACK,0x10000),(STOP,4096)):
        u.mem_map(at,size)
    u.mem_write(0x2700000,(bundle/'fixed-code.bin').read_bytes())
    for dest,src,size in report['initialized_state_copies']:u.mem_write(dest,cp[src:src+size])
    put=lambda at,*v:u.mem_write(at,struct.pack('<'+'I'*len(v),*v))
    word=lambda at:struct.unpack('<I',u.mem_read(at,4))[0]
    for at,v in ((ROOT+4,ROOT+0x98),(ROOT+8,ROOT+12),(ROOT+0x98,0xe77a94),
                 (ROOT+12,0xe77ba0),(ROOT+0xdc,0xe77b40),(ROOT+0x108,0xe77f08)):
        put(at,v)
    for off,v in ((4,ROOT+0xac),(8,ROOT+0xdc),(12,ROOT+0x108),(16,ROOT+0x34)):
        put(ROOT+0x98+off,v)
    for off,v in ((4,ROOT+0x398),(8,ROOT+0x34),(12,ROOT+0x108),(28,ROOT+0xac)):
        put(ROOT+0xdc+off,v)
    observations=[];replies=[];posts=[];original=[];registration=[]
    def registers():return [u.reg_read(x) for x in (R.UC_ARM_REG_R0,R.UC_ARM_REG_R1,R.UC_ARM_REG_R2,R.UC_ARM_REG_R3)]
    def endpoint(cpu,at,size,unused):
        if at==0x4b3e50:registration.append(registers()) # Original body executes.
        if at in (0x8daa14,0x4b5fe4,0x4b3e90):
            args=registers();observations.append((at,args))
            if at==0x8daa14:replies.append((args[2],bytes(cpu.mem_read(args[0],args[1]))))
            elif at==0x4b5fe4:posts.append((args[:2],bytes(cpu.mem_read(args[2],args[3]))))
            else:original.append(args)
            cpu.reg_write(R.UC_ARM_REG_R0,0 if at!=0x4b3e90 else 37)
            cpu.reg_write(R.UC_ARM_REG_PC,cpu.reg_read(R.UC_ARM_REG_LR))
    def fault(cpu,kind,at,size,value,unused):
        (out/'fault.json').write_text(json.dumps(dict(PC=hex(cpu.reg_read(R.UC_ARM_REG_PC)),
            LR=hex(cpu.reg_read(R.UC_ARM_REG_LR)),address=hex(at),bytes=size),indent=2));return False
    u.hook_add(UC_HOOK_CODE,endpoint);u.hook_add(UC_HOOK_MEM_INVALID,fault)
    def call(at,*args,stop=STOP):
        for reg,v in zip((R.UC_ARM_REG_R0,R.UC_ARM_REG_R1,R.UC_ARM_REG_R2,R.UC_ARM_REG_R3),args):u.reg_write(reg,v)
        u.reg_write(R.UC_ARM_REG_SP,STACK+0x8000);u.reg_write(R.UC_ARM_REG_LR,STOP)
        try:u.emu_start(at,stop,count=200000)
        except Exception as error:
            (out/'execution-error.json').write_text(json.dumps(dict(error=str(error),entry=hex(at),
                PC=hex(u.reg_read(R.UC_ARM_REG_PC)),LR=hex(u.reg_read(R.UC_ARM_REG_LR)),
                SP=hex(u.reg_read(R.UC_ARM_REG_SP)),CPSR=hex(u.reg_read(R.UC_ARM_REG_CPSR))),indent=2))
            raise
        assert u.reg_read(R.UC_ARM_REG_PC)==stop
        assert u.reg_read(R.UC_ARM_REG_SP)==STACK+0x8000
        v=u.reg_read(R.UC_ARM_REG_R0);return v if v<0x80000000 else v-(1<<32)
    def wire(values,*,root=ROOT,length=None,origin=0x80020002):
        put(PACKET-12,origin,len(values)*4 if length is None else length,0,*values)
        return call(report['S1_forwarder']|1,root,PACKET)
    def snapshot():
        put(PACKET+256,0,0,0,36,1,2,0,0)
        assert call(CODE+meta['exports']['cp_precapture_request'],STATE,PACKET+256,PACKET+512)==0
        return struct.unpack('<16I',u.mem_read(PACKET+512,64))[6:]
    if scenario is not None:
        return scenario(u,call,wire,snapshot,put,word,report,meta,
            dict(replies=replies,posts=posts,original=original,registration=registration))
    initial=snapshot();assert initial==(1,0,1,500,0,0,0,0,0,0)
    # Actual query returns through native-origin accessor and resident reply.
    assert wire((0x41720005,41,query))==1
    assert snapshot()==initial and not registration and len(replies)==1
    assert replies[-1][0]==0x80020002
    assert struct.unpack('<8I',replies[-1][1])[:4]==(0x41720001,41,reply,0x58389855)
    queries=1;rejected=0
    for values,length,root in (((0x41720005,0,2,1001),None,ROOT),
                               ((0x41720005,0,2,250),12,ROOT),
                               ((0x41720105,0,2,250),None,ROOT),
                               ((0x41720005,0,2,250),None,ROOT+4),
                               ((0x41730005,1,1),None,ROOT)):
        before=bytes(u.mem_read(STATE,4096))
        assert wire(values,length=length,root=root)<0
        assert bytes(u.mem_read(STATE,4096))==before and not registration and not posts
        rejected+=1
    # Fail publication AFTER actual registration, then retry without a second
    # registration. The window is restored exactly; no admission is relaxed.
    gateways=json.loads((bundle/'gateways/gateways.private.json').read_text())
    w=next(w for w in gateways['windows'] if w['name']=='native_timeshift_constructor')
    original_byte=bytes(u.mem_read(w['address'],1))
    u.mem_write(w['address'],bytes([original_byte[0]^1]))
    assert wire((0x41720005,7,0,0))==-116
    assert len(registration)==2 and snapshot()[-1]==7
    proxies=bytes(u.mem_read(ROOT+4,8))
    u.mem_write(w['address'],original_byte)
    assert wire((0x41720005,7,0,0))==1
    assert len(registration)==2 and snapshot()[-1]==127
    assert bytes(u.mem_read(ROOT+4,8))==proxies
    lifetime=(Path(__file__).parent/'cp_lifetime_trace.h').read_text()
    constant=lambda name:int(re.search(r'#define PC_CP_LIFETIME_'+name+r' (0x[0-9a-f]+)',lifetime)[1],16)
    before=bytes(u.mem_read(STATE,4096))
    assert wire((0x41720005,43,constant('QUERY'),7,0xffffffff))==1
    life=struct.unpack('<18I',replies[-1][1])
    assert life[:8]==(0x41720001,43,constant('REPLY'),7,0x58389855,0,0,0xffffffff)
    assert life[8:14]==(0,0,0xffffffff,0,constant('SUMMARY'),0)
    assert bytes(u.mem_read(STATE,4096))==before
    assert wire((0x41720005,0,3,500))==1 and len(registration)==2
    assert snapshot()[2:4]==(3,500)
    assert wire((0x41720005,42,query))==1;queries+=1
    assert len(replies)==3 and snapshot()[-1]==127
    assert wire((0x12340005,11,77))==37
    assert original==[[ROOT,PACKET,original[0][2],original[0][3]]]
    # Enable records pending state and posts phase1; enqueue success is NOT
    # completion. Configuration while that request is pending remains BUSY.
    assert wire((0x41730005,91,1))==1
    pending=snapshot();assert pending[1]==0 and pending[4]==1 and pending[6]==1
    assert len(posts)==1 and len(replies)==3
    assert posts[0][0]==[0x1a52b34,0x900302d9]
    assert struct.unpack('<8I',posts[0][1])==(0,0x8240,1,1,1,0x50435231,0,0)
    assert wire((0x41720005,0,1,250))==-16 and snapshot()==pending
    assert wire((0x41730005,92,1))==-16 and len(posts)==1
    result=dict(camera_IO=False,installed=False,complete_precapture=False,
        actual_fixed_forwarder_and_controller_executed=True,
        native_length_and_origin_accessors_executed=True,native_owner_registration_calls=len(registration),
        query_replies=queries,invalid_or_unbound_rejections=rejected,
        read_only_queries_do_not_register_or_mutate_state=True,
        publication_retry_does_not_register_twice=True,ordinary_S1_forwarded_once=True,
        actual_20_byte_lifetime_query_and_72_byte_response_executed=True,
        first_explicit_OFF_binds_session_once=True,lifetime_query_does_not_mutate_state=True,
        native_reply_and_post_endpoints_are_actors=True,enable_posts_real_pending_phase_without_early_completion=True,
        pending_reconfigure_and_duplicate_enable_refused=True,
        no_sensor_pixel_or_file_write_executed=True)
    (out/'report.json').write_text(json.dumps(result,indent=2)+'\n');return result


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('bundle','output'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();print(json.dumps(verify(a.bundle,a.output),indent=2))
