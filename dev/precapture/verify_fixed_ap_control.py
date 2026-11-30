"""Actual production AP core prepare/confirm exchanges with resident CP.

Only OS transport/reply are actors. Both protocol implementations execute;
there is no physical camera, sensor start, menu input or photo save.
"""
import argparse,json,struct,re
from pathlib import Path
from unicorn import UC_HOOK_CODE
from unicorn import arm64_const as A
from support.elf import image_loader
from support.memory import MEM,STACK,STOP
from verify_fixed_cp_ingress import verify


def check(bundle,core,out):
    out.mkdir(exist_ok=False);rows=[]
    names=(Path(__file__).parent/'precapture_module.h').read_text()
    enum=re.search(r'enum pc_module_op \{([^}]+)',names)[1]
    ops={name.strip().split('=')[0]:i+1 for i,name in enumerate(enum.split(','))}
    for index,bias in enumerate((0x70000000,0x71000000)):
        def scenario(cp,call,wire,snapshot,put,word,report,meta,io):
            ap,symbols=image_loader(core,'aarch64',('precapture_module_call',),bias=bias)
            sender=0x45010000;ap.mem_map(sender,4096);traffic=[]
            def transport(cpu,at,size,unused):
                if at!=sender:return
                route,p,n,command,reply,reply_bytes=[cpu.reg_read(getattr(A,'UC_ARM64_REG_X'+str(i)))for i in range(6)]
                assert route==0x900302d9
                request=bytes(cpu.mem_read(p,n));before=len(io['replies'])
                assert wire(struct.unpack('<'+'I'*(n//4),request))==1
                if reply_bytes:
                    assert len(io['replies'])==before+1
                    origin,response=io['replies'][-1];assert origin==0x80020002 and len(response)==reply_bytes
                    assert struct.unpack_from('<H',response,2)[0]==command
                    cpu.mem_write(reply,response)
                else:assert len(io['replies'])==before
                traffic.append(dict(request_bytes=n,reply_bytes=reply_bytes,command=command))
                cpu.reg_write(A.UC_ARM64_REG_PC,cpu.reg_read(A.UC_ARM64_REG_LR))
            ap.hook_add(UC_HOOK_CODE,transport)
            def invoke(name,data=b'',output=0):
                ap.mem_write(MEM,data or bytes(8))
                for i,v in enumerate((1,ops[name],MEM if data else 0,len(data),MEM+512 if output else 0,output)):
                    ap.reg_write(getattr(A,'UC_ARM64_REG_X'+str(i)),v)
                ap.reg_write(A.UC_ARM64_REG_SP,STACK+0x3000);ap.reg_write(A.UC_ARM64_REG_LR,STOP)
                ap.emu_start(symbols['precapture_module_call'],STOP,count=100000)
                assert ap.reg_read(A.UC_ARM64_REG_PC)==STOP and ap.reg_read(A.UC_ARM64_REG_SP)==STACK+0x3000
                v=ap.reg_read(A.UC_ARM64_REG_X0)&0xffffffff
                return v if v<0x80000000 else v-(1<<32),bytes(ap.mem_read(MEM+512,output))
            assert invoke('PC_MODULE_NATIVE_PREPARE',struct.pack('<QQII',sender,7,0x58389855,0))[0]==1
            assert snapshot()[1:4]==(0,0,0) and snapshot()[-1]==127
            assert invoke('PC_MODULE_NATIVE_CONFIRM',struct.pack('<Q',7))[0]==1
            result,data=invoke('PC_MODULE_NATIVE_VIEW',output=48);assert result==1
            values=struct.unpack('<8IQ2I',data)
            assert values[:8]==(2,0,0,0,0,0,0,2) and values[8]==7
            result,callback=invoke('PC_MODULE_MENU_CALLBACK',output=16)
            abi,reserved,code=struct.unpack('<IIQ',callback)
            assert result==1 and abi==1 and reserved==0 and bias<=code<bias+0x200000
            assert traffic==[dict(request_bytes=16,reply_bytes=0,command=0),dict(request_bytes=12,reply_bytes=32,command=0x4172)]
            assert len(io['registration'])==2 and not io['posts']
            return dict(AP_load_bias=hex(bias),actual_production_core_prepare_confirm=True,
                CP_original_owner_registration=True,native_IPC_transport_is_actor=True,
                actual_CP_query_response=True,default_OFF=True,sensor_start_requests=0,
                traffic=traffic,menu_callback_discovered_but_not_published=True)
        rows.append(verify(bundle,out/('peer-'+str(index)),scenario=scenario))
    result=dict(camera_IO=False,installed=False,complete_precapture=False,cases=rows,
        host_fixture_core_not_used=True,original_native_sender_or_RTOS_not_executed=True,
        pixels_and_save_not_executed=True)
    (out/'report.json').write_text(json.dumps(result,indent=2)+'\n');return result


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in('bundle','core','output'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();print(json.dumps(check(a.bundle,a.core,a.output),indent=2))
