"""Two uninterrupted code-level capture contracts with explicit HW actors.

Original CP allocation/retention/S2/key writer/Liro/AP conversion/drop execute.
Current production AP record/finish/lifetime callbacks compile and run as C
on Linux. Sensor/ISP scheduling, cross-CPU IPC, MPR/file I/O are actors. This
does not assert a complete native firmware boot, original ISP or actual camera.
"""
import argparse,json,struct,subprocess,threading,queue,traceback
from pathlib import Path
from PIL import Image
from unicorn import UC_HOOK_CODE
from unicorn import arm_const as R
from elftools.elf.elffile import ELFFile
from support.backing_config import audit as allocate_model,REGIONS
from support.capture_native import BASE,STOP as NATIVE_STOP
from support.native_handoff import audit as queue_model,QUEUE,POOL,CONTEXT,LOCK,LOCK_TABLE,STACK
from verify_fixed_cp_ingress import verify as resident_model,STATE,PACKET
from audit_frame_identity_bridge import audit as original_bridge


def symbols(bundle):
    meta=json.loads((bundle/'controller/feature.private.json').read_text())
    with(bundle/'controller/precapture-control.elf').open('rb')as f:
        e=ELFFile(f)
        return{s.name:s['st_value']-meta['ELF_code_origin']+0x2700400 for s in e.get_section_by_name('.symtab').iter_symbols()if s['st_value']}


class Resources:
    def __init__(self,bundle,stock,config,out):
        seeded={}
        def retain(n,h):
            seeded.update(handle=h,regions=[(a,bytes(n.u.mem_read(a,z)))for a,z in REGIONS],
                diagnostic=bytes(n.u.mem_read(0x120614c,2)))
            return dict(handle=h)
        allocate_model(stock.read_bytes(),config.read_bytes(),allocation_probe=retain)
        self.state=resident_model(bundle,out,scenario=lambda *args:args,cpu_model=R.UC_CPU_ARM_CORTEX_A15)
        self.u,self.call,self.wire,_,self.put,self.get,self.report,_,self.io=self.state
        for a,data in seeded['regions']:
            for p in range(a&~4095,(a+len(data)+4095)&~4095,4096):
                if not any(lo<=p<=hi for lo,hi,_ in self.u.mem_regions()):self.u.mem_map(p,4096)
            self.u.mem_write(a,data)
        self.u.mem_write(0x120614c,seeded['diagnostic'])
        for a,z in((0x31000000,0x3000),(0x1b30000,8192),(0x1b29000,4096)):
            for p in range(a,a+z,4096):
                if not any(lo<=p<=hi for lo,hi,_ in self.u.mem_regions()):self.u.mem_map(p,4096)
        self.put(0x1b30708,0x31000000);self.put(0x1b29194+107*4,0x31001000);self.put(0x31001008,0x55)
        self.u.reg_write(R.UC_ARM_REG_CPSR,0x13)
        assert self.wire((0x41720005,7,0,0))==1
        assert self.wire((0x41720005,8,1,500))==1
        self.put(STATE+16,1);self.put(STATE+52,1)
        self.first=seeded['handle']
    def lock(self):assert self.call(0x5ee6f0,0x6c)==0
    def unlock(self):assert self.call(0x5ee8a8,0x6c)==0
    def allocate(self):
        if self.first:
            h=self.first;self.first=0;return h
        self.lock()
        try:
            assert self.call(0xc1e45b,0x5056e,0x31,PACKET+512)==0
            return self.get(PACKET+512)
        finally:self.unlock()
    def ap_hold(self,h):
        self.lock()
        try:
            assert self.call(0xc1e779,0x5056e,h)==0
            assert self.call(0xc1ea53,h,1,PACKET+512,PACKET+600)==0
        finally:self.unlock()
    def ap_release(self,h):
        self.lock()
        try:
            assert self.call(0xc1eb4d,h)==0
            assert self.call(0xc1ebd7,h)==0
        finally:self.unlock()
    def final_release(self,h):
        self.lock()
        try:assert self.call(0xc1ebd7,h)==0
        finally:self.unlock()
    def exchange(self,data):
        before=len(self.io['replies'])
        assert self.wire(struct.unpack('<5I',data))==1
        assert len(self.io['replies'])==before+1
        return self.io['replies'][-1][1]


class Rolling:
    def __init__(self,bundle,resources):
        self.resources=resources;self.report=json.loads((bundle/'report.private.json').read_text())
        def setup(n,u,reset,run,get,put,extend):
            extend(((0x35000000,0x40000),(0x36000000,0x7000),(0x1a31000,0xa000),
                (0x1720000,4096),(0x2700000,0x400000)))
            reset(0)
            u.mem_write(0x2700000,(bundle/'fixed-code.bin').read_bytes())
            for dst,src,z in self.report['initialized_state_copies']:
                u.mem_write(dst,(bundle/'cp-fixed-precapture.bin').read_bytes()[src:src+z])
            for a,z in REGIONS:
                if not any(lo<=a and a+z-1<=hi for lo,hi,_ in u.mem_regions()):extend(((a,z),))
            put(LOCK_TABLE+54*4,LOCK+0x80)
            run(0xa0195a);run(0xa05d8e);run(0xa09a8e,(0x1a3aae0,))
            put(QUEUE+20,0);put(QUEUE+24,500)
            self.n,self.u,self.run,self.get,self.put=n,u,run,get,put
            def actor(cpu,at,z,unused):
                if at==0x485d28:
                    holder=cpu.reg_read(R.UC_ARM_REG_R0);frame=get(holder)
                    self.selected.append(dict(holder=holder,frame=frame,handle=get(frame+0x5adc),
                        save=u.mem_read(frame+0x6710,1)[0],data=bytes(u.mem_read(frame,0x6800))))
                    # Observe only: original CPU parameter generation and
                    # downstream job construction must still execute.
                elif at==0x4b3c48:
                    packet=bytes(cpu.mem_read(cpu.reg_read(R.UC_ARM_REG_R0),cpu.reg_read(R.UC_ARM_REG_R1)))
                    self.requests.append(packet.hex());assert packet[8]==13
                    cpu.reg_write(R.UC_ARM_REG_R0,0);cpu.reg_write(R.UC_ARM_REG_PC,cpu.reg_read(R.UC_ARM_REG_LR))
                elif at==0xb4457a:
                    args=[cpu.reg_read(r)for r in(R.UC_ARM_REG_R0,R.UC_ARM_REG_R1,R.UC_ARM_REG_R2,R.UC_ARM_REG_R3)]
                    def text(p):
                        try:return bytes(cpu.mem_read(p,160)).split(b'\0')[0].decode('ascii','replace')
                        except Exception:return hex(p)
                    raise AssertionError('Original diagnostic: '+repr((text(args[0]),text(args[1]),args[2:],hex(cpu.reg_read(R.UC_ARM_REG_LR)))))
            u.hook_add(UC_HOOK_CODE,actor)
            return dict(original_queue_model=True)
        queue_model((bundle/'cp-fixed-precapture.bin').read_bytes(),scenario=setup)
        self.symbols=symbols(bundle);self.requests=[]
    def cycle(self,handles):
        u,run,get,put=self.u,self.run,self.get,self.put
        self.selected=[];states=[]
        u.mem_write(STATE,bytes(self.resources.u.mem_read(STATE,4096)))
        for a,z in REGIONS:u.mem_write(a,bytes(self.resources.u.mem_read(a,z)))
        put(CONTEXT+12,0)
        # Actual firmware request builder emits4038/subtype13. Only native
        # OS enqueue/sensor completion is supplied by the actor above.
        assert self.n.run(self.symbols['precapture_native_request']-BASE,(),
            ((R.UC_ARM_REG_R0,STATE+64),(R.UC_ARM_REG_R1,0x4038),(R.UC_ARM_REG_R2,0),
             (R.UC_ARM_REG_SP,STACK+0x1f00),(R.UC_ARM_REG_LR,NATIVE_STOP)),thumb=False)['address']==NATIVE_STOP
        def deliver(holder):
            assert run(0xa09b34,(holder,))['address']==NATIVE_STOP
            put(CONTEXT+12,1)
            got=self.n.run(0x408020,(0x408096,0x4ed710,0x4dd528,0x4ed150,0xa3c57a),
                ((R.UC_ARM_REG_R0,0x1a3aae0),(R.UC_ARM_REG_SP,STACK+0x1f00),
                 (R.UC_ARM_REG_LR,NATIVE_STOP)),instruction_budget=50000)
            if got['address']==0xb4457a:
                def text(p):
                    try:return bytes(u.mem_read(p,160)).split(b'\0')[0].decode('ascii','replace')
                    except Exception:return hex(p)
                raise AssertionError('Original diagnostic: '+repr((text(got['args'][0]),text(got['args'][1]),
                    got['args'][2:],hex(u.reg_read(R.UC_ARM_REG_LR)))))
            assert got['address']==BASE+0x408096;put(CONTEXT+12,0)
        for index,h in enumerate(handles):
            assert run(0xa01858,(0x1a31f40,0x30000200))['address']==NATIVE_STOP
            holder=u.reg_read(R.UC_ARM_REG_R0);frame=0x35000000+index*0x7000;tick=10000000+index*100000
            data=bytearray(0x6800)
            for off,v in((0,0xe75694),(4,1),(0x208,index),(0x210,0x13),(0xb98,tick),(0xbb4,4),
                (0x5adc,h),(0x5c04,3),(0x5ec0,0x200),(0x5ec4,0x1800),(0x66e8,2)):
                struct.pack_into('<I',data,off,v)
            struct.pack_into('<2H',data,0x21c,32,24)
            u.mem_write(frame,bytes(data));u.mem_write(holder,struct.pack('<I',frame)+bytes(64))
            if index==2:assert run(0x36cfac,(index,tick))['address']==NATIVE_STOP
            put(frame+0x5aa0,0x36000000)
            self.n.run(0x392a3a,(0x69f488,),((R.UC_ARM_REG_R4,frame),(R.UC_ARM_REG_SP,STACK+0x1f00)))
            self.n.run(0x392a48,(0x392a88,),((R.UC_ARM_REG_R0,tick),))
            self.n.run(0x36d3b8,(0x36d3c6,),((R.UC_ARM_REG_R6,frame),(R.UC_ARM_REG_SP,STACK+0x1f00)))
            deliver(holder);states.append(get(QUEUE+12))
        assert states==[1,2,0] and [s['handle']for s in self.selected]==handles
        assert all(s['save']==1 for s in self.selected)
        # Consume exactly the ORIGINAL selected jobs, then give their actual
        # holder/Frame to the explicit ISP/stage actor. Do not invent a job
        # from a parallel list while leaving the native mailbox occupied.
        box=0x1b2f8cc+56*40
        put(CONTEXT,CONTEXT+0x2000+136*88);put(CONTEXT+12,1)
        for selected in self.selected:
            assert get(box+0x24)>0
            got=run(0x4e5998,(57,0x30000500,0),thumb=False)
            assert got['address']==NATIVE_STOP
            payload=struct.unpack('<7I',u.mem_read(0x30000500,28))
            assert payload[-2:]==(selected['holder'],0)
            selected['native_job']=list(payload)
        assert get(box+0x24)==0;put(CONTEXT+12,0)
        put(CONTEXT,CONTEXT+0x2000+135*88)
        # Real terminal queue path, with an explicit externally held marker.
        run(0x36d014,(3,));run(0xa01858,(0x1a31f40,0x30000200))
        holder=u.reg_read(R.UC_ARM_REG_R0);frame=0x35015000;data=bytearray(0x6800)
        for i in range(35):struct.pack_into('<I',data,0x5ad8+4*i,0xffffffff)
        for off,v in((0,0xe75694),(4,2),(0x5aa8,0),(0x66e8,3)):
            struct.pack_into('<I',data,off,v)
        u.mem_write(frame,bytes(data));u.mem_write(holder,struct.pack('<I',frame)+bytes(64))
        # The ORIGINAL terminal constructor copies the stop history into this
        # marker and consumes it. Without this real step a fixture carries the
        # previous stop event into the next capture; never clear it by hand.
        assert self.n.run(0xa05914,(0xa05922,),((R.UC_ARM_REG_R4,frame),
            (R.UC_ARM_REG_SP,STACK+0x1f00)))['address']==BASE+0xa05922
        deliver(holder)
        assert get(QUEUE+12)==get(QUEUE+28)==0 and get(POOL+8)==500
        self.resources.u.mem_write(STATE,bytes(u.mem_read(STATE,4096)))
        return self.selected,states
    def return_holders(self):
        for s in self.selected:
            assert self.run(0xa018fe,(0x1a31f40,s['holder']))['address']==NATIVE_STOP
        assert self.get(0x1a31f40+8)==500


class AP:
    def __init__(self,exe,resources,out):
        self.resources=resources;self.out=out;self.current=None;self.lines=queue.Queue();self.log=[]
        self.proc=subprocess.Popen(['wsl.exe','--exec',str(exe)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,
            stderr=(out/'ap-stderr.log').open('w'),text=True,bufsize=1)
        def read():
            for line in self.proc.stdout:self.lines.put(line.strip())
            self.lines.put('EOF')
        threading.Thread(target=read,daemon=True).start()
        assert self.read()=='READY'
    def read(self):
        line=self.lines.get(timeout=20);self.log.append(line);return line
    def send(self,line):self.proc.stdin.write(line+'\n');self.proc.stdin.flush()
    def command(self,line):
        self.send(line)
        while True:
            value=self.read()
            if value.startswith('Q '):
                self.send(self.resources.exchange(bytes.fromhex(value[2:])).hex())
            elif value.startswith('W '):
                _,h,key=value.split();assert int(h)==self.current['handle']
                path=self.out/('actor-photo-'+key+'.jpg')
                color=self.current['color'];Image.new('RGB',(32,24),color).save(path,'JPEG',quality=95)
                with Image.open(path)as image:
                    assert image.size==(32,24)and all(abs(a-b)<=3 for a,b in zip(image.getpixel((0,0)),color))
                self.current['actor_file']=str(path);self.send('0')
            else:return value
    def snapshot(self):
        data=self.command('S').split();assert data[0]=='S'and int(data[1])==1
        return dict(zip(('fault','records','completed','terminal','total','discarded','end_serial','unresolved',
            'acknowledged','record_calls','finish_calls'),map(int,data[2:])))
    def close(self):
        self.send('X');self.proc.wait(timeout=10);assert self.proc.returncode==0


def check(bundle,stock,config,liro,ap,libc,exe,out):
    out.mkdir(exist_ok=False);report=dict(camera_IO=False,complete_native_precapture=False,
        codelevel_contract_passed=False,actors=['sensor Frame/clock/S2 production','ISP/stage scheduling',
        'IPC memory transport','original RecordStill/MPR/file writer','AP control alreadyON'],
        actual_original_ISP_or_MPR_writer_executed=False,hash_computation_executed=False,cycles=[])
    host=None
    try:
        resources=Resources(bundle,stock,config,out/'resource-peer');rolling=Rolling(bundle,resources)
        host=AP(exe,resources,out)
        for cycle in range(2):
            handles=[resources.allocate()for _ in range(3)]
            assert len(set(handles))==3 and resources.get(0x22b4730)==1020
            selected,states=rolling.cycle(handles)
            bridge=original_bridge(stock,liro,ap,libc,native_raw_key=True,samples=[s['data']for s in selected])
            rows=[]
            for index,(s,b)in enumerate(zip(selected,bridge['cases'])):
                key=100+cycle*3+index;assert b['AP_RAW_keys']==[s['handle']]
                resources.ap_hold(s['handle'])
                host.current=dict(s,color=(20+cycle*80+index*20,60+index*20,150-cycle*40))
                assert host.command('R '+str(key)+' '+b['raw_info_hex'][0])=='R 0'
                assert host.command('F '+str(key))=='F 0'
                before=host.snapshot();assert before['completed']==cycle*3+index
                resources.ap_release(s['handle'])
                # A file event plus AP release is not CP's final return.
                assert host.command('L')=='L 1'
                assert host.snapshot()['completed']==cycle*3+index
                resources.final_release(s['handle'])
                for _ in range(24):
                    assert host.command('L')=='L 1'
                    view=host.snapshot()
                    if view['completed']==cycle*3+index+1 and view['acknowledged']==cycle*3+index+1:break
                else:raise AssertionError('Matched final RAW acknowledgement not reached')
                rows.append(dict(handle=s['handle'],native_RAW_key=b['AP_RAW_keys'][0],record_key=key,
                    file_event_alone_not_terminal=True,final_DMM_return_and_AP_ACK=True,
                    actor_file=host.current['actor_file']))
            rolling.return_holders()
            for _ in range(12):
                assert host.command('L')=='L 1'
                view=host.snapshot()
                if view['terminal']:break
            assert view['fault']==0 and view['terminal']==1 and resources.get(0x22b4730)==1023
            assert resources.get(0x31000010)==resources.get(0x31001000)==0
            report['cycles'].append(dict(cycle=cycle+1,queue_depths=states,frames=rows,
                AP=view,RAW_metadata_free=1023,holder_pool_free=500,state_not_reset_between_cycles=True))
        assert len(rolling.requests)==2
        host.close();report.update(codelevel_contract_passed=True,actual_original_CP_request13_builder=True,
            actual_original_queue_S2_key_writer_Liro_AP_formatter=True,
            actual_current_AP_callbacks_and_lifetime_protocol=True,actual_original_DMM_final_free=True,
            original_Frame_destructor_and_complete_native_processing_not_verified=True,
            request13_packets=rolling.requests,AP_host_exited=True)
    except Exception:report['error']=traceback.format_exc();raise
    finally:
        if host:(out/'AP-transcript.txt').write_text('\n'.join(host.log)+'\n')
        (out/'report.json').write_text(json.dumps(report,indent=2)+'\n')
    return report


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in('bundle','stock-cp','config','liro','ap','libc','output'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--host-executable',required=True)
    a=p.parse_args();print(json.dumps(check(a.bundle,a.stock_cp,a.config,a.liro,a.ap,a.libc,a.host_executable,a.output),indent=2))
