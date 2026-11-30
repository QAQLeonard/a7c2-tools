"""Execute the selected CP image on four QEMU Cortex-A9 CPUs, without CP OS claims."""
from pathlib import Path
import argparse,json,os,socket,struct,subprocess,time,traceback,xml.etree.ElementTree as ET

class RSP:
    def __init__(self,path):
        self.s=socket.socket(socket.AF_UNIX);self.s.settimeout(20);self.s.connect(str(path))
    def recv(self):
        while self.s.recv(1)!=b'$':pass
        raw=b''
        while(c:=self.s.recv(1))!=b'#':raw+=c
        checksum=self.s.recv(2);assert int(checksum,16)==sum(raw)%256
        self.s.sendall(b'+')
        return raw.decode()
    def cmd(self,text):
        raw=text.encode();self.s.sendall(b'$'+raw+b'#'+('%02x'%(sum(raw)%256)).encode())
        return self.recv()
    def thread(self,value):assert self.cmd('Hg'+value)=='OK'
    def xml(self,name):
        off=0;raw=''
        while True:
            part=self.cmd('qXfer:features:read:'+name+':%x,fff'%off);raw+=part[1:];off+=len(part)-1
            if part[0]=='l':return ET.fromstring(raw)
    def reg(self,index):return int.from_bytes(bytes.fromhex(self.cmd('p%x'%index)),'little')
    def put(self,index,value):assert self.cmd('P%x=%s'%(index,struct.pack('<I',value).hex()))=='OK'
    def bp(self,address,on=True):assert self.cmd(('Z'if on else'z')+'0,%x,4'%address)=='OK'
    def memory(self,address,size):return bytes.fromhex(self.cmd('m%x,%x'%(address,size)))

class QMP:
    def __init__(self,path):
        self.s=socket.socket(socket.AF_UNIX);self.s.settimeout(10);self.s.connect(str(path));self.f=self.s.makefile('rwb',buffering=0)
        json.loads(self.f.readline());self.cmd('qmp_capabilities')
    def cmd(self,name,args=None):
        value={'execute':name}
        if args:value['arguments']=args
        self.f.write(json.dumps(value).encode()+b'\n')
        while True:
            result=json.loads(self.f.readline())
            if 'error'in result:raise RuntimeError(result)
            if 'return'in result:return result['return']

def main(a):
    a.output.mkdir(parents=True,exist_ok=False)
    report=dict(status='RUNNING',emulator='QEMU TCG realview-pbx-a9 Cortex-A9 x4',
        CP_source=str(a.cp),full_CP_OS_boot=False,original_init2_WBI=False,camera_io=False,
        automatic_menu_input=False,screenshots=False,new_hashes=False,events=[])
    def save():
        (a.output/'report.json').write_text(json.dumps(report,indent=2)+'\n')
    def event(name,**extra):
        report['events'].append(dict(name=name,**extra));save();print('CP_QEMU',name,flush=True)
    cp=a.cp.read_bytes();BASE=0x108000;STOP=0x03d00000
    from sys import path
    path[:0]=['/mnt/e/CodexData/a7c2-fixed-look-static-20261109/work/src/looks']
    from looktool import fixedbank,fixedlayout,fixedregion
    image=fixedbank.extract_cp(cp);parsed=fixedbank.parse(image)
    expected=bytearray(0x400000)
    code=(a.bundle/'fixed-code.bin').read_bytes()
    expected[:len(code)]=code
    expected[fixedlayout.DATA_START-fixedlayout.REGION_START:fixedlayout.DATA_START-fixedlayout.REGION_START+len(image)]=image
    resident=json.loads((a.bundle/'report.private.json').read_text())
    for address,name in ((resident['directory'],'controller-directory.bin'),(resident['state'],'controller-state.bin')):
        seed=(a.bundle/name).read_bytes();offset=address-fixedlayout.REGION_START;expected[offset:offset+len(seed)]=seed
    roots=cp[0x1209fdc-BASE:0x1209fdc-BASE+12]
    loops=a.output/'idle.bin';loops.write_bytes(b''.join(bytes.fromhex('feffffea')+bytes(252)for _ in range(4)))
    poison=a.output/'poison.bin';poison.write_bytes(bytes([0x6d])*0x400000)
    binary=Path('/mnt/a7c2-qemu-e-20261107/watch/upstream-e62a805ae897/runtime/sources/qemu-11.1.2/build-sony-ui/qemu-system-aarch64')
    env=dict(os.environ,LD_LIBRARY_PATH='/mnt/a7c2-qemu-e-20261107/watch/upstream-e62a805ae897/runtime/sources/qemu-tools/usr/lib',TMPDIR='/mnt/e/CodexData/tmp')
    sockets=Path('/mnt/a7c2-qemu-e-20261107/precapture-20261110/qemu-sockets')/a.output.name
    sockets.mkdir(parents=True,exist_ok=False)
    gdb=sockets/'gdb.sock';qmp=sockets/'qmp.sock'
    command=[str(binary),'-M','realview-pbx-a9','-cpu','cortex-a9','-smp','4','-m','128M',
        '-display','none','-serial','none','-monitor','none','-S','-gdb','unix:'+str(gdb)+',server=on,wait=off',
        '-qmp','unix:'+str(qmp)+',server=on,wait=off',
        '-device','loader,file='+str(a.cp)+',addr=0x108000,force-raw=on',
        '-device','loader,file='+str(loops)+',addr=0x03d00000,force-raw=on',
        '-device','loader,file='+str(poison)+',addr=0x02700000,force-raw=on']
    log=(a.output/'qemu.log').open('wb');proc=subprocess.Popen(command,env=env,stdout=log,stderr=log)
    report.update(pid=proc.pid,command=command);save()
    monitor=None
    try:
        for _ in range(100):
            if gdb.exists():break
            if proc.poll()is not None:raise RuntimeError((a.output/'qemu.log').read_text())
            time.sleep(.1)
        remote=RSP(gdb);remote.cmd('qSupported:multiprocess+;qXfer:features:read+')
        xml=remote.xml('arm-core.xml');reg={};index=0
        for row in xml.findall('reg'):
            index=int(row.get('regnum',str(index)));reg[row.get('name')]=index;index+=1
        threads=[];part=remote.cmd('qfThreadInfo')
        while part!='l':
            assert part.startswith('m');threads.extend(part[1:].split(','));part=remote.cmd('qsThreadInfo')
        assert len(threads)==4,threads
        monitor=QMP(qmp)
        for i,t in enumerate(threads):
            remote.thread(t);remote.put(reg['cpsr'],0xd3);remote.put(reg['sp'],0x033ff000-i*0x10000);remote.put(reg['pc'],STOP+i*256)
        primary=threads[0]
        def go(start,stop,args=(),thumb=False):
            remote.thread(primary)
            for i,v in enumerate(args):remote.put(reg['r'+str(i)],v)
            remote.put(reg['lr'],STOP);remote.put(reg['pc'],start&~1);remote.put(reg['cpsr'],0xf3 if thumb else 0xd3)
            remote.bp(stop);remote.bp(0x613cfc);remote.bp(0x618aec)
            remote.cmd('Hc-1')
            while True:
                answer=remote.cmd('c');remote.thread(primary);pc=remote.reg(reg['pc'])
                if pc==stop:break
                if pc!=0x613cfc:raise AssertionError(('Unexpected CP stop',answer,hex(pc)))
                phase=remote.reg(reg['r0']);ret=remote.reg(reg['lr'])&~1
                remote.bp(0x613cfc,False);remote.bp(ret)
                for i,t in enumerate(threads[1:],1):
                    remote.thread(t);remote.put(reg['r0'],phase);remote.put(reg['sp'],0x033ff000-i*0x10000)
                    remote.put(reg['lr'],STOP+i*256);remote.put(reg['pc'],0x613cfc);remote.put(reg['cpsr'],0xd3)
                answer=remote.cmd('c');remote.thread(primary)
                assert remote.reg(reg['pc'])==ret,('Native barrier did not return',answer)
                event('original-four-core-barrier',phase=phase)
                remote.bp(ret,False);remote.bp(0x613cfc)
            result=remote.reg(reg['r0'])
            for at in(stop,0x613cfc,0x618aec):remote.bp(at,False)
            return result
        go(0x108398,0x108728);event('original-bootstrap-completed')
        monitor.cmd('pmemsave',dict(val=0x2700000,size=0x400000,filename=str(a.output/'early-fixed-RAM.bin')))
        assert(a.output/'early-fixed-RAM.bin').read_bytes()==expected
        go(0x60d334,0x60d358);event('original-BSS-clear-completed')
        go(0x610f24,STOP);event('original-region-init-completed')
        monitor.cmd('pmemsave',dict(val=0x2700000,size=0x400000,filename=str(a.output/'final-fixed-RAM.bin')))
        assert(a.output/'final-fixed-RAM.bin').read_bytes()==expected
        assert remote.memory(0x1209fdc,12)==roots
        event('fixed-controller-data-and-directory-preserved')
        assert remote.memory(fixedlayout.ROOT_VA,8)==struct.pack('<2I',fixedlayout.DATA_START,524288)
        monitor.cmd('pmemsave',dict(val=0x1b88000,size=0xc000,filename=str(a.output/'page-tables.bin')))
        tables=(a.output/'page-tables.bin').read_bytes()
        pages=[]
        for address in range(0x2700000,0x2b00000,4096):
            l1=struct.unpack_from('<I',tables,(address>>20)*4)[0]
            code_page=address<0x2880000
            if l1&3==1:
                at=(l1&~0x3ff)+((address>>12)&255)*4-0x1b88000
                desc=struct.unpack_from('<I',tables,at)[0]
                assert desc&2 and desc&~4095==address,(hex(address),hex(l1),hex(desc))
                xn=bool(desc&1);ap=(desc>>4)&3;apx=bool(desc&512)
            elif l1&3==2:
                desc=l1
                assert l1&0xfff00000==address&0xfff00000
                xn=bool(l1&16);ap=(l1>>10)&3;apx=bool(l1&32768)
            else:raise AssertionError(('Unmapped native L1',hex(address),hex(l1)))
            assert xn==(not code_page)and ap==(3 if code_page else 1)and apx==code_page,(hex(address),hex(desc),xn,ap,apx)
            pages.append(desc)
        slots=[]
        for slot in range(6):
            pointer=go(0x2700000,STOP,(slot,),thumb=True)
            expected_pointer=fixedlayout.DATA_START+fixedbank.SLOTS_OFFSET+slot*fixedbank.SLOT_STRIDE+fixedbank.RECORD_OFFSET
            assert pointer==expected_pointer,(slot,hex(pointer),hex(expected_pointer))
            slots.append(dict(slot=slot+1,record=hex(pointer)))
        feature=json.loads((a.bundle/'controller/feature.private.json').read_text())
        request=0x2882000;reply=0x2882100
        assert remote.cmd('M%x,20:'%request+bytes(32).hex())=='OK'
        controller_queries=[]
        for target in threads:
            parking=1
            for other in threads:
                if other==target:continue
                remote.thread(other);remote.put(reg['pc'],STOP+parking*256);parking+=1
            primary=target
            result=go(resident['code_base']+feature['exports']['cp_precapture_request'],STOP,
                (resident['state'],request,reply))
            words=list(struct.unpack('<16I',remote.memory(reply,64)))
            assert result==0 and words[6:]==[1,0,1,500,0,0,0,0,0,0],(target,result,words)
            controller_queries.append(dict(thread=target,status=result,snapshot=words[6:]))
        primary=threads[0]
        report['actual_resident_queries_on_four_CPUs']=controller_queries
        event('resident-controller-executed-on-four-cores')
        report.update(status='PASSED',fixed_RAM_all_bytes_exact=True,poison_fully_replaced=True,
            original_boot_copy_clear_region_init_executed=True,MMU_pages=len(pages),
            resident_code_and_initialized_state_exact=True,runtime_code_allocations=0,
            RX_RW_XN_correct=True,slots=slots,malloc_calls=0,source_image_bytes=len(cp),
            data_image_bytes=len(image),mask=parsed['mask'])
        event('fixed-region-and-six-slots-passed')
        monitor.cmd('quit');proc.wait(timeout=10);report['QEMU_exited']=True;save()
    except BaseException:
        report.update(status='FAILED',error=traceback.format_exc(),VM_preserved=proc.poll()is None);save();raise

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--cp',type=Path,required=True);p.add_argument('--output',type=Path,required=True);p.add_argument('--bundle',type=Path,required=True)
    main(p.parse_args())
