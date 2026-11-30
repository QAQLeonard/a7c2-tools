"""Execute actual body-bound worker bytes against explicit syscall fixtures.

No camera/OS syscall is executed here. The separate original-kernel fixture
and real-body read-only preflight qualify those different evidence scopes.
"""
import argparse,json,struct
from pathlib import Path
from unicorn import UC_HOOK_INTR,UC_HOOK_CODE
from unicorn import arm64_const as X
from support.initializer import load
from support.memory import STOP,MEM
from support.joint_host import PROGRAMS,decode_program,save_json
from joint_deployment import verify_package

def case(folder,operation,kind,*,fixture_manifest=None):
    folder=Path(folder);m=verify_package(folder) if fixture_manifest is None else fixture_manifest
    nonce=m.get('nonces',{}).get(str(operation),m['nonce'])
    source=Path(m['source_snapshot']);original=[Path(m.get('source_paths',{}).get(n,source/(n+'.private.bin'))).read_bytes() for n in ('cp','ap')]
    target=[Path(m.get('target_paths',{}).get(n,folder/(n+'-target.private.bin'))).read_bytes() for n in ('cp','ap')]
    initial=target if operation==2 else original;disk=[bytearray(b) for b in initial]
    rows=json.loads((folder/'windows.private.json').read_text())
    touches_ap=any(w['file']==1 for w in rows)
    if kind=='source-conflict':w=rows[0];disk[w['file']][w['offset']]^=1
    inverse=folder/'inverse' if (folder/'inverse').exists() else folder
    before=list(map(bytes,disk));u,entry=load((inverse if operation==2 else folder)/('program-'+str(operation))/'joint-program-worker.so',
        constructor=m.get('latch_new_boot',False),entry_symbol='camera_job_run_v1' if m.get('job_mode') else None)
    report=m.get('report_paths',{}).get(str(operation),'/tmp/jiritsu/'+m['prefix']+'-program-'+str(operation)+'.bin')
    fds={};closed=set();positions={};outputs={};writes=0;usr_ro=kind!='initial-RW';mount_calls=[];stats=[0,0]
    if m.get('job_mode'):
        sink=MEM+0x100;publisher=STOP+0x100
        u.mem_write(sink,struct.pack('<IIQQ',1,24,0,publisher))
        u.reg_write(X.UC_ARM64_REG_X0,sink);u.reg_write(X.UC_ARM64_REG_X1,nonce)
        def publish(cpu,address,size,unused):
            if address!=publisher:return
            pointer=cpu.reg_read(X.UC_ARM64_REG_X1);length=cpu.reg_read(X.UC_ARM64_REG_X2)
            outputs[report]=bytearray(cpu.mem_read(pointer,length))
            cpu.reg_write(X.UC_ARM64_REG_X0,0);cpu.reg_write(X.UC_ARM64_REG_PC,cpu.reg_read(X.UC_ARM64_REG_LR))
        u.hook_add(UC_HOOK_CODE,publish)
    def ret(v):u.reg_write(X.UC_ARM64_REG_X0,v&((1<<64)-1))
    def text(at):return bytes(u.mem_read(at,256)).split(b'\0')[0].decode()
    def syscall(cpu,interrupt,_):
        nonlocal writes,usr_ro
        assert interrupt==2
        nr=u.reg_read(X.UC_ARM64_REG_X8);a=[u.reg_read(getattr(X,'UC_ARM64_REG_X'+str(i))) for i in range(6)]
        if nr==172:ret(519);return
        if nr==175:ret(0);return
        if nr==35:assert text(a[1])=='/tmp/jiritsu/libJit.so';ret(0);return
        if nr==40:
            assert a[0]==a[2]==a[4]==0 and text(a[1])=='/usr' and a[3] in (0xc30,0xc31)
            ro=a[3]==0xc31;mount_calls.append(ro)
            assert all(fd in closed for fd,(path,_) in fds.items() if path in PROGRAMS)
            if kind=='remount-failed' and not ro:ret(-1);return
            if kind=='readonly-failed' and ro:ret(-5);return
            if not(kind=='readonly-noeffect' and ro):usr_ro=ro
            ret(0);return
        if nr==56:
            path=text(a[1]);assert path in (*PROGRAMS,report,'/proc/self/mounts','/proc/sys/kernel/random/boot_id')
            if path==report:assert a[2]==0x880c1;outputs[path]=bytearray()
            else:assert a[2] in (0x88000,0x88002)
            if path==PROGRAMS[1] and a[2]&2 and usr_ro:ret(-30);return
            if operation==0:assert not a[2]&2
            if not touches_ap and path==PROGRAMS[1]:assert not a[2]&2
            fd=20+len(fds);fds[fd]=(path,bool(a[2]&2));positions[fd]=0;ret(fd);return
        if nr==57:assert a[0] not in closed;closed.add(a[0]);ret(0);return
        if nr in (63,67):
            path=fds[a[0]][0];offset=positions[a[0]] if nr==63 else a[3]
            if path in PROGRAMS:data=disk[PROGRAMS.index(path)]
            elif path=='/proc/sys/kernel/random/boot_id':data=((('22222222-2222-4222-8222-222222222222' if kind=='wrong-boot' else m['source_boot'])+'\n').encode())
            else:data=b'/dev/nflasha8 /cp vfat rw,sync 0 0\n/dev/nflasha15 /usr ext2 '+(b'ro' if usr_ro else b'rw')+b',sync 0 0\n'
            part=bytes(data[offset:offset+a[2]])
            if part:u.mem_write(a[1],part)
            if nr==63:positions[a[0]]+=len(part)
            ret(len(part));return
        if nr==80:
            path=fds[a[0]][0];index=PROGRAMS.index(path);st=bytearray(128)
            stats[index]+=1
            ino=1000+index+(1 if kind=='AP-inode-changed' and index==1 and stats[index]>=2 else 0)
            struct.pack_into('<QQII',st,0,100+index,ino,0x81a4,1)
            struct.pack_into('<q',st,48,len(disk[index]));u.mem_write(a[1],bytes(st));ret(0);return
        if nr==68:
            path,writable=fds[a[0]];assert writable and operation in (1,2)
            data=bytes(u.mem_read(a[1],a[2]));index=PROGRAMS.index(path);writes+=1
            assert any(w['file']==index and w['offset']<=a[3]<w['offset']+len(bytes.fromhex(w['before'])) for w in rows)
            if kind=='partial-write':
                if writes==1:data=data[:max(1,len(data)//2)]
                else:ret(-5);return
            disk[index][a[3]:a[3]+len(data)]=data;ret(len(data));return
        if nr==64:
            path=fds[a[0]][0];assert path==report
            outputs[path].extend(bytes(u.mem_read(a[1],a[2])));ret(a[2]);return
        if nr==82:
            if not touches_ap:assert fds[a[0]][0]!=PROGRAMS[1]
            ret(0);return
        raise AssertionError('Unexpected syscall '+str(nr))
    u.hook_add(UC_HOOK_INTR,syscall);u.emu_start(entry,STOP,count=5000000)
    assert u.reg_read(X.UC_ARM64_REG_PC)==STOP and set(fds)==closed
    raw=bytes(outputs[report]);v=struct.unpack_from('<8sIIQ6I3q6Q32s',raw)
    extra=struct.unpack_from('<qq4I',raw,152)
    if kind in ('success','initial-RW'):
        parsed=decode_program(raw,nonce,operation,m['window_count'])
        assert list(map(bytes,disk))==(original if operation in (0,2) else target)
        assert writes==(0 if operation==0 else m['window_count'])
        assert usr_ro==(kind!='initial-RW')
        assert mount_calls==([] if operation==0 or kind=='initial-RW' or not touches_ap else [False,True])
    else:
        assert v[10]==(-116 if kind in ('wrong-boot','AP-inode-changed') else -84 if kind=='source-conflict' else -1 if kind=='remount-failed' else -117 if kind.startswith('readonly-') else -5)
        if kind=='partial-write':
            assert writes==2 and v[9]==1
            first=rows[-1] if operation==2 else rows[0]
            value=bytes.fromhex(first['before'] if operation==2 else first['after'])
            length=max(1,len(value)//2);expected=[bytearray(b) for b in before]
            expected[first['file']][first['offset']:first['offset']+length]=value[:length]
            assert disk==expected
        elif kind.startswith('readonly-'):assert writes==m['window_count'] and v[9]==1 and not usr_ro and list(map(bytes,disk))==target and extra[1]
        else:assert writes==0 and list(map(bytes,disk))==before
        if not kind.startswith('readonly-'):assert usr_ro
        parsed=dict(status=v[10],writes=writes,no_automatic_inverse=True,remount=extra[0],readonly=extra[1])
    if not touches_ap:assert not mount_calls and bytes(disk[1])==original[1]
    return {**parsed,'operation':operation,'case':kind,'syscalls_are_explicit_fixtures':True,'AP_write_enabled':touches_ap}
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--package',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    rows=json.loads((a.package/'windows.private.json').read_text())
    controls=[(0,'success'),(1,'success'),(2,'success'),(1,'wrong-boot'),(1,'source-conflict'),(1,'partial-write'),(1,'initial-RW'),(1,'AP-inode-changed')]
    if any(w['file']==1 for w in rows):controls += [(1,'remount-failed'),(1,'readonly-failed'),(1,'readonly-noeffect')]
    cases=[case(a.package,op,kind) for op,kind in controls]
    save_json(a.output,dict(camera_IO=False,cases=cases,physical_program_write=False))
    print(len(cases),'exact-worker mount/window/inverse/failure fixture cases passed;no camera or real program write')
if __name__=='__main__':main()
