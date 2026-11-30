"""Execute original AP notification selection; stop before first service call.

This qualifies the inner notification dispatch only. Message transport,
allocation, listeners and application state transitions are not simulated.
No image modification, process attachment or device action is supplied.
"""
import argparse,json,struct
from pathlib import Path
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE
from unicorn import arm64_const as R

PACKET,STACK=0x40000000,0x41000000

def audit(c2,donor,out):
    out.mkdir(exist_ok=False);models=[]
    for name,path,start,end,cleanup in (
        ('C2',c2,0x35314fc,0x3535600,0x35316cc),
        ('A1II',donor,0x31dc570,0x31e0d00,0x31dc740)):
        raw=path.read_bytes();u=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
        begin=start&~4095;limit=(end+4095)&~4095
        u.mem_map(begin,limit-begin);u.mem_write(begin,raw[begin:limit])
        u.mem_map(PACKET,4096);u.mem_map(STACK,0x10000)
        # Both actual dispatch roots load NID from the same raw header field.
        code=bytes.fromhex('61064079') # LDRH W1,[X19,#2]
        first_compare=struct.pack('<I',0x52800000|(0x2069<<5))
        roots=[at for at in range(start,start+0x200,4) if raw[at:at+4]==code and raw[at+4:at+8]==first_compare]
        assert len(roots)==1,(name,[hex(x) for x in roots])
        state=dict(result=None,nid=0,trace=[],pending=None)
        # Bind closure state with per-model observer constants.
        def make_observer(cleanup):
            def callback(cpu,at,size,s):
                s['trace'].append(hex(at))
                if s['pending']==at:
                    s['result']=dict(path='handler_selected',address=hex(at));cpu.emu_stop();return
                if at==cleanup:
                    s['result']=dict(path='common_cleanup',address=hex(at));cpu.emu_stop();return
                word=struct.unpack('<I',cpu.mem_read(at,4))[0]
                # Let the actual comparison and conditional branch execute;
                # stop only when its selected handler instruction is reached.
                if word&0xff000010==0x54000000 and word&15 in (0,1):
                    previous=struct.unpack('<I',cpu.mem_read(at-4,4))[0]
                    if previous==0x6b00003f and cpu.reg_read(R.UC_ARM64_REG_W0)==s['nid'] and cpu.reg_read(R.UC_ARM64_REG_NZCV)&0x40000000:
                        offset=(word>>5)&0x7ffff
                        if offset&(1<<18):offset-=1<<19
                        s['pending']=at+4*offset if word&15==0 else at+4
                if word&0xfc000000==0x94000000:
                    offset=word&0x3ffffff
                    if offset&(1<<25):offset-=1<<26
                    s['result']=dict(path='handler_service_boundary',address=hex(at),callee=hex(at+4*offset),
                        arguments=[cpu.reg_read(getattr(R,'UC_ARM64_REG_X'+str(i))) for i in range(4)])
                    cpu.emu_stop()
            return callback
        u.hook_add(UC_HOOK_CODE,make_observer(cleanup),user_data=state)
        models.append((name,u,roots[0],state))
    rows=[]
    for nid in (0x1001,0x1007,0x1008,0x1017,0x1018,0x101e,0x101f,0x1020,0x1021,0x1022,0xffff):
        results={}
        for name,u,root,s in models:
            u.mem_write(PACKET,bytes(256));u.mem_write(PACKET,struct.pack('<BBHI',4,0,nid,16))
            u.mem_write(STACK,bytes(0x10000))
            for i in range(29):u.reg_write(getattr(R,'UC_ARM64_REG_X'+str(i)),0x1000+i)
            u.reg_write(R.UC_ARM64_REG_X19,PACKET);u.reg_write(R.UC_ARM64_REG_X29,STACK+0x8000)
            u.reg_write(R.UC_ARM64_REG_SP,STACK+0x8000)
            s.update(result=None,nid=nid,trace=[],pending=None);u.emu_start(root,0xffffffffffffffff,count=1000)
            assert s['result'],(name,nid,s['trace'])
            results[name]=dict(s['result'],trace=s['trace'])
        if nid==0x1007:
            assert all(x['path']=='handler_selected' for x in results.values())
        if 0x101f<=nid<=0x1022:
            assert results['C2']['path']=='common_cleanup'
            assert results['A1II']['path']=='handler_selected'
        rows.append(dict(nid=hex(nid),models=results))
    report=dict(camera_IO=False,original_inner_dispatch_cases=len(rows)*2,
        existing_1007_control_selects_native_handler_in_both=True,
        C2_101F_1022_reach_common_cleanup_without_listener_dispatch=True,
        A1II_101F_1022_select_actual_handler_branches=True,
        outer_queue_origin_length_checks_and_handlers_not_executed=True,rows=rows)
    (out/'report.private.json').write_text(json.dumps(report,indent=2));return {k:v for k,v in report.items() if k!='rows'}

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('c2','donor','output'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();print(json.dumps(audit(a.c2,a.donor,a.output),indent=2))
