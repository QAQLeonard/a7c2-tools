"""Original Liro identity log packet and OSAL logging receiver,offline only.

Allocator,timer,message-source/send/receive,recording and free APIs remain
boundaries. Separate slices use explicit already-owned packet/time/record-enable
inputs. No logger output is inferred to be a printk/klog line or saved on disk.
"""
import argparse,hashlib,json,struct
from pathlib import Path
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE
from unicorn import arm64_const as R
from support.kernel import Module
from identity_log_records import scan

LIRO=0xffffffc001000000
RAM,STACK,STOP=0x60000000,0x70000000,0x71000000
TEXT,PACKET=RAM,RAM+0x1000
ULOG_SHA='f1db304af8fd7c6a208880cc40edd11218a94f02d3b10ddd81aea9a8aa103852'


def audit(liro_path,ulog_path):
    liro=liro_path.read_bytes();ulog=ulog_path.read_bytes()
    assert struct.unpack_from('<Q',liro)[0]==LIRO+0x58 and liro[8:12]==b'ORIL'
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    u.mem_map(LIRO,(len(liro)+4095)&~4095);u.mem_write(LIRO,liro)
    for at,n in ((RAM,0x3000),(STACK,0x10000),(STOP,4096)):u.mem_map(at,n)
    kernel=Module(u,ulog,ULOG_SHA,0x10000000)
    K=lambda off:kernel.at('.text',off)
    stops=set();seen=[]
    def code(cpu,at,n,_):
        if at in stops or at in kernel.calls:seen.append(at);cpu.emu_stop()
    u.hook_add(UC_HOOK_CODE,code)
    def run(at,end,regs=()):
        nonlocal stops
        stops={end};seen.clear()
        for reg,val in regs:u.reg_write(reg,val)
        u.emu_start(at,0xffffffffffffffff,count=10000)
        assert seen==[end] and u.reg_read(R.UC_ARM64_REG_PC)==end
        return [u.reg_read(getattr(R,f'UC_ARM64_REG_X{i}')) for i in range(4)]
    ptr=lambda at,v:u.mem_write(at,struct.pack('<Q',v))
    cases=[]
    for line,tick in (('[PCID] F=0 P=0 N=0',0),
                      ('[PCID] F=100 P=305419896 N=7',0x123456789abcdef0),
                      ('[PCID] F=4294967295 P=4294967295 N=4294967295',0xffffffffffffffff)):
        encoded=line.encode('ascii');u.mem_write(TEXT,encoded+b'\0');u.mem_write(PACKET,b'\xa5'*0x100)
        u.reg_write(R.UC_ARM64_REG_SP,STACK+0x8000);u.reg_write(R.UC_ARM64_REG_LR,STOP)
        args=run(LIRO+0x20b42c,LIRO+0x2f028,((R.UC_ARM64_REG_W0,2),
            (R.UC_ARM64_REG_X1,TEXT),(R.UC_ARM64_REG_W2,len(encoded))))
        assert args[0]==0x008f013a and args[2:]==[len(encoded)+32,0]
        frame=u.reg_read(R.UC_ARM64_REG_SP)
        # The return condition after allocation is NOT made successful. Enter
        # explicitly after it with a declared owned packet pointer.
        ptr(frame+8,PACKET)
        args=run(LIRO+0x20b47c,LIRO+0x2efc4)
        assert args[0]==0x00910042
        # Independent post-time-query slice. Timestamp is an explicit scalar
        # fixture,not measured hardware time or success of a clock function.
        ptr(frame+0x28,tick)
        args=run(LIRO+0x20b4c4,LIRO+0x2f0a0)
        assert args[:2]==[PACKET,0x008f013a]
        raw=bytes(u.mem_read(PACKET,24+len(encoded)))
        assert struct.unpack_from('<2H2I',raw)==(2,3,2,len(encoded))
        assert struct.unpack_from('<Q',raw,16)[0]==tick and raw[24:]==encoded
        args=run(LIRO+0x20b4ec,LIRO+0x2ef9c)
        assert args[:2]==[0x008f013a,PACKET]
        # Receive is NOT emulated as successful. Use the exact original packet
        # bytes as an explicit independent kernel-handler input.
        args=run(K(0x718),K(0x72c),((R.UC_ARM64_REG_X0,PACKET),
            (R.UC_ARM64_REG_W1,0x008f013a),(R.UC_ARM64_REG_SP,STACK+0x8000),
            (R.UC_ARM64_REG_LR,STOP)))
        assert kernel.calls[K(0x72c)]=='osal_get_msg_src'
        assert args[0]==PACKET
        state_pointer=int.from_bytes(u.mem_read(K(0x8d0),8),'little')
        assert kernel.rel[K(0x8d0)]['addend']==184
        assert state_pointer==kernel.names['.data']+184
        for enabled in (0,1):
            u.mem_write(state_pointer,struct.pack('<I',enabled))
            end=K(0x818 if enabled else 0x7e8)
            args=run(K(0x73c),end)
            assert kernel.calls[end]==('ulogio_lbm_record' if enabled else 'osal_free_msg')
            if enabled:assert args[0]==PACKET
            else:assert args[:2]==[0x008f013a,PACKET]
            assert bytes(u.mem_read(PACKET,len(raw)))==raw
            cases.append(dict(line=line,record_enabled_fixture=enabled,
                destination='binary log record boundary' if enabled else 'original discard/free boundary',
                same_packet_preserved=True,send_receive_or_record_executed=False))
        # Independently enter the original selected-ring metadata construction
        # BEFORE its first lock. Explicit ring/root/boot inputs,not successful
        # lookup/locking outcomes or a physical ring snapshot.
        root_slot=int.from_bytes(u.mem_read(K(0x1ef0),8),'little')
        metadata_slot=int.from_bytes(u.mem_read(K(0x1ef8),8),'little')
        ptr(root_slot,RAM+0x2000)
        u.mem_write(RAM+0x2036,struct.pack('<H',0))
        ptr(metadata_slot+0x18,0)
        u.reg_write(R.UC_ARM64_REG_X10,PACKET)
        u.reg_write(R.UC_ARM64_REG_X19,RAM+0x2400)
        u.reg_write(R.UC_ARM64_REG_X29,STACK+0x8000)
        u.reg_write(R.UC_ARM64_REG_X11,3)
        u.reg_write(R.UC_ARM64_REG_W1,2)
        args=run(K(0x19cc),K(0x1a24))
        assert kernel.calls[K(0x1a24)]=='osal_lock'
        assert args[0]==RAM+0x2420
        record_header=bytes(u.mem_read(STACK+0x8088,16))
        assert struct.unpack('<IHHQ',record_header)==(len(encoded),3,2,tick)
        ring_record=record_header+encoded
        parsed=scan(b'prefix'+ring_record+b'suffix')
        assert len(parsed['records'])==1
        values=parsed['records'][0]
        assert values['offset']==6 and values['log_tick']==tick
        if 'F=100 ' in line:assert (values['frame'],values['parameter'],values['index'])==(100,305419896,7)
        # Truncated payload,wrong binary type,wrong group and bare text must
        # never become an accepted native record. Duplicate records survive;
        # a repeated log is not evidence of a second distinct native frame.
        wrong_type=bytearray(ring_record);wrong_type[4]=1
        wrong_group=bytearray(ring_record);wrong_group[6]=1
        for bad in (ring_record[:-1],bytes(wrong_type),bytes(wrong_group),encoded):
            assert scan(bad)['records']==[]
        repeated=scan(ring_record+ring_record)['records']
        assert len(repeated)==2 and repeated[0]['offset']!=repeated[1]['offset']
        cases.append(dict(line=line,original_kernel_record_header_executed=True,
            binary_parser_accepts_complete_native_record=True,truncation_type_group_and_bare_text_refused=True,
            duplicates_retained_without_uniqueness_claim=True,native_ring_lock_or_copy_executed=False))
    return dict(schema='OFFLINE_ORIGINAL_LIRO_BINARY_LOG_ROUTE/1',camera_IO=False,cases=cases,
        sources={str(p):hashlib.sha256(p.read_bytes()).hexdigest() for p in (liro_path,ulog_path)},
        route='0x008f013a',packet_type=2,record_type=3,record_group=2,
        payload_offset=24,native_recording_needed=True,
        ordinary_printk_or_proc_klog_capture_proven=False,
        binary_log_export_path_or_current_record_enable_proven=False,
        limits=['Allocator,timer,source identity,send/receive,record and free remain unexecuted APIs',
                'Explicit enabled/disabled fixtures are not the current camera state',
                'A log-call patch alone cannot supply a trace or RAW correspondence'])


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('liro','ulog','output'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();d=audit(a.liro,a.ulog)
    with a.output.open('x',encoding='utf-8') as f:json.dump(d,f,indent=2)
    print(len(d['cases']),'original Liro packet/kernel route cases;no native IO or log export')


if __name__=='__main__':main()
