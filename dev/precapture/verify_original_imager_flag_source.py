"""Replay original sensor capability producers and original Frame byte copies.

This audit never inserts a mode, supplies a capability return, or writes a
classification byte to a Frame. Original imager constructors/catalogs and
queries execute. A1 object backing/interface binding is an explicit fixture;
C2 reuses the existing initialized memory seed without advancing its Frame.
"""
import argparse,json,struct,traceback
from pathlib import Path
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_HOOK_CODE,UC_HOOK_MEM_WRITE
from unicorn import arm_const as R

TASK=Path('E:/CodexData/a7c2-precapture-20261110')
FW=Path('P:/a7c2-fl23/firmware')
BASE,STACK,STOP,OBJECT,FRAME=0x108000,0x40000000,0x20000000,0x3d000000,0x3d010000

class Original:
    def __init__(self,model,seed=None):
        self.model=model;self.u=u=Uc(UC_ARCH_ARM,UC_MODE_THUMB)
        u.ctl_set_cpu_model(R.UC_CPU_ARM_CORTEX_A15)
        if seed:
            for region in json.loads((seed/'regions.json').read_text()):
                u.mem_map(region['address'],region['bytes'],region['permissions'])
                u.mem_write(region['address'],(seed/region['file']).read_bytes())
        else:
            data=(FW/model/'components/cpapp-b.bin').read_bytes()
            self.map(BASE,len(data));u.mem_write(BASE,data)
            self.map(0x1300000,0x1700000)
        for at,size in ((STACK,0x10000),(STOP,4096),(OBJECT,0x30000)):self.map(at,size)
        self.stops={STOP};self.trace=[];self.writes=[]
        def code(cpu,at,size,_):
            if at in self.watch:self.trace.append(dict(PC=hex(at),R0=hex(cpu.reg_read(R.UC_ARM_REG_R0)),R1=hex(cpu.reg_read(R.UC_ARM_REG_R1))))
            if at in self.stops:cpu.emu_stop()
        def write(cpu,kind,at,size,value,_):
            if FRAME<=at<FRAME+0x6800:self.writes.append(dict(PC=hex(cpu.reg_read(R.UC_ARM_REG_PC)),at=hex(at),bytes=size,value=value))
        self.watch=set();u.hook_add(UC_HOOK_CODE,code);u.hook_add(UC_HOOK_MEM_WRITE,write)
        u.cpr_write(15,0,1,0,2,0,False,0xf00000);u.reg_write(R.UC_ARM_REG_FPEXC,0x40000000)
    def map(self,at,size):
        cursor=at&~4095;end=(at+size+4095)&~4095
        for lo,hi,_ in sorted(self.u.mem_regions()):
            if hi<cursor:continue
            if lo>=end:break
            if cursor<lo:self.u.mem_map(cursor,lo-cursor)
            cursor=max(cursor,hi+1)
        if cursor<end:self.u.mem_map(cursor,end-cursor)
    def put(self,at,*v):self.u.mem_write(at,struct.pack('<'+'I'*len(v),*v))
    def word(self,at):return int.from_bytes(self.u.mem_read(at,4),'little')
    def call(self,at,args=(),end=STOP,extra=()):
        u=self.u
        for i,v in enumerate(args):u.reg_write(getattr(R,'UC_ARM_REG_R'+str(i)),v)
        for r,v in extra:u.reg_write(r,v)
        u.reg_write(R.UC_ARM_REG_SP,STACK+0x8000);u.reg_write(R.UC_ARM_REG_LR,STOP|1)
        self.stops={end};u.emu_start(at|1,0xffffffff,count=200000)
        assert u.reg_read(R.UC_ARM_REG_PC)==end,('stopped',hex(u.reg_read(R.UC_ARM_REG_PC)))
        return u.reg_read(R.UC_ARM_REG_R0)

def verify(out):
    out.mkdir(exist_ok=False);report=dict(passed=False,scope='ORIGINAL_IMAGER_TO_FRAME_FLAG_PROVENANCE',camera_IO=False,models=[])
    current=None
    try:
        for a1 in (True,False):
            seed=None if a1 else TASK/'native-parameter-source-01/producer-watch-03/parameter-replay-seed'
            m=current=Original('a1ii-4.00' if a1 else 'a7c2-2.01',seed)
            if a1:
                m.watch={0xa0d5cc,0xa0f442,0xa109b4,0xa0fc38,0xa0f0ae,0x501b2c,0xbcc76c,0xb9f672,0xb9f67e}
                assert m.call(0xa0d5cc,(OBJECT,))==OBJECT
                # Service selection/backing only. Sensor implementation,
                # vtable, modes and lookup result all remain original.
                m.put(0x1790350,OBJECT)
                interface,object_at,catalog_off=0x1790350,OBJECT,0x6cc
                m.call(0x501b2c,end=0x501b88,extra=((R.UC_ARM_REG_R4,0x1938404),))
                m.call(0xbcc76c,(OBJECT+0x1000,))
                source=OBJECT+0x1000;flag_offset=0xa51
                m.call(0xb9f672,end=0xb9f682,extra=((R.UC_ARM_REG_R11,source-0xe98),(R.UC_ARM_REG_R9,FRAME+0x220)))
            else:
                interface,object_at,catalog_off=0x18aeb8c,m.word(0x18aeb8c),0x684
                m.watch={0xb36e5a,0x989e8a,0x98d284,0x98df72,0xb0ba0a,0xb0ba16}
                source=0x1731658;flag_offset=0xa0d
                m.call(0xb36e5a,(source,))
                m.call(0xb0ba0a,end=0xb0ba1a,extra=((R.UC_ARM_REG_R11,source-0x9f0),(R.UC_ARM_REG_R9,FRAME+0x208)))
            vtable=m.word(object_at);typeinfo=m.word(vtable-4);name=m.word(typeinfo+4)
            rtti=bytes(m.u.mem_read(name,100)).split(b'\0')[0].decode('ascii')
            catalog=m.word(object_at+catalog_off);count=m.word(catalog+4);array=m.word(catalog+8)
            ids=struct.unpack('<'+'I'*count,m.u.mem_read(array,count*4))
            flag=bytes(m.u.mem_read(source,2));copied=bytes(m.u.mem_read(FRAME+flag_offset,2))
            assert copied==flag
            assert flag[0]==int(0xa001 in ids or 0xa201 in ids)
            assert count==(44 if a1 else 30) and flag[0]==int(a1)
            row=dict(model=m.model,RTTI=rtti,object=hex(object_at),catalog=hex(catalog),
                mode_table=hex(array),mode_count=count,mode_ids=[hex(v)for v in ids],
                original_producer_flag_pair=flag.hex(),Frame_copy_pair=copied.hex(),Frame_offset=hex(flag_offset),
                source=hex(source),trace=m.trace,Frame_writes=m.writes,
                sensor_modes_or_Frame_flag_modified=False)
            report['models'].append(row)
        report.update(passed=True,C2_native_prequeue_admission_not_proven=True,
            C2_missing_A001_A201_is_original_sensor_catalog_difference=True,
            A1_object_backing_and_interface_binding_are_fixture=True,
            C2_original_initialized_seed_used_without_advancing_incomplete_Frame=True,
            interpretation='The first byte is capability presence, not a user setting or invented ready bit. Mode meanings beyond original lookup remain unbound.',
            sensor_pixels_ISP_writer_or_hardware=False)
    except Exception:
        report.update(error=traceback.format_exc(),PC=hex(current.u.reg_read(R.UC_ARM_REG_PC)) if current else None);raise
    finally:(out/'report.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    return report

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    r=verify(a.output);print(json.dumps({k:v for k,v in r.items()if k!='models'},indent=2))
