"""Explicit synthetic CP task/lock/resource model for compiled RAW adapters.

Original instructions execute; this never opens USB or substitutes successful
firmware-service returns. Keep the old verifier import as a replay export.
"""
import struct
from elftools.elf.elffile import ELFFile
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_WRITE
from unicorn import arm_const as R
from .elf import image_loader
from .memory import MEM,STACK,STOP
from .reference import CP_LOAD_BASE as BASE

LEASE,CONTEXT,LOCK,NODE=MEM+0x100,0x33000000,0x33001000,0x22b4f40
POOL,CPU_TABLE,LOCK_TABLE=0x22a4760,0x1b30708,0x1b29194
NAMES=('precapture_raw_hold','precapture_raw_drop')
STOPS=(0xb14ed6,0xb1746c,0x4fdd70,0x4e64fc,0x4e655c)
SPANS=((0x4e9f24,0x9c),(0x4e66f0,0xdc),(0x4e68a8,0xe0),
    (0xb16778,0x8a),(0xb16a52,0x184),(0xb16bd6,0x13a))


class Fixture:
    def __init__(self,elf,cp,*,memory_guard=True,component_names=NAMES,
                 extra_regions=(),image_state=(),extra_spans=(),extra_entries=(),extra_stops=(),component_overlay=False,component_arch='thumb',component_bias=0,guard_only_violations=False):
        self.u,self.symbols=image_loader(elf,component_arch,component_names,cpu_model=R.UC_CPU_ARM_CORTEX_A9,bias=component_bias)
        with elf.open('rb') as stream:
            component=ELFFile(stream)
            component_readonly=tuple((component_bias+s['sh_addr'],s['sh_size']) for s in component.iter_sections()
                if s['sh_flags']&2 and not s['sh_flags']&1 and s['sh_size'])
        u=self.u
        cp_end=BASE+((len(cp)+4095)&~4095)
        if component_overlay:
            with elf.open('rb') as stream:
                image=ELFFile(stream)
                for section in image.iter_sections():
                    start,size=section['sh_addr'],section['sh_size']
                    if section['sh_flags']&2 and size and BASE<=start<start+size<=BASE+len(cp):
                        if section['sh_type']=='SHT_NOBITS' or cp[start-BASE:start-BASE+size]!=section.data():
                            raise ValueError('Component overlay differs from its declared ELF bytes')
            cursor=BASE
            for lo,hi,_ in sorted(u.mem_regions()):
                if hi<BASE or lo>=cp_end:continue
                if cursor<lo:u.mem_map(cursor,lo-cursor)
                cursor=max(cursor,hi+1)
            if cursor<cp_end:u.mem_map(cursor,cp_end-cursor)
        else:u.mem_map(BASE,cp_end-BASE)
        u.mem_write(BASE,cp)
        self.regions=((CONTEXT,0x5000),(POOL&~4095,0x12000),
            (CPU_TABLE&~4095,4096),(LOCK_TABLE&~4095,4096),(0x1a8c000,4096),*extra_regions)
        for at,size in self.regions:u.mem_map(at,size)
        self.seen=[];self.calls=[];self.pixel_reads=[];self.code_spans=set()
        self.stack_top=STACK+0x3000
        self.component_stops=set()
        native_entries=(0x4e9f24,0x4e66f0,0x4e68a8,0xb16778,0xb16a52,0xb16b4c,0xb16bd6,*extra_entries)
        def code(cpu,at,size,user):
            if at in {STOP,*(BASE+n for n in (*STOPS,*extra_stops)),*self.component_stops}:
                self.seen.append(at);cpu.emu_stop();return
            if BASE<=at<BASE+len(cp):
                self.code_spans.add((at-BASE,size))
                if at-BASE in native_entries:self.calls.append(hex(at-BASE))
                if not any(BASE+a<=at<at+size<=BASE+a+n for a,n in (*SPANS,*extra_spans)):
                    raise AssertionError('Outside qualified original RAW routines: '+hex(at))
        def access(cpu,kind,at,size,value,user):
            if BASE<=at<at+size<=BASE+len(cp):
                assert kind!=UC_MEM_WRITE or any(a<=at<at+size<=a+n for a,n in image_state),'Original image write'
                self.code_spans.add((at-BASE,size))
            elif any(a<=at<at+size<=a+n for a,n in component_readonly):
                assert kind!=UC_MEM_WRITE,'Compiled component readonly section write'
            elif any(a<=at<at+size<=a+n for a,n in (*self.regions,(MEM,4096),(STACK,0x4000))):
                pass
            elif at==0x1b30d30 and size==4:
                assert kind!=UC_MEM_WRITE
            else:
                self.pixel_reads.append((at,size))
                raise AssertionError('Unexpected memory/pixel access: '+hex(at))
        u.hook_add(UC_HOOK_CODE,code)
        if memory_guard and guard_only_violations:
            # A callback on a permitted Thumb conditional read can corrupt
            # Unicorn ITSTATE. The admitted address sets stay identical:
            # install observers on their complements, where access must fail.
            def observe_forbidden(kind,allowed):
                cursor=0
                for start,length in sorted(allowed):
                    end=start+length
                    if end<=cursor:continue
                    if start>cursor:u.hook_add(kind,access,begin=cursor,end=start-1)
                    cursor=max(cursor,end)
                if cursor<1<<32:u.hook_add(kind,access,begin=cursor,end=0xffffffff)
            common=(*self.regions,(MEM,4096),(STACK,0x4000))
            observe_forbidden(UC_HOOK_MEM_READ,((BASE,len(cp)),*component_readonly,*common,(0x1b30d30,4)))
            observe_forbidden(UC_HOOK_MEM_WRITE,(*image_state,*common))
        elif memory_guard:u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access)
        self.reset()

    def put(self,at,value):self.u.mem_write(at,struct.pack('<I',value))
    def get(self,at):return struct.unpack('<I',self.u.mem_read(at,4))[0]
    def byte(self,at,value):self.u.mem_write(at,bytes([value]))
    def half(self,at,value):self.u.mem_write(at,struct.pack('<H',value))
    def reset(self,*,task=136,held=0,occupied=0,owners=1,pins=0,kind=0x50504,
              count=1,generation=1,sequence=77,high=5,offset=0x100000,size=0x1180000):
        u=self.u
        for at,n in self.regions:u.mem_write(at,bytes(n))
        u.mem_write(MEM,bytes(4096))
        self.put(CPU_TABLE,CONTEXT);self.put(0x1b30d30,CONTEXT+0x2000)
        self.put(CONTEXT,CONTEXT+0x2000+(task-1)*88)
        self.put(CONTEXT+0x10,held);self.put(LOCK_TABLE+107*4,LOCK)
        self.put(LOCK,occupied);self.put(LOCK+8,0x55 if occupied else 0)
        self.put(0x1a8c558,POOL)
        self.put(0x1a8c0ac,NODE)
        self.put(POOL,kind);self.put(POOL+4,sequence)
        self.byte(POOL+8,owners);self.byte(POOL+9,pins);self.byte(POOL+11,generation)
        self.half(POOL+12,2 if pins else 1);self.half(POOL+14,count)
        for i in range(min(count,12)):
            node=NODE+i*80;self.put(POOL+16+4*i,node)
            self.put(node+8,offset+i*size);self.put(node+12,high)
            self.put(node+16,0);self.put(node+20,size)
            self.put(node+0x28,POOL);self.put(node+0x2c,sequence)
        u.reg_write(R.UC_ARM_REG_CPSR,0x13)
        self.calls.clear();self.seen.clear();self.pixel_reads.clear()

    def call(self,name,*values,native=False,thumb=True):
        self.seen.clear();self.calls.clear()
        for i,v in enumerate(values):self.u.reg_write(getattr(R,f'UC_ARM_REG_R{i}'),v)
        self.u.reg_write(R.UC_ARM_REG_SP,self.stack_top)
        self.u.reg_write(R.UC_ARM_REG_LR,STOP|1)
        at=(BASE+name)|int(thumb) if native else self.symbols[name]
        self.u.emu_start(at,0xffffffff,count=50000)
        assert len(self.seen)==1,'Exhausted execution is not completion'
        result=self.u.reg_read(R.UC_ARM_REG_R0)&0xffffffff
        return result if result<0x80000000 else result-0x100000000,self.seen[0]

    def state(self):
        return dict(phase=self.get(LEASE),owners=bytes(self.u.mem_read(POOL+8,1))[0],
            pins=bytes(self.u.mem_read(POOL+9,1))[0],
            lock=self.get(LOCK),IRQ=bool(self.u.reg_read(R.UC_ARM_REG_CPSR)&0x80))
