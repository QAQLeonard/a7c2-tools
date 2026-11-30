"""Original CP -> Liro -> AP RawInfo identity field transfers,offline only.

Each service-separated slice has explicit inputs. Transport between the CP and
Liro models is a declared byte-copy fixture,not a completed IPC. Actual original
pure copies/formatters execute;allocator,mutex,delegate and pixel processing
remain boundaries. This cannot establish runtime uniqueness or pixel ownership.
"""
import argparse,json,struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UcError,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_WRITE
from unicorn import arm64_const as X,arm_const as A
from support.capture_native import NativeCapture,BASE

LIRO=0xffffffc001000000
LIBC=0x18000000
RAM,STACK,STOP=0x60000000,0x70000000,0x71000000
INPUT,CONTEXT,WIRE,PAYLOAD,WORK,MPR=tuple(RAM+i*0x2000 for i in range(6))
CP_FRAME,CP_INPUT=0x30001000,0x30009000


def load_elf(u,path,base=0):
    with path.open('rb') as f:
        e=ELFFile(f)
        for s in e.iter_segments():
            if s['p_type']!='PT_LOAD':continue
            lo=(base+s['p_vaddr'])&~4095;hi=(base+s['p_vaddr']+s['p_memsz']+4095)&~4095
            u.mem_map(lo,hi-lo);u.mem_write(base+s['p_vaddr'],s.data())
        return {s.name:dict(s.entry) for s in e.get_section_by_name('.dynsym').iter_symbols()}


def audit(cp_path,liro_path,ap_path,libc_path,*,native_descriptor_copy=False,native_raw_key=False,samples=None):
    if native_raw_key:native_descriptor_copy=True
    cp,liro,ap=(p.read_bytes() for p in (cp_path,liro_path,ap_path))
    assert struct.unpack_from('<Q',liro)[0]==LIRO+0x58 and liro[8:12]==b'ORIL'
    n=NativeCapture(cp);c=n.u
    descriptor_reads=set()
    if native_descriptor_copy:
        from unicorn import UC_HOOK_MEM_READ
        c.mem_map(0x1ac5000,4096)
        def cp_read(cpu,kind,at,size,value,_):
            if CP_FRAME<=at<CP_FRAME+0x6800:
                descriptor_reads.update(range(at,at+size))
        c.hook_add(UC_HOOK_MEM_READ,cp_read)
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    load_elf(u,ap_path);symbols=load_elf(u,libc_path,LIBC)
    memcpy=symbols['memcpy'];assert memcpy['st_info']['type']=='STT_FUNC'
    # Normal ELF binding of the AP's memcpy GOT slot to the original target
    # libc function. No replacement implementation or success return is used.
    with ap_path.open('rb') as f:
        e=ELFFile(f);ss=e.get_section_by_name('.dynsym')
        matches=[r for r in e.get_section_by_name('.rela.plt').iter_relocations()
                 if ss.get_symbol(r['r_info_sym']).name=='memcpy']
        assert len(matches)==1
        u.mem_write(matches[0]['r_offset'],struct.pack('<Q',LIBC+memcpy['st_value']))
    u.mem_map(LIRO,(len(liro)+4095)&~4095);u.mem_write(LIRO,liro)
    for at,size in ((RAM,0x10000),(STACK,0x10000),(STOP,4096)):u.mem_map(at,size)
    stops=set();seen=[];executed=set();native_writes=[]
    service_boundaries={LIRO+off for off in (0x20b32c,0x20b5a4,0x1ffae4,0x2f028,0x2ef9c,0x2f03c)}
    def code(cpu,at,size,_):
        executed.add(at)
        if at in stops or at in service_boundaries:seen.append(at);cpu.emu_stop()
    def write(cpu,kind,at,size,value,_):
        if LIRO<=at<LIRO+len(liro):native_writes.append(at)
    u.hook_add(UC_HOOK_CODE,code);u.hook_add(UC_HOOK_MEM_WRITE,write)
    def put(at,v):u.mem_write(at,struct.pack('<I',v))
    def ptr(at,v):u.mem_write(at,struct.pack('<Q',v))
    def word(at):return struct.unpack('<I',u.mem_read(at,4))[0]
    def run(at,end,regs=(),budget=50000):
        nonlocal stops
        stops={end};seen.clear()
        for r,v in regs:u.reg_write(r,v)
        try:u.emu_start(at,0xffffffffffffffff,count=budget)
        except UcError as error:
            raise RuntimeError('Original slice failed at '+hex(u.reg_read(X.UC_ARM64_REG_PC))+
                ' entry='+hex(at)+' args='+repr([hex(u.reg_read(getattr(X,f'UC_ARM64_REG_X{i}'))) for i in range(4)])) from error
        assert seen==[end] and u.reg_read(X.UC_ARM64_REG_PC)==end
    def call_liro(off,args,end=STOP):
        regs=[(getattr(X,f'UC_ARM64_REG_X{i}'),v) for i,v in enumerate(args)]
        run(LIRO+off,end,(*regs,(X.UC_ARM64_REG_SP,STACK+0x8000),(X.UC_ARM64_REG_LR,STOP)))
    cases=[];collision_packets=[]
    profiles=(((2,0),0x12345678,100,0xce2a),((1,2),0x87654321,100,0xce2a),
              ((2,2),0xfedcba98,100,0xce2a),((2,0),0x11112222,101,0xcf10),
              ((2,0),0x11112222,102,0xcf11))
    if native_raw_key:profiles+=(((2,0),0x22223333,103,0x8400),)
    if samples is not None:
        profiles=tuple(((2,0),struct.unpack_from('<I',s,0x5bec)[0],struct.unpack_from('<I',s,0x208)[0],
            struct.unpack_from('<I',s,0x5adc)[0])for s in samples)
    for sample_index,(formats,identity,frame_count,handle) in enumerate(profiles):
        raw_slots=tuple(i for i,v in enumerate(formats) if v==2)
        u.mem_write(RAM,bytes(0x10000));u.mem_write(STACK,bytes(0x10000))
        frame=bytearray(0x6800)if samples is None else bytearray(samples[sample_index])
        subindex=7 if samples is None else struct.unpack_from('<I',frame,0x20c)[0]
        for off,v in ((0x208,frame_count),(0x20c,subindex),(0x5bec,identity),(0x5adc,handle)):
            struct.pack_into('<I',frame,off,v)
        if native_raw_key and samples is None:
            struct.pack_into('<2H',frame,0x21c,6000,4000)
            struct.pack_into('<I',frame,0x5ec0,0x200)
            struct.pack_into('<I',frame,0x5ec4,0x1800)
        c.mem_write(CP_FRAME,bytes(frame));c.mem_write(CP_INPUT,bytes(0x448))
        # Separate original post-allocation slices. Full Frame data,including
        # the RAW handle field,remains byte-identical throughout both copies.
        regs=((A.UC_ARM_REG_R4,CP_FRAME),(A.UC_ARM_REG_R6,CP_INPUT))
        n.run(0x38f9ac,(0x38f9bc,),regs)
        n.run(0x38fa4c,(0x38fa62,),regs)
        if native_descriptor_copy:
            metadata=bytearray(0x23c)
            for off in range(0,len(metadata),4):struct.pack_into('<I',metadata,off,0x500001e8+off)
            c.mem_write(CP_FRAME+0x5c58,bytes(metadata))
            if native_raw_key:
                descriptor_reads.clear()
                got=n.run(0x39e9a6,(0x39e9e2,),(
                    (A.UC_ARM_REG_R8,CP_FRAME),(A.UC_ARM_REG_R4,CP_FRAME+0x5c58),
                    (A.UC_ARM_REG_SP,0x40008000)),instruction_budget=50000)
                assert got['address']==BASE+0x39e9e2
                metadata=bytearray(c.mem_read(CP_FRAME+0x5c58,0x23c))
                width,height=struct.unpack_from('<2H',frame,0x21c)
                assert struct.unpack_from('<4I',metadata,0xb4)==(handle,
                    struct.unpack_from('<I',frame,0x5ec0)[0],width*height,
                    struct.unpack_from('<I',frame,0x5ec4)[0])
                assert CP_FRAME+0x5adc in descriptor_reads
            descriptor_reads.clear()
            got=n.run(0x38fa88,(0x38facc,),(
                *regs,(A.UC_ARM_REG_R9,CP_FRAME+0x5c58),
                (A.UC_ARM_REG_SP,0x40008000)),instruction_budget=50000)
            assert got['address']==BASE+0x38facc
            assert bytes(c.mem_read(CP_INPUT+0x1e8,0x23c))==metadata
            assert not any(CP_FRAME+0x5adc<=at<CP_FRAME+0x5ae0 for at in descriptor_reads)
            # These are explicit already-produced processing metadata inputs.
            # Original ARM memcpy and the CP message stores execute;the
            # upstream pixel-processing producer is NOT made successful.
            frame[0x5c58:0x5c58+0x23c]=metadata
        transferred=bytes(c.mem_read(CP_INPUT,0x448))
        assert struct.unpack_from('<2I',transferred,0x18)==(frame_count,subindex)
        assert struct.unpack_from('<I',transferred,0x1c8)[0]==identity
        assert bytes(c.mem_read(CP_FRAME,0x6800))==frame
        # Explicit transport fixture. Do not invent a successful CP send or
        # native Liro request receive to connect these two address spaces.
        u.mem_write(INPUT,transferred)
        for slot in range(2):
            put(INPUT+0x1b0+12*slot,formats[slot])
        # The RAW descriptor metadata is synthetic. No pointer in it is ever
        # interpreted as a physical pixel address or dereferenced as pixels.
        if not native_descriptor_copy:
            for at in range(0x1e8,0x42c,4):put(INPUT+at,0x50000000+at)
        # Native context ID constructor's pure leaves,then its own field copy.
        call_liro(0x1f2294,(CONTEXT+0x80,INPUT))
        call_liro(0x1f22c8,(CONTEXT+0x98,INPUT+0x18))
        run(LIRO+0x1f3438,LIRO+0x1f3440,((X.UC_ARM64_REG_X19,CONTEXT),(X.UC_ARM64_REG_X20,INPUT)))
        assert word(CONTEXT+0x98)==frame_count and word(CONTEXT+0x9c)==subindex and word(CONTEXT+0x7bc)==identity
        # Whole original metadata formatter;its actual memcpy/memmove leaves
        # and branch tables run. No allocator/logger/driver API can succeed.
        call_liro(0x1f3844,(CONTEXT+0x440,INPUT))
        assert word(CONTEXT+0x440)==identity
        assert tuple(word(CONTEXT+0x4e4+0x160*i) for i in range(2))==formats
        # Whole notification entry reaches its first real initialization call.
        # Later construction begins AFTER native alloc/set-source boundaries
        # with an explicit already-owned message buffer;not a fabricated return.
        ptr(WORK,CONTEXT)
        run(LIRO+0x203510,LIRO+0x1ffae4,((X.UC_ARM64_REG_X0,WORK),
            (X.UC_ARM64_REG_SP,STACK+0x8000),(X.UC_ARM64_REG_LR,STOP)))
        ptr(STACK+0x8000+8,WIRE);u.reg_write(X.UC_ARM64_REG_SP,STACK+0x8000)
        # Continue only until the first ORIGINAL log function,not through it.
        run(LIRO+0x20359c,LIRO+0x20b5a4)
        assert u.mem_read(WIRE,1)==b'\4' and int.from_bytes(u.mem_read(WIRE+2,2),'little')==0x1006
        assert word(WIRE+12)==identity and word(WIRE+16)==subindex
        assert bytes(u.mem_read(WIRE+20,0x364))==bytes(u.mem_read(CONTEXT+0x440,0x364))
        # Execute the original pre-allocation prefix to its real allocator
        # boundary. The independent continuation uses a declared owned buffer.
        run(0x3533200,0x2dafe04,((X.UC_ARM64_REG_X19,WIRE),
            (X.UC_ARM64_REG_X26,STACK+0xb0),(X.UC_ARM64_REG_X29,STACK),
            (X.UC_ARM64_REG_SP,STACK+0x8000)))
        assert u.reg_read(X.UC_ARM64_REG_X0)==0x68c
        # Explicit AP post-allocation slice. Its ORIGINAL libc memcpy executes.
        run(0x3533214,0x3513fe0,((X.UC_ARM64_REG_X0,PAYLOAD),(X.UC_ARM64_REG_X19,WIRE),
            (X.UC_ARM64_REG_X26,STACK+0xb0),(X.UC_ARM64_REG_X29,STACK),
            (X.UC_ARM64_REG_SP,STACK+0x8000)))
        assert word(PAYLOAD+0x688)==identity
        ptrs=[]
        for slot in range(2):
            assert word(PAYLOAD+0x2fc*slot)=={0:3,1:0,2:2,4:1}[formats[slot]]
            if slot in raw_slots:
                raw_at=PAYLOAD+(0xcc if slot==0 else 0x3c8)
                assert bytes(u.mem_read(raw_at,0x150))==bytes(u.mem_read(WIRE+0xb8+0x160*slot+0x10,0x150))
                if native_raw_key:
                    assert word(raw_at+0x120)==handle, (hex(handle),[(hex(off),hex(word(raw_at+off)))
                        for off in (0,0x90,0xa0,0x110,0x120,0x130)])
                ptrs.append(raw_at)
        # Original still_info_proc's native typed-pointer selection. Its
        # allocation/log/property services earlier in the method remain omitted.
        run(0x34acdbc,0x34ace84,((X.UC_ARM64_REG_X20,WORK),(X.UC_ARM64_REG_X22,PAYLOAD),
            (X.UC_ARM64_REG_X24,STACK+0x100),(X.UC_ARM64_REG_X29,STACK)))
        selected=tuple(struct.unpack('<Q',u.mem_read(WORK+off,8))[0] for off in (8,0x20))
        assert [v for v in selected if v]==ptrs
        # The native RecordStill wrapper copies exactly these pointers into
        # mpr::recordStillInParam+18/+20,before any MPR operation executes.
        run(0x357ca60,0x303c694,((X.UC_ARM64_REG_X19,WORK),(X.UC_ARM64_REG_X29,STACK),
            (X.UC_ARM64_REG_X22,MPR)))
        native_param=STACK+0xb8
        actual=tuple(struct.unpack('<Q',u.mem_read(native_param+off,8))[0] for off in (0x18,0x20))
        assert actual==selected
        if identity==0x11112222:collision_packets.append(bytes(u.mem_read(PAYLOAD,0x68c)))
        cases.append(dict(RAW_slots=list(raw_slots),format_inputs=list(formats),frame_identity=identity,
            CP_full_RAW_handle_input=handle,CP_frame_count_input=frame_count,CP_frame_subindex_input=subindex,
            CP_to_Liro_transport='explicit copied input fixture;no native send/receive',
            native_identity_field_transfer_matches=True,original_RAW_metadata_bytes_preserved=True,
            AP_RawInfo_pointers_reach_RecordStill_input=True,
            AP_RAW_area_keys=[[word(p+offset) for offset in (0,0x90,0x110,0x130,0xa0,0x120)] for p in ptrs],
            raw_addresses=[hex(p) for p in ptrs]))
        if native_raw_key:
            cases[-1].update(AP_RAW_key_offset=0x120,AP_RAW_keys=[word(p+0x120) for p in ptrs])
        if samples is not None:
            cases[-1].update(raw_info_hex=[bytes(u.mem_read(p,0x150)).hex()for p in ptrs],
                actual_RecordStill_request_hex=bytes(u.mem_read(native_param,0x150)).hex())
    if samples is None:
        assert len(collision_packets)==2
        assert (collision_packets[0]==collision_packets[1])==(not native_raw_key)
    # The earlier RAW-in-second-slot-only fixture is retained as a refusal.
    # Original metadata logic reaches its assert/logger;do not force it past.
    if samples is None:
        put(INPUT+0x1b0,0);put(INPUT+0x1bc,2)
        call_liro(0x1f3844,(CONTEXT+0x440,INPUT),LIRO+0x20b32c)
    assert not native_writes,'Original Liro image must remain unchanged'
    assert LIBC+memcpy['st_value'] in executed
    result=dict(schema='OFFLINE_ORIGINAL_CP_LIRO_AP_RAW_IDENTITY/1',camera_IO=False,cases=cases,
        sources={str(p):p.stat().st_size for p in (cp_path,liro_path,ap_path,libc_path)},
        original_pixel_processing_or_transport_executed=False,
        runtime_identity_uniqueness_or_owned_RAW_lifetime_proven=False,
        native_AP_delegate_or_MPR_writer_executed=False,
        missing_primary_format_reaches_original_assert=samples is None,
        adversarial_metadata_collision_observed=not native_raw_key,collision_is_a_fixture_not_physical_observation=True,
        need_runtime_witness='CP Frame+208 and Liro context+98 in addition to transmitted5bec/20c',
        original_libc_memcpy_executed=True,original_Liro_formatter_executed=True,
        physical_full_RAW_to_RawInfo_verified=False)
    if native_descriptor_copy:
        result.update(native_CP_descriptor_copy_executed=True,
            descriptor_source_frame_offset=0x5c58,descriptor_bytes=0x23c,
            raw_handle_not_read_by_this_copy=True,
            descriptor_processing_producer_executed=False,
            runtime_unique_backing_or_pixel_lease_still_required=True)
    if native_raw_key:
        result.update(native_RAW_handle_writer_executed=True,
            raw_handle_to_AP_AreaInfo120_key_matches=True,
            same_ordinary_metadata_different_handles_distinguished=True,
            native_pixel_processing_producer_executed=False,
            need_runtime_witness='Actual retained ownership/epoch of RawInfo120 key;native5-bit generation alone is insufficient',
            raw_key_source='Frame5adc -> native39e9a6/a05410 -> Frame5c58+b4 -> AP RawInfo+120')
    return result


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('cp','liro','ap','libc','output'):p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--native-descriptor-copy',action='store_true')
    p.add_argument('--native-raw-key',action='store_true')
    a=p.parse_args();d=audit(a.cp,a.liro,a.ap,a.libc,native_descriptor_copy=a.native_descriptor_copy,
                           native_raw_key=a.native_raw_key)
    with a.output.open('x',encoding='utf-8') as f:json.dump(d,f,indent=2)
    print(len(d['cases']),'original CP/Liro/AP RAW identity compositions;no camera or pixel processing')


if __name__=='__main__':main()
