"""Original allocator with simultaneous RAW leases, on explicit emulated RAM.

The allocation flags and DMM configuration are declared inputs. No pixels,
sensor, DMA, hardware cache or current-body capacity are inferred from this.
Held emulator resources are intentionally retained when the isolated run ends.
"""
import argparse,json,struct
from pathlib import Path
from unicorn import arm_const as R
from unicorn import UC_HOOK_MEM_WRITE
from support.backing_config import audit,ARENA
from support.capture_native import BASE,OWNER,STACK,STOP

def probe(native,first_handle,*,limit,pin):
    u=native.u
    get=lambda address:struct.unpack('<I',u.mem_read(address,4))[0]
    rows=[];attempts=[];boundary=None;queries=[];query_active=False
    def query_write(cpu,kind,address,size,value,unused):
        if query_active and not (STACK<=address<address+size<=STACK+0x10000 or
                                OWNER+0x600<=address<address+size<=OWNER+0x602):
            raise AssertionError('Native max-allocation query writes outside its result/stack')
    u.hook_add(UC_HOOK_MEM_WRITE,query_write)
    def max_alloc():
        nonlocal query_active
        result=OWNER+0x600;u.mem_write(result,b'\xa5\xa5');before=get(0x22b4730)
        query_active=True
        try:native.call(0xb1728e,(0x5056e,0,result))
        finally:query_active=False
        status=u.reg_read(R.UC_ARM_REG_R0);assert get(0x22b4730)==before
        queries.append(dict(live_resources=len(rows),status=hex(status),
            value=struct.unpack('<H',u.mem_read(result,2))[0],metadata_slots=before,
            allocator_state_unchanged=True))
    def descriptor(handle):
        out,number=OWNER+0x400,OWNER+0x500
        native.call(0xb16a52,(handle,1,out,number))
        status=u.reg_read(R.UC_ARM_REG_R0)
        if status:raise ValueError('Original RAW descriptor lookup refused: '+hex(status))
        low,high,size=struct.unpack('<3I',u.mem_read(out,12))
        if not pin:
            native.call(0xb16b4c,(handle,))
            assert not u.reg_read(R.UC_ARM_REG_R0)
        node=ARENA+64*(handle&1023)
        owners,pins=bytes(u.mem_read(node+8,2))
        assert owners==1 and pins==int(pin)
        return dict(handle=handle,address=(high<<32)|low,bytes=size,
            owners=owners,pins=pins,sequence=get(node+4),kind=get(node))
    rows.append(descriptor(first_handle))
    max_alloc()
    for index in range(1,limit):
        out=OWNER+0x100;u.mem_write(out,struct.pack('<I',0xffffffff))
        got=native.run(0xb1645a,(0xb1474c,0xb155f4,0xb1746c),
            [(R.UC_ARM_REG_R0,0x5056e),(R.UC_ARM_REG_R1,0x31),
             (R.UC_ARM_REG_R2,out),(R.UC_ARM_REG_SP,STACK+0x8000),
             (R.UC_ARM_REG_LR,STOP|1)],instruction_budget=500000)
        if got['address']==BASE+0xb1474c:
            got=native.run(0xb1474c,(0xb155f4,0xb1746c),instruction_budget=500000)
        status=u.reg_read(R.UC_ARM_REG_R0)
        item=dict(index=index,stop=hex(got['address']),status=hex(status),output_handle=get(out))
        attempts.append(item)
        if got['address']!=STOP:
            boundary=item;break
        if status:break
        handle=get(out);assert handle!=0xffffffff and all(r['handle']!=handle for r in rows)
        rows.append(descriptor(handle))
        max_alloc()
    max_alloc()
    overlaps=[]
    for i,a in enumerate(rows):
        for j,b in enumerate(rows[:i]):
            if a['address']<b['address']+b['bytes'] and b['address']<a['address']+a['bytes']:
                overlaps.append(dict(rows=[j,i],bytes=min(a['address']+a['bytes'],b['address']+b['bytes'])-max(a['address'],b['address'])))
    return dict(schema='OFFLINE_ORIGINAL_CONCURRENT_RAW_ALLOCATIONS/1',camera_IO=False,
        pixel_access=False,sensor_or_DMA_executed=False,hardware_cache_tested=False,
        allocation_flags_fixture='0x31',RAW_kind='0x5056e',pin_each=pin,
        requested=limit,simultaneous_live_resources=len(rows),resources=rows,
        total_requested_bytes=sum(r['bytes'] for r in rows),overlaps=overlaps,
        allocation_attempts=attempts,unexecuted_boundary=boundary,
        original_max_alloc_queries=queries,
        handles_intentionally_held_until_emulator_exit=True,
        physical_capacity_or_fault_root_cause_proven=False)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('cp','current-cp','config','output'):p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--limit',type=int,default=8);p.add_argument('--pin',action='store_true')
    a=p.parse_args()
    if not 2<=a.limit<=32:raise ValueError('Bounded concurrent allocation count required')
    cp=a.cp.read_bytes();current=a.current_cp.read_bytes()
    result=audit(cp,a.config.read_bytes(),allocation_probe=lambda n,h:probe(n,h,limit=a.limit,pin=a.pin))
    for row in result['source_spans']:
        start,size=row['offset'],row['bytes']
        if current[start:start+size]!=cp[start:start+size]:raise ValueError('Current allocator source differs')
    result['current_allocator_spans_match']=True
    with a.output.open('x') as f:json.dump(result,f,indent=2)
    print(json.dumps({k:result[k] for k in ('pin_each','simultaneous_live_resources','total_requested_bytes','overlaps','unexecuted_boundary')}))
if __name__=='__main__':main()
