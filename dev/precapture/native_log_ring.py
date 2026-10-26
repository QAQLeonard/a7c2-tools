"""Decode bounded native ULOG/SUBS/RBUF areas from provided AP snapshots.

Offsets follow original ulogio_lbm_init/record instructions. This is an offline
parser,not a collector or a synchronization protocol. Malformed/torn areas
refuse;matching two areas never implies an end-of-capture or durable-save fence.
"""
import argparse,json,struct
from pathlib import Path
from identity_log_records import scan

def areas(raw):
    if len(raw)<60 or raw[:4]!=b'ULOG':raise ValueError('Native ULOG header required')
    count=struct.unpack_from('<I',raw,12)[0];size=struct.unpack_from('<I',raw,56)[0]
    if not 0<count<=4096 or not 0<size<=len(raw)-60:raise ValueError('Native ULOG extent/count')
    rows=[];at=60;ids=set();limit=60+size
    for _ in range(count):
        if at+20>limit or raw[at:at+4]!=b'SUBS':raise ValueError('Native subsystem header')
        sid,extent=struct.unpack_from('<2I',raw,at+4)
        groups,special=struct.unpack_from('<2h',raw,at+14)
        if sid in ids or extent<20 or at+extent>limit or not 0<=special<=groups<=4096 or 20+8*groups>extent:
            raise ValueError('Native subsystem bounds')
        ids.add(sid);spans=[]
        for group in range(groups):
            length,offset=struct.unpack_from('<2I',raw,at+20+8*group)
            if length<49 or not at+20+8*groups<=offset<offset+length<=at+extent:
                raise ValueError('Native ring bounds')
            if any(offset<hi and lo<offset+length for lo,hi in spans):raise ValueError('Overlapping native rings')
            spans.append((offset,offset+length))
            if raw[offset:offset+4]!=b'RBUF':raise ValueError('Native ring magic')
            base,capacity,free,oldest,tail,cursor,records=struct.unpack_from('<7I',raw,offset+4)
            if base!=offset+48 or capacity!=length-48:
                raise ValueError('Native ring geometry')
            rows.append(dict(subsystem=sid,group=group,offset=offset,span=length,
                base=base,capacity=capacity,free=free,oldest=oldest,tail=tail,
                cursor=cursor,records=records,subsystem_offset=at,
                special_tail_area=group>=groups-special))
        at+=extent
    return rows


def read_area(raw,subsystem,group):
    hits=[row for row in areas(raw) if (row['subsystem'],row['group'])==(subsystem,group)]
    if len(hits)!=1:raise ValueError('Exactly one selected native log area required')
    area=hits[0];base=area['base'];capacity=area['capacity']
    if area['free']>=capacity or area['records']>capacity//16:raise ValueError('Native selected ring counters')
    if not all(base<=area[p]<base+capacity for p in ('oldest','tail','cursor')):
        raise ValueError('Native selected ring cursor')
    if (area['tail']-area['oldest'])%capacity!=capacity-1-area['free']:
        raise ValueError('Torn native selected ring counters')
    def take(at,n):
        if not 0<=n<capacity:raise ValueError('Native record exceeds area capacity')
        relative=(at-base)%capacity;first=min(n,capacity-relative)
        return raw[base+relative:base+relative+first]+raw[base:base+n-first]
    at=area['oldest'];used=0;observed=[];pcid=[]
    available=capacity-1-area['free']
    for _ in range(area['records']):
        h=take(at,16);length,kind,g,tick=struct.unpack('<IHHQ',h)
        if kind!=subsystem or g!=group or length+16>available-used or length+16>=capacity:
            raise ValueError('Invalid/truncated native record chain')
        data=take(at+16,length);combined=h+data
        found=scan(combined)['records']
        for row in found:
            row=dict(row);row['ring_offset']=at;pcid.append(row)
        observed.append(dict(offset=at,bytes=16+length,log_tick=tick,payload_hex=data.hex()))
        used+=16+length;at=base+(at-base+16+length)%capacity
    if used!=available or at!=area['tail']:raise ValueError('Native ring record count/tail disagree')
    return dict(schema='NATIVE_SELECTED_LOG_RING_OBSERVATIONS/1',area=area,records=observed,
                PCID_records=pcid,snapshot_coherence_or_terminal_state_proven=False)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--input',type=Path,required=True);p.add_argument('--subsystem',type=lambda x:int(x,0),default=3)
    p.add_argument('--group',type=lambda x:int(x,0),default=2);p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();d=read_area(a.input.read_bytes(),a.subsystem,a.group)
    with a.output.open('x',encoding='utf-8') as f:json.dump(d,f,indent=2)
    print(len(d['records']),'bounded records from selected native ring;no coherence or RAW claim')


if __name__=='__main__':main()
