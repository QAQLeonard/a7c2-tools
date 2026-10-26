"""Meaningful wrap/truncation tests for the native binary record decoder."""
import argparse,json,struct
from pathlib import Path
from native_log_ring import read_area


def fixture(*,start=0,line=b'[PCID] F=100 P=305419896 N=7'):
    # Native ULOG60-byte header,SUBS20-byte header and3 area descriptors.
    # Each RBUF has48-byte control data and an intentionally small128-byte
    # ring so both record-header and payload wraps can be exercised.
    descriptor=60;table_end=descriptor+20+3*8;capacity=128;span=48+capacity
    raw=bytearray(table_end+3*span)
    raw[:4]=b'ULOG';struct.pack_into('<I',raw,12,1);struct.pack_into('<I',raw,56,len(raw)-60)
    raw[descriptor:descriptor+4]=b'SUBS';struct.pack_into('<2I',raw,descriptor+4,3,len(raw)-60)
    struct.pack_into('<2h',raw,descriptor+14,3,0)
    for group in range(3):
        at=table_end+group*span;data=at+48
        struct.pack_into('<2I',raw,descriptor+20+group*8,span,at)
        raw[at:at+4]=b'RBUF';struct.pack_into('<7I',raw,at+4,data,capacity,capacity-1,data,data,data,0)
    at=table_end+2*span;data=at+48
    record=struct.pack('<IHHQ',len(line),3,2,1234567)+line
    for i,b in enumerate(record):raw[data+(start+i)%capacity]=b
    struct.pack_into('<7I',raw,at+4,data,capacity,capacity-1-len(record),data+start,
                     data+(start+len(record))%capacity,data+start,1)
    return raw,at


def exercise():
    cases=[]
    for start in (0,1,100,120,127):
        raw,at=fixture(start=start);d=read_area(bytes(raw),3,2)
        assert len(d['records'])==len(d['PCID_records'])==1
        assert d['PCID_records'][0]['frame']==100 and d['PCID_records'][0]['parameter']==305419896
        cases.append('complete-native-record-start-'+str(start))
    for label,offset,value in (('tail',0x14,1),('oldest',0x10,1),('count',0x1c,2),('capacity',8,127)):
        raw,at=fixture();struct.pack_into('<I',raw,at+offset,value)
        try:read_area(bytes(raw),3,2)
        except ValueError:pass
        else:raise AssertionError('Malformed native area accepted:'+label)
        cases.append('reject-'+label)
    raw,at=fixture();raw=raw[:-1]
    try:read_area(bytes(raw),3,2)
    except ValueError:pass
    else:raise AssertionError('Truncated native ULOG accepted')
    cases.append('reject-truncated-region')
    for line in (b'[PCID] F=4294967296 P=0 N=0',b'prefix [PCID] F=1 P=2 N=3',b'[PCID] F=1 P=2 N=3suffix'):
        raw,at=fixture(line=line);d=read_area(bytes(raw),3,2)
        assert len(d['records'])==1 and not d['PCID_records']
        cases.append('retain-native-record-without-accepting-invalid-identity-'+str(len(cases)))
    return cases


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    cases=exercise()
    with a.output.open('x',encoding='utf-8') as f:json.dump(dict(cases=cases,camera_IO=False,
        synthetic_native_format_tests=True,coherence_or_RAW_ownership_proven=False),f,indent=2)
    print(len(cases),'native ring wrap/refusal/record-integrity cases;no camera IO')


if __name__=='__main__':main()
