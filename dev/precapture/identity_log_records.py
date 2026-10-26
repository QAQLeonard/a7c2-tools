"""Extract bounded PCID records from explicitly provided native log bytes.

This parser does not collect logs,discover a ring cursor,prove snapshot coherence
or correlate a RAW lease. It requires the original binary record format rather
than accepting a text substring from an unrelated buffer as a native record.
"""
import argparse,json,re,struct
from pathlib import Path

HEADER=struct.Struct('<IHHQ')
LINE=re.compile(rb'\[PCID\] F=([0-9]{1,10}) P=([0-9]{1,10}) N=([0-9]{1,10})')


def scan(raw):
    """Find only complete type3/group2 records,retaining duplicate locations.

    Native ring records need not be4-byte aligned. The caller must reconstruct
    a wrapped record first;this scanner never concatenates arbitrary prefixes
    or substitutes missing bytes. A candidate line without its16-byte header
    is deliberately ignored. Extracted fields are observations,not identities.
    """
    found=[]
    for match in re.finditer(rb'\[PCID\] ',raw):
        payload_at=match.start();header_at=payload_at-HEADER.size
        if header_at<0:continue
        length,kind,group,tick=HEADER.unpack_from(raw,header_at)
        if kind!=3 or group!=2 or length>128 or length<18 or payload_at+length>len(raw):continue
        line=raw[payload_at:payload_at+length];m=LINE.fullmatch(line)
        if m is None:continue
        values=tuple(map(int,m.groups()))
        if any(v>0xffffffff for v in values):continue
        found.append(dict(offset=header_at,bytes=HEADER.size+length,
                          log_tick=tick,frame=values[0],parameter=values[1],index=values[2]))
    return dict(schema='NATIVE_BINARY_PCID_RECORD_OBSERVATIONS/1',records=found,
                snapshot_coherence_or_terminal_state_proven=False,
                frame_uniqueness_or_RAW_ownership_proven=False)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--input',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();d=scan(a.input.read_bytes())
    with a.output.open('x',encoding='utf-8') as f:json.dump(d,f,indent=2)
    print(len(d['records']),'complete native-format observations;no collection or RAW identity claim')


if __name__=='__main__':main()
