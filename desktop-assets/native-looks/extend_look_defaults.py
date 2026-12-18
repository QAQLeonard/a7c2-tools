"""Append custom-look fields using the original BK4 form and bank alignment.

Only an offline candidate is produced. Existing property IDs, values, reset
values and the complete second bank retain their contents. Its offset follows
the native Data_getAdrs rule: round AP dataOffset+dataSize up to4096 bytes.
"""
from io import BytesIO
import struct,json,argparse
from pathlib import Path

TEMPLATES=(0x02cf0cd0,0x02cf0fad,0x02cf0fcd,0x02cf0cf0,0x02cf0d10,
           0x02cf0d30,0x02cf0d50,0x02cf0d70,0x02cf0d90,0x02cf0db0,0x02cf0dd0)


def extend(raw,slots=7):
    from pmca.backup import BackupFile,SubsystemTableEntry,PropertyTableEntryV4
    if type(slots)is not int or not 6<=slots<=18:raise ValueError('Choose6..18 custom slots')
    ap=BackupFile(BytesIO(raw));boundary=(ap.size+4095)&~4095
    cp=BackupFile(BytesIO(raw[boundary:]))
    if ap.revision!=4 or cp.revision!=4:
        raise ValueError('C2 default bank layout differs')
    subsystem=0x2cf;old=ap._readSubsystemTable(subsystem)
    first_extra=0x1ad9;stride=2*len(TEMPLATES)
    existing,remainder=divmod(old.numProperties-first_extra,stride)
    if remainder or not 0<=existing<=slots-6:
        raise ValueError('Existing custom-look default fields differ from the requested slots')

    def mapping_for(bank):
        mapping=[]
        for extra in range(slots-6):
          for family,key in enumerate(TEMPLATES):
            assigned=[]
            for side in range(2):
                native=ap.getProperty(key+side)
                newkey=(subsystem<<16)+first_extra+extra*stride+family*2+side
                field=bank.getProperty(newkey)
                if (field.attr,len(field.data))!=(native.attr,len(native.data)):
                    raise ValueError('Custom-look field layout differs')
                assigned.append(dict(key=newkey,template=key+side,attr=field.attr,bytes=len(field.data)))
            mapping.append(dict(slot=7+extra,family=family,live=assigned[0],setting=assigned[1]))
        return mapping

    if existing==slots-6:
        return bytes(raw),dict(status='DEFAULT_SCHEMA_RETAINED',camera_io=False,slots=slots,mapping=mapping_for(ap),
            added_properties=0,old_AP_bytes=ap.size,new_AP_bytes=ap.size,AP_capacity=boundary,
            old_CP_offset=boundary,new_CP_offset=boundary,
            original_CP_bytes_preserved=True,original_file_bytes_preserved=True)
    count=(slots-6-existing)*stride;ordinal=old.ptr+old.numProperties
    entries=bytearray(raw[ap.propertyTableOffset:
        ap.propertyTableOffset+ap.header.numProperties*PropertyTableEntryV4.size])
    table_end=ap.propertyTableOffset+(ap.header.numProperties+count)*PropertyTableEntryV4.size
    data_offset=(table_end+15)&~15
    delta=data_offset-ap.header.dataOffset
    if delta<0:delta=0;data_offset=ap.header.dataOffset
    for i in range(ap.header.numProperties):
        off=i*6;attr,pointer=struct.unpack_from('<HI',entries,off)
        if pointer!=0xffffffff:
            adjusted=(pointer&0xffffff)+delta
            if adjusted>0xffffff:raise ValueError('BK4 data pointer overflow')
            struct.pack_into('<I',entries,off+2,(pointer&0xff000000)|adjusted)
    payload=bytearray();new_entries=bytearray()
    for extra in range(existing,slots-6):
      for family,key in enumerate(TEMPLATES):
        for side in range(2):
            template=ap.getProperty(key+side)
            data=template.data;reset=template.resetData
            if not 0<len(data)<255:raise ValueError('Native look field width differs')
            pointer=data_offset+ap.header.dataSize+len(payload)
            new_entries+=struct.pack('<HI',template.attr,(len(data)<<24)|pointer)
            payload+=data
            if template.attr&0x74:
                if reset is None or len(reset)!=len(data):raise ValueError('Native look reset field differs')
                payload+=reset
    entries[ordinal*6:ordinal*6]=new_entries
    new_size=data_offset+ap.header.dataSize+len(payload)
    new_boundary=(new_size+4095)&~4095
    body=bytearray(new_size);body[:ap.propertyTableOffset]=raw[:ap.propertyTableOffset]
    body[ap.propertyTableOffset:ap.propertyTableOffset+len(entries)]=entries
    for i in range(ap.header.numSubsystems):
        s=ap._readSubsystemTable(i);n,ptr=s.numProperties,s.ptr
        if i==subsystem:n+=count
        elif ptr>=ordinal:ptr+=count
        at=ap.subsystemTableOffset+i*SubsystemTableEntry.size
        body[at:at+SubsystemTableEntry.size]=SubsystemTableEntry.pack(numProperties=n,ptr=ptr)
    body[data_offset:data_offset+ap.header.dataSize]=raw[ap.header.dataOffset:ap.size]
    body[data_offset+ap.header.dataSize:]=payload
    struct.pack_into('<III',body,0x14,ap.header.numProperties+count,data_offset,ap.header.dataSize+len(payload))
    # Retain Sony's mandatory BK4 checksum; no additional digest or marker.
    struct.pack_into('<I',body,0x20,(sum(body[:0x20])+sum(body[0x24:]))&0xffffffff)
    if new_boundary==boundary:
        out=bytearray(raw);out[:new_size]=body
    else:out=body+bytes(new_boundary-new_size)+raw[boundary:]
    after=BackupFile(BytesIO(out))
    mapping=mapping_for(after)
    for key,property in ap.listProperties():
        if after.getProperty(key)!=property:raise ValueError('Existing default changed: '+hex(key))
    for row in mapping:
        for side in ['live','setting']:
            p=row[side]
            if row['slot']>=7+existing and after.getProperty(p['key'])!=ap.getProperty(p['template']):
                raise ValueError('Added default differs from its native template')
    if out[new_boundary:]!=raw[boundary:]:raise ValueError('CP default bank changed')
    return bytes(out),dict(status='DEFAULT_SCHEMA_EXTENDED',camera_io=False,slots=slots,
        mapping=mapping,existing_properties=ap.header.numProperties,
        added_properties=count,old_AP_bytes=ap.size,new_AP_bytes=new_size,
        AP_capacity=new_boundary,AP_remaining=new_boundary-new_size,
        old_CP_offset=boundary,new_CP_offset=new_boundary,
        table_shift=delta,added_data_bytes=len(payload),
        original_CP_bytes_preserved=True,original_file_bytes_preserved=len(out)==len(raw),
        all_old_properties_and_reset_values_preserved=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--source',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    p.add_argument('--slots',type=int,default=7,choices=range(6,19))
    a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False)
    raw,report=extend(a.source.read_bytes(),a.slots)
    (a.output/'CX89700_ALLLANG.bin').write_bytes(raw)
    (a.output/'report.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({k:v for k,v in report.items()if k!='mapping'},indent=2))
