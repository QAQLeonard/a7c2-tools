"""Read a named BK4 property without hashes, checksums or source allowlists."""
import struct


def property_bytes(raw, key):
    search=0
    while True:
        magic=raw.find(b'BK4\0',search)
        if magic<0:raise ValueError('Property absent from supplied stock settings')
        search=magic+4;offset=magic-12
        if offset<0 or offset+36>len(raw):continue
        subsystems,properties,start,length=struct.unpack_from('<4I',raw,offset+16)
        end=offset+start+length;subsystem,index=key>>16,key&65535
        table=offset+0x100+6*subsystems
        if subsystem>=subsystems or end>len(raw) or table+6*properties>offset+start:continue
        count,first=struct.unpack_from('<HI',raw,offset+0x100+6*subsystem)
        if index>=count or first+count>properties:continue
        attr,pointer=struct.unpack_from('<HI',raw,table+6*(first+index))
        if pointer==0xffffffff:continue
        position=offset+(pointer&0xffffff);size=pointer>>24
        if position<offset+start or position+4>end:raise ValueError('Property outside segment')
        if size in (0,255):
            size=struct.unpack_from('<H',raw,position)[0]
            position+=4 if pointer>>24==0 else 2
        if position+size>end:raise ValueError('Property data outside segment')
        return raw[position:position+size],dict(segment_offset=offset,data_offset=position,bytes=size,key=key,attribute=attr)
