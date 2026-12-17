"""UXC-v7 name updates preserving every existing record and other indices."""
import struct

LABEL_IDS=(0x0200ab2d,0x0200ab2c,0x0200ab2e,0x0200ab2f,0x0200ab30,0x0200ab31)

def decode(raw):
    if len(raw)<16 or raw[:8]!=b'uxc\x07\0\0\0\0':raise ValueError('Expected UXC-v7 string resource')
    kind,group,descriptor=struct.unpack_from('<HHI',raw,8);count=descriptor&0x1fff
    if kind!=8 or not count or descriptor!=count|(((count+1)&~1)<<12):raise ValueError('Unsupported UXC index descriptor')
    base=(16+count*2+3)&~3
    if base>=len(raw) or len(raw)%4:raise ValueError('Resource index/alignment differs')
    entries={};size=len(raw);first=0x02000000|(group<<13);unpack=struct.Struct('<I').unpack_from
    for i,pointer in enumerate(struct.unpack_from(f'<{count}H',raw,16)):
        if pointer==0xffff:continue
        at=base+pointer*4;rid=first+i
        if at+5>size or unpack(raw,at)[0]!=(0x1e000000|(rid&0xffffff)):
            raise ValueError('Resource index/record mismatch')
        end=raw.find(b'\0',at+4)
        if end<0:raise ValueError('Unterminated resource name')
        entries[rid]={'text':raw[at+4:end].decode('utf-8'),'index_offset':16+2*i,'pointer':pointer}
    return {'count':count,'group':group,'data_base':base,'entries':entries}

def append_names(raw,names):
    """Append specified IDs to the native string index, preserving old records."""
    source=decode(raw)
    if not names:return raw
    first=0x02000000|(source['group']<<13)
    if any(type(rid)is not int or not first<=rid<first+8192 for rid in names):
        raise ValueError('Name ID belongs to another resource group')
    indices={rid-first:text for rid,text in names.items()}
    if any(rid in source['entries'] for rid in names):raise ValueError('Name ID already exists')
    if any(not isinstance(text,str) or not 1<=len(text.encode('utf-8'))<=63 or
           any(ord(c)<32 for c in text) for text in names.values()):
        raise ValueError('Name must contain 1..63 UTF-8 bytes without controls')
    count=max(source['count'],max(indices)+1)
    base=(16+count*2+3)&~3
    target=bytearray(raw[:source['data_base']]+b'\xff'*(base-source['data_base'])+raw[source['data_base']:])
    struct.pack_into('<I',target,12,count|(((count+1)&~1)<<12))
    for index,text in sorted(indices.items()):
        pointer=(len(target)-base)//4
        if pointer>=0xffff:raise ValueError('Resource name index exhausted')
        struct.pack_into('<H',target,16+2*index,pointer)
        rid=first+index
        target.extend(struct.pack('<I',0x1e000000|(rid&0xffffff))+text.encode('utf-8')+b'\0')
        target.extend(bytes((-len(target))%4))
    result=bytes(target);after=decode(result)
    if result[base:base+len(raw)-source['data_base']]!=raw[source['data_base']:]:
        raise ValueError('Original name records changed')
    for rid,row in source['entries'].items():
        if after['entries'][rid]!=row:raise ValueError('Original name index changed')
    return result


def rename(raw,names,label_ids=LABEL_IDS):
    """Append replacement records; all old data remains available to inversion."""
    source=decode(raw);target=bytearray(raw);changes=[]
    slots=len(label_ids)
    if not names or any(type(s) is not int or s not in range(1,slots+1) for s in names):raise ValueError('Select an enabled name slot')
    if not 6<=slots<=18 or source['group']!=5 or source['count'] not in [2860,2860+slots] or set(label_ids)!=set(range(0x0200ab2c,0x0200ab2c+slots)):raise ValueError('Unsupported imported label layout')
    original_count=source['count'];old_base=source['data_base']
    if original_count==2860:
        growth=((16+2*(2860+slots)+3)&~3)-old_base
        target[old_base:old_base]=b'\xff'*growth
        count=2860+slots;struct.pack_into('<I',target,12,count|(((count+1)&~1)<<12))
    base=old_base+(growth if original_count==2860 else 0)
    for slot in range(1,slots+1):
        if slot not in names and original_count!=2860:continue
        name=names.get(slot,'ST')
        if not isinstance(name,str) or not 1<=len(name.encode('utf-8'))<=63 or any(ord(c)<32 for c in name):raise ValueError('Name must contain 1..63 UTF-8 bytes without controls')
        rid=label_ids[slot-1];entry=source['entries'].get(rid)
        if entry is None and original_count!=2860:raise ValueError('Imported name ID missing')
        pointer=(len(target)-base)//4
        if pointer>=0xffff:raise ValueError('Resource name index exhausted')
        at=16+2*((rid&0xffffff)-0xa000);struct.pack_into('<H',target,at,pointer)
        target.extend(struct.pack('<I',0x1e000000|(rid&0xffffff))+name.encode('utf-8')+b'\0')
        target.extend(bytes((-len(target))%4))
        changes.append({'slot':slot,'index_offset':at,'before_pointer':entry['pointer'] if entry else 65535,'after_pointer':pointer})
    after=decode(bytes(target))
    for rid,entry in source['entries'].items():
        expected=names.get(label_ids.index(rid)+1,entry['text']) if rid in label_ids else entry['text']
        if after['entries'][rid]['text']!=expected:raise ValueError('Unselected resource name changed')
    return bytes(target),{'before_bytes':len(raw),'after_bytes':len(target),'before_count':original_count,'changes':changes}

def inverse(raw,plan):
    if len(raw)!=plan['after_bytes']:raise ValueError('Resource inverse size differs')
    if plan.get('before_count')==2860:
        old_base=16+2860*2;growth=decode(raw)['data_base']-old_base
        result=bytearray(raw[:old_base]+raw[old_base+growth:plan['before_bytes']+growth])
        struct.pack_into('<I',result,12,2860|(2860<<12))
    else:result=bytearray(raw[:plan['before_bytes']])
    for change in plan['changes']:
        if struct.unpack_from('<H',raw,change['index_offset'])[0]!=change['after_pointer']:raise ValueError('Resource inverse pointer differs')
        if change['index_offset']<16+plan.get('before_count',2866)*2:struct.pack_into('<H',result,change['index_offset'],change['before_pointer'])
    decode(bytes(result));return bytes(result)

def later_unselected_names(expected,actual,slot,label_ids=LABEL_IDS):
    """Permit only appended records/index updates belonging to other slots."""
    if actual==expected:return True
    slots=len(label_ids)
    if slot not in range(1,slots+1) or len(actual)<=len(expected):return False
    try:
        old,new=decode(expected),decode(actual)
        if old['count']!=2860+slots or new['count']!=2860+slots or old['group']!=5 or new['group']!=5:return False
        allowed=set(label_ids)-{label_ids[slot-1]};records={};at=len(expected)
        while at<len(actual):
            start=at;tag=struct.unpack_from('<I',actual,at)[0];rid=0x02000000|(tag&0xffffff)
            if tag!=(0x1e000000|(rid&0xffffff)) or rid not in allowed:return False
            end=actual.find(b'\0',at+4)
            if end<0 or not 1<=end-at-4<=63:return False
            text=actual[at+4:end].decode('utf-8')
            if any(ord(c)<32 for c in text):return False
            at=(end+4)&~3
            if at>len(actual) or any(actual[end+1:at]):return False
            records[(start-new['data_base'])//4]=rid
        prefix=bytearray(actual[:len(expected)])
        for rid in allowed:
            before,after=old['entries'][rid],new['entries'][rid]
            if before['pointer']!=after['pointer']:
                if records.get(after['pointer'])!=rid:return False
                at=before['index_offset'];prefix[at:at+2]=expected[at:at+2]
        return bytes(prefix)==expected
    except (ValueError,KeyError,UnicodeError,struct.error):return False

def before_custom(raw):
    """Remove this project's appended titles without an earlier LUT job.

    A7C II 2.01 has 2860 native indices. The importer preserves every native
    record and appends six indices/strings. The aligned end of the last native
    record gives the original EOF; no firmware bytes or hashes are bundled.
    """
    parsed=decode(raw)
    if parsed['group']!=5 or parsed['count']not in (2860,*range(2866,2879)):
        raise ValueError('Unsupported A7C II name-resource layout')
    native=[e for rid,e in parsed['entries'].items() if (rid&0xffffff)-0xa000<2860]
    if not native:
        raise ValueError('A7C II name resource lacks native entries')
    end=max(parsed['data_base']+e['pointer']*4+4+len(e['text'].encode('utf-8'))+1 for e in native)
    end=(end+3)&~3
    if end>len(raw) or (parsed['count']==2866 and end<12):
        raise ValueError('A7C II name resource extent differs')
    if parsed['count']==2860:return raw[:end]
    growth=parsed['data_base']-(16+2860*2)
    return inverse(raw,{'before_count':2860,'before_bytes':end-growth,'after_bytes':len(raw),'changes':[]})
