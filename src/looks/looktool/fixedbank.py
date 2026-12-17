"""Fixed look image: stable per-slot addresses, no runtime generation/ready."""
import struct
from .fixedlayout import DATA_START,DATA_BYTES,MAX_LOOK_SLOTS,ROOT_VA

GAMMA_OFFSET=0x20
DIRECTORY_OFFSET=0xA00
MODES_OFFSET=0xB40
BASIS_OFFSET=0xC00
BASIS_BYTES=1792
SLOTS_OFFSET=0x2000
SLOT_STRIDE=0x3100
RECORD_OFFSET=0x500
GRID_BYTES=1215
# Four bytes in the slot-owned gap between the grid and native record.
ID_OFFSET=0x4C0
FIXED_RECORD=8976
NATIVE_ROWS=50
NATIVE_TABLE=0x1209480


def build(native,basis,entries,mask,*,ids=None):
    from .lookfile import normalize_id
    count=len(entries)
    if len(native)!=1400 or len(basis)!=BASIS_BYTES or not 1<=count<=MAX_LOOK_SLOTS:
        raise ValueError('Fixed look image dimensions differ')
    if type(mask)is not int or not 0<=mask<1<<count:
        raise ValueError('Selected look mask exceeds the stored slots')
    total=SLOTS_OFFSET+count*SLOT_STRIDE
    if total>DATA_BYTES:raise ValueError('Fixed look image exceeds512KiB')
    out=bytearray(total)
    if ids is not None and len(ids)!=count:raise ValueError('Fixed look IDs differ from slot count')
    struct.pack_into('<4I',out,0,total,count,mask,SLOT_STRIDE)
    out[GAMMA_OFFSET:GAMMA_OFFSET+1400]=native
    out[BASIS_OFFSET:BASIS_OFFSET+BASIS_BYTES]=basis
    for index,(grid,record,kind)in enumerate(entries):
        if len(grid)!=GRID_BYTES or kind not in (0,1,2):raise ValueError('Fixed look entry differs')
        if len(record)!=FIXED_RECORD+4+(0,90,2200)[kind]:raise ValueError('Fixed look record length differs')
        start=SLOTS_OFFSET+index*SLOT_STRIDE;rec=start+RECORD_OFFSET
        if rec+len(record)>start+SLOT_STRIDE:raise ValueError('Fixed look record overlaps its neighbor')
        out[start:start+GRID_BYTES]=grid;out[rec:rec+len(record)]=record
        if ids is not None and ids[index] is not None:
            out[start+ID_OFFSET:start+ID_OFFSET+4]=normalize_id(ids[index]).encode('ascii').ljust(4,b'\0')
        struct.pack_into('<4I',out,DIRECTORY_OFFSET+index*16,DATA_START+start,DATA_START+rec,len(record),kind)
        struct.pack_into('<2I',out,MODES_OFFSET+index*8,50+index*2,51+index*2)
        for column in range(14):
            struct.pack_into('<I',out,GAMMA_OFFSET+1400+index*56+column*4,
                             DATA_START+rec+912+column*576)
    result=bytes(out);parse(result);return result


def parse(raw):
    from .lookfile import normalize_id
    if len(raw)<SLOTS_OFFSET:raise ValueError('Fixed image is truncated')
    total,count,mask,stride=struct.unpack_from('<4I',raw)
    if stride!=SLOT_STRIDE or not 1<=count<=MAX_LOOK_SLOTS or mask>>count:
        raise ValueError('Fixed image slot layout differs')
    if total!=len(raw) or total!=SLOTS_OFFSET+count*SLOT_STRIDE or total>DATA_BYTES:
        raise ValueError('Fixed image extent differs')
    entries=[];ids=[]
    for index in range(count):
        grid,record,size,kind=struct.unpack_from('<4I',raw,DIRECTORY_OFFSET+index*16)
        expected=SLOTS_OFFSET+index*SLOT_STRIDE
        if grid!=DATA_START+expected or record!=grid+RECORD_OFFSET or kind>2:
            raise ValueError('Fixed image entry address differs')
        if size!=FIXED_RECORD+4+(0,90,2200)[kind] or record-DATA_START+size>expected+SLOT_STRIDE:
            raise ValueError('Fixed image record extent differs')
        rec=raw[record-DATA_START:record-DATA_START+size]
        if struct.unpack_from('<I',rec,FIXED_RECORD)[0]!=(0,90,2200)[kind]:
            raise ValueError('Fixed image recipe length differs')
        g=raw[expected:expected+GRID_BYTES]
        if any(64<=v<192 for v in g):raise ValueError('Fixed image grid range differs')
        if struct.unpack_from('<2I',raw,MODES_OFFSET+index*8)!=(50+index*2,51+index*2):
            raise ValueError('Fixed mode pointer row differs')
        for column in range(14):
            if struct.unpack_from('<I',raw,GAMMA_OFFSET+1400+index*56+column*4)[0]!=record+912+column*576:
                raise ValueError('Fixed curve pointer differs')
            from . import photoformat
            photoformat.validate_gamma_record(rec[912+column*576:912+(column+1)*576])
        entries.append((g,rec,kind))
        identity=raw[expected+ID_OFFSET:expected+ID_OFFSET+4].rstrip(b'\0')
        ids.append(normalize_id(identity.decode('ascii')) if identity else None)
    return dict(count=count,mask=mask,bytes=total,capacity=DATA_BYTES,
                native=raw[GAMMA_OFFSET:GAMMA_OFFSET+1400],
                basis=raw[BASIS_OFFSET:BASIS_OFFSET+BASIS_BYTES],entries=entries,ids=ids)


def from_cp(cp,*,mask=None,ids=None):
    """Relocate the original static records without an intermediate bank."""
    from . import six
    if len(cp)<0x11019f8 or struct.unpack_from('<2I',cp,0xa000)!=(0x33465041,1):
        raise ValueError('A compiled static full-record source is required')
    length=struct.unpack_from('<I',cp,0xa008)[0]
    if not 1920<=length<=0x16000:raise ValueError('Static record source extent differs')
    if mask is None:mask=struct.unpack_from('<I',cp,0xa00c)[0]
    entries=[]
    for index in range(6):
        at,size,_,kind=struct.unpack_from('<4I',cp,0xa020+index*16)
        if at<1920 or size<FIXED_RECORD+4 or size>FIXED_RECORD+2204 or at+size>length or kind>2:
            raise ValueError('Static record source exceeds its declared extent')
        grid=six.TABLE_FILE+32+index*GRID_BYTES
        entries.append((cp[grid:grid+GRID_BYTES],cp[0xa000+at:0xa000+at+size],kind))
    native_at=NATIVE_TABLE-0x108000
    return build(cp[native_at:native_at+1400],cp[0xa080:0xa780],entries,mask,ids=ids)


def from_documents(cp,basis,documents,*,mask):
    """Build the ordinary generator's fixed source without a dynamic bank."""
    from . import device_layout,lookfile,photofull
    grids=device_layout.tables(cp);entries=[]
    for index in range(6):
        doc=documents.get(index+1)
        grid=lookfile.writer_document(doc)if doc else grids[index]
        kind,record=photofull.entry(cp,basis,(doc.get('edit_native')or doc.get('native_photo'))if doc else None)
        entries.append((grid,record,kind))
    native_at=NATIVE_TABLE-0x108000
    return build(cp[native_at:native_at+1400],basis.pack(),entries,mask,
                 ids=[documents.get(slot,{}).get('id') for slot in range(1,7)])


def replace(raw,replacements,*,ids=None):
    old=parse(raw);entries=list(old['entries'])
    if any(type(slot)is not int or not 1<=slot<=old['count']for slot in replacements):
        raise ValueError('Selected fixed look slot is outside the image')
    identities=list(old['ids'])
    for slot,entry in replacements.items():
        entries[slot-1]=entry
        identities[slot-1]=(ids or {}).get(slot)
    return build(old['native'],old['basis'],entries,
                 old['mask']|sum(1<<(slot-1)for slot in replacements),ids=identities)


def update_documents(cp,raw,documents):
    from . import lookfile,photoformat,photofull
    parsed=parse(raw);basis=photoformat.PhotoBank.unpack(parsed['basis']);updates={}
    for slot,document in documents.items():
        grid=lookfile.writer_document(document)
        kind,record=photofull.entry(cp,basis,document.get('edit_native')or document.get('native_photo'))
        updates[slot]=(grid,record,kind)
    return replace(raw,updates,ids={slot:doc.get('id') for slot,doc in documents.items()})


def extract_cp(cp):
    """Read the persisted cold-start source, independent of RAM addresses."""
    from .fixedregion import SOURCE_DATA_START
    if cp[ROOT_VA-0x108000:ROOT_VA-0x108000+8]!=struct.pack('<2I',DATA_START,DATA_BYTES):
        raise ValueError('Fixed CP base/size descriptor is absent')
    if len(cp)<SOURCE_DATA_START+16:raise ValueError('Fixed source extent is truncated')
    total=struct.unpack_from('<I',cp,SOURCE_DATA_START)[0]
    if total<SLOTS_OFFSET or total>len(cp)-SOURCE_DATA_START:
        raise ValueError('Fixed CP persisted source size differs')
    raw=cp[SOURCE_DATA_START:SOURCE_DATA_START+total];info=parse(raw)
    native_at=NATIVE_TABLE-0x108000
    if info['native']!=cp[native_at:native_at+1400]:raise ValueError('Fixed CP original native rows differ')
    return raw


def startup_copies(cp):
    """Read the original ARM BOOT copy calls and their immediate operands."""
    from .fixedregion import SOURCE_CODE_START,BOOT_STUB_FILE
    from capstone import Cs,CS_ARCH_ARM,CS_MODE_ARM
    engine=Cs(CS_ARCH_ARM,CS_MODE_ARM);engine.detail=True
    operands={};result=[]
    for instruction in engine.disasm(cp[BOOT_STUB_FILE:SOURCE_CODE_START],0x108000+BOOT_STUB_FILE):
        mnemonic=instruction.mnemonic
        if mnemonic.startswith(('movw','movt')):
            reg=instruction.reg_name(instruction.operands[0].reg)
            if reg not in ('r0','r1','r2'):continue
            kind=mnemonic[:4];condition=mnemonic[4:];key=(reg,condition)
            value=instruction.operands[1].imm
            if kind=='movw':operands[key]=dict(value=value,low=instruction.address-0x108000,high=None,reg=reg,condition=condition)
            elif key in operands:
                operands[key].update(value=(operands[key]['value']&65535)|(value<<16),high=instruction.address-0x108000)
        elif mnemonic=='bl'and instruction.operands[0].imm==0x108a04:
            fields=[operands.get((reg,''))for reg in ('r0','r1','r2')]
            if any(field is None or field['high']is None for field in fields):
                raise ValueError('Fixed BOOT copy has non-immediate arguments')
            result.append(dict(call=instruction.address-0x108000,destination=fields[0]['value'],
                source=fields[1]['value']-0x108000,bytes=fields[2]['value'],
                source_words=dict(fields[1]),length_words=dict(fields[2]),
                NOR_words=dict(operands[('r1','ne')])if('r1','ne')in operands else None,tail=None))
            operands={}
        elif mnemonic=='bl'and instruction.operands[0].imm==0x108c54:
            # The copier zeroes the rest of the last page right after each copy.
            fields=[operands.get((reg,''))for reg in ('r0','r1')]
            if any(field is None or field['high']is None for field in fields):
                raise ValueError('Fixed BOOT clear has non-immediate arguments')
            start,size=(field['value']for field in fields)
            if result and result[-1]['tail']is None and result[-1]['destination']<start<=(
                    result[-1]['destination']+result[-1]['bytes']+4095):
                result[-1]['tail']=dict(start=start,bytes=size,start_words=dict(fields[0]),length_words=dict(fields[1]))
            operands={}
    return result


def copy_length_edits(row,length):
    """Return (offset,ARM word) edits for a new copy length and its page-tail clear.

    The clear runs after the copy: left at the old end, it would erase the bytes
    that a longer copy just appended.
    """
    from keystone import Ks,KS_ARCH_ARM,KS_MODE_ARM
    engine=Ks(KS_ARCH_ARM,KS_MODE_ARM);edits=[]
    values=[(row['length_words'],length)]
    if row['tail']:
        values+=[(row['tail']['start_words'],row['destination']+length),(row['tail']['length_words'],-length&4095)]
    for field,value in values:
        for name,half,mnemonic in (('low',value&65535,'movw'),('high',value>>16,'movt')):
            payload=bytes(engine.asm(f'{mnemonic}{field["condition"]} {field["reg"]},#{half}',addr=0x108000+field[name])[0])
            edits.append((field[name],payload))
    return edits


def check_startup(cp):
    """Reject a BOOT copier that clears code or colors it has already copied."""
    for row in startup_copies(cp):
        if row['tail']and row['tail']['start']<row['destination']+row['bytes']:
            raise ValueError('启动程序会清除已复制的外观代码或数据，相机可能无法开机；请从官方 2.01 固件重新构建')


def provision_cp(cp,raw):
    """Provision colors and preserve the native state sources following them."""
    from .fixedregion import SOURCE_DATA_START,NOR_FILE_BASE
    from keystone import Ks,KS_ARCH_ARM,KS_MODE_ARM
    old=extract_cp(cp);a=parse(old);b=parse(raw);copies=startup_copies(cp)
    if a['native']!=b['native'] or a['basis']!=b['basis']:
        raise ValueError('Fixed source native rows or basis differ')
    data=[row for row in copies if row['destination']==DATA_START]
    if len(data)!=1 or(data[0]['source'],data[0]['bytes'])!=(SOURCE_DATA_START,len(old)):
        raise ValueError('Original fixed-data BOOT copy differs')
    auxiliary=[row for row in copies if row['destination']!=DATA_START and
               SOURCE_DATA_START<=row['source']<len(cp)]
    for row in auxiliary:
        if row['source']<SOURCE_DATA_START+len(old)or row['source']+row['bytes']>len(cp):
            raise ValueError('Native state source overlaps the current color image')
        if row['NOR_words']and row['NOR_words']['value']!=NOR_FILE_BASE+row['source']:
            raise ValueError('Native state NOR source differs')
    cursor=(SOURCE_DATA_START+len(raw)+15)&~15
    placements=[]
    for row in sorted(auxiliary,key=lambda row:row['source']):
        placements.append((row,cursor,cp[row['source']:row['source']+row['bytes']]))
        cursor=(cursor+row['bytes']+15)&~15
    if cursor>len(cp):raise ValueError('Colors and native state exceed their declared source tail')
    # Source ownership is the fixed-region reservation plus these named BOOT
    # copies. Retain unknown occupants rather than treating them as padding.
    for pos in range(SOURCE_DATA_START+len(old),cursor):
        if cp[pos]and not any(row['source']<=pos<row['source']+row['bytes']for row in auxiliary):
            raise ValueError('Another fixed-source occupant would be overwritten')
    assembler=Ks(KS_ARCH_ARM,KS_MODE_ARM);target=bytearray(cp);edits=[]
    def words(field,value):
        before=cp[field['low']:field['low']+4]+cp[field['high']:field['high']+4]
        for name,half in [('low',value&65535),('high',value>>16)]:
            mnemonic=('movw'if name=='low'else'movt')+field['condition']
            at=field[name];payload=bytes(assembler.asm(f'{mnemonic} {field["reg"]},#{half}',addr=0x108000+at)[0])
            edits.append(dict(offset=at,before_hex=cp[at:at+4].hex(),after_hex=payload.hex()))
            target[at:at+4]=payload
        return before
    before=words(data[0]['length_words'],len(raw))
    if data[0]['tail']:
        words(data[0]['tail']['start_words'],DATA_START+len(raw))
        words(data[0]['tail']['length_words'],-len(raw)&4095)
    target[SOURCE_DATA_START:SOURCE_DATA_START+len(raw)]=raw
    moved=[]
    for row,source,payload in placements:
        target[source:source+len(payload)]=payload
        words(row['source_words'],0x108000+source)
        if row['NOR_words']:words(row['NOR_words'],NOR_FILE_BASE+source)
        moved.append(dict(destination=row['destination'],old_source=row['source'],source=source,
                          bytes=len(payload),source_bytes_preserved=True))
    result=bytes(target)
    if extract_cp(result)!=raw:raise ValueError('Provisioned fixed source differs')
    for row,source,payload in placements:
        if result[source:source+len(payload)]!=payload:raise ValueError('Native state source changed')
    return result,dict(data_copy_length_offset=data[0]['length_words']['low'],
        old_bytes=len(old),new_bytes=len(raw),old_slots=a['count'],new_slots=b['count'],
        data_destination=DATA_START,original_copy_calls_and_order_preserved=True,
        code_copy_unchanged=True,state_destinations_and_lengths_unchanged=True,
        relocated_state_copies=moved,source_used_bytes=cursor-SOURCE_DATA_START,
        BOOT_word_edits=edits,before_length_hex=before.hex(),camera_io=False)


def replace_cp(cp,raw):
    """Replace only the declared persistent image; consumer pointers stay fixed."""
    from .fixedregion import SOURCE_DATA_START
    old=extract_cp(cp);a=parse(old);b=parse(raw)
    if len(old)!=len(raw) or a['count']!=b['count'] or a['native']!=b['native']or a['basis']!=b['basis']:
        raise ValueError('A per-slot update cannot resize/rebase the fixed source')
    out=bytearray(cp);out[SOURCE_DATA_START:SOURCE_DATA_START+len(raw)]=raw
    return bytes(out)


def state(cp,baseline=None):
    """Expose the original host slot interface from the relocated source."""
    from . import photofull,photoformat
    info=parse(extract_cp(cp));bank=photoformat.PhotoBank.unpack(info['basis'])
    if baseline is not None and baseline.pack()!=info['basis']:
        raise ValueError('Fresh native ST records differ from the fixed source basis')
    stages=[photofull.decode_stage(kind,record[FIXED_RECORD+4:],bank)for _,record,kind in info['entries'][:6]]
    return dict(revision='cp-fixed-v1',full=True,mask=sum((v is not None)<<i for i,v in enumerate(stages)),
                fixed_slot_mask=info['mask'],stages=stages,bank=bank)


def update_tables(cp,replacements,stages=None,baseline=None,*,ids=None):
    from . import photofull,native
    current=state(cp,baseline);updates={}
    for slot,grid in replacements.items():
        if type(slot)is not int or not 1<=slot<=6:raise ValueError('Select custom slots 1..6')
        native.decode(grid)
        kind,record=photofull.entry(cp,current['bank'],(stages or{}).get(slot))
        updates[slot]=(grid,record,kind)
    return replace_cp(cp,replace(extract_cp(cp),updates,ids=ids))


def refresh_native(cp):
    """Follow an existing native FL23 edit without changing custom records."""
    from .fixedregion import SOURCE_DATA_START
    total=struct.unpack_from('<I',cp,SOURCE_DATA_START)[0]
    raw=cp[SOURCE_DATA_START:SOURCE_DATA_START+total];old=parse(raw)
    at=NATIVE_TABLE-0x108000
    image=build(cp[at:at+1400],old['basis'],old['entries'],old['mask'],ids=old['ids'])
    out=bytearray(cp);out[SOURCE_DATA_START:SOURCE_DATA_START+len(image)]=image
    extract_cp(bytes(out));return bytes(out)
