"""Extend fixed-bank color consumers inside their declared CP source extent."""
import struct
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from keystone import Ks,KS_ARCH_ARM,KS_MODE_ARM,KS_MODE_THUMB,KS_MODE_V8

BASE=0x108000
CODE=0x2700000
SOURCE=0xa400
SOURCE_END=0x20000

# Exact retained full7 grid instructions at their audited entry windows.
# The surrounding4.11 pre-capture text is deliberately not reconstructed.
GRID_WINDOWS={
    0xb274a2:bytes.fromhex('052b1ad8d9f804309b79'),
    0xb27528:bytes.fromhex('0528e3d8d9f80400'),
    0xb27f82:bytes.fromhex('052a0ed80e98806890f88821'),
    0xb274b4:bytes.fromhex('a3f1f90340f22002'),
}


def build(cp,code_bytes):
    from looktool import fixedbank,fixedbankcode,hooks
    from looktool.fixedlayout import DATA_START
    cp=bytes(cp);target=bytearray(cp);changes=[];helpers=[]
    original,_,layout=fixedbankcode.generate()
    if cp[SOURCE:SOURCE+len(original)]!=original:
        raise ValueError('Fixed consumer prefix differs from the current six-slot source')
    slots=fixedbank.parse(fixedbank.extract_cp(cp))['count']
    if not 7<=slots<=18:raise ValueError('Build the complete7..18-record cold source first')
    extra=slots-6
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB);decoder.detail=True
    assembler=Ks(KS_ARCH_ARM,KS_MODE_THUMB|KS_MODE_V8)
    cursor=(code_bytes+3)&~3

    def file_at(address):
        return SOURCE+address-CODE if address>=CODE else address-BASE

    def read(address,size):
        at=file_at(address);return cp[at:at+size]

    def asm(lines,address):
        return bytes(assembler.asm(';'.join(lines),address)[0])

    def jump(address,label):
        return [f'ldr.w pc,{label}','.align 2',f'{label}: .word {address|1}']

    def extra_gate(reg):
        return [f'cmn.w {reg},#{extra}'if reg=='ip'else f'cmn {reg},#{extra}',
                ('beq'if slots==7 else'bhs')+' seventh']

    def extra_index(reg):
        # The original decode is wire-249. Extra wires248..237 map to
        # indices6..17 as5-decoded; wire255's index6 stays on the native path.
        return [f'mov.w {reg},#6'if reg=='ip'else f'movs {reg},#6']if slots==7 else[f'rsb.w {reg},{reg},#5']

    def patch(address,before,after,name):
        at=file_at(address)
        if len(before)!=len(after)or cp[at:at+len(before)]!=before:
            raise ValueError('Seventh-slot consumer source differs at '+hex(address))
        changes.append(dict(name=name,address=address,offset=at,before=before.hex(),after=after.hex()))
        target[at:at+len(after)]=after

    def emit(name,lines):
        nonlocal cursor
        address=CODE+cursor;payload=asm(lines,address);at=SOURCE+cursor
        if at+len(payload)>SOURCE_END:raise ValueError('Seventh-slot helpers exceed declared code source')
        if any(cp[at:at+len(payload)]):raise ValueError('Seventh-slot code source has another occupant')
        patch(address,cp[at:at+len(payload)],payload,name+'_helper')
        helpers.append(dict(name=name,address=address,bytes=len(payload)))
        cursor=(cursor+len(payload)+3)&~3
        return address

    def instructions(address,size):return list(decoder.disasm(read(address,size),address))

    def comparison(address,size,reg):
        found=[i for i in instructions(address,size)if i.mnemonic in ('cmp','cmp.w')
               and len(i.operands)==2 and i.reg_name(i.operands[0].reg)==reg and i.operands[1].imm==5]
        if len(found)!=1:raise ValueError('Expected one current slot-limit comparison in '+hex(address))
        return found[0]

    # Original decode yields negative indices for extra wires below249.
    # Original249..254 and255's invalid index6 keep their old branches.
    for name in ['matrix','primary_chroma','secondary_chroma']:
        row=layout['labels'][name];cmp=comparison(row['address'],row['bytes'],'ip')
        branch=instructions(cmp.address+cmp.size,4)[0]
        if cmp.size!=4 or branch.mnemonic!='bhi':raise ValueError('Native fixed-color limit differs')
        helper=emit(name,[*extra_gate('ip'),'cmp.w ip,#5',f'b.w {branch.address}',
            'seventh:',*extra_index('ip'),f'b.w {branch.address+branch.size}'])
        patch(cmp.address,cmp.bytes,asm([f'b.w {helper}'],cmp.address),name+'_slot7')

    for name,reg in [('gamma_selector','r1'),('profile_changed','r0')]:
        row=layout['labels'][name];cmp=comparison(row['address'],row['bytes'],reg)
        branch=instructions(cmp.address+cmp.size,4)[0]
        if cmp.size+branch.size!=4 or branch.mnemonic!='bhi':raise ValueError('Native selector limit differs')
        native=branch.operands[0].imm
        helper=emit(name,[*extra_gate(reg),f'cmp {reg},#5',
            'bls old_valid',f'b.w {native}','old_valid:',f'b.w {branch.address+branch.size}',
            'seventh:',*extra_index(reg),f'b.w {branch.address+branch.size}'])
        patch(cmp.address,read(cmp.address,4),asm([f'b.w {helper}'],cmp.address),name+'_slot7')

    # Low legacy grid code stays in its original extents. Absolute jumps
    # cross the Thumb branch range without borrowing a live register or LR.
    def low_gate(name,address,size,reg):
        cmp=comparison(address,size,reg);items=instructions(cmp.address,24)
        branch=items[1]
        if branch.mnemonic!='bhi':raise ValueError('Native grid gate differs')
        needed=10 if cmp.address&3 else 8
        span=0;stolen=[]
        for item in items:
            span+=item.size;stolen.append(item)
            if span>=needed:break
        replay=[i.mnemonic+' '+i.op_str for i in stolen[2:]]
        if any(i.mnemonic.startswith('b')for i in stolen[2:]):raise ValueError('Grid gate overlaps another branch')
        resume=cmp.address+span;native=branch.operands[0].imm
        helper=emit(name,[*extra_gate(reg),f'cmp {reg},#5','bhi rejected',
            'b accepted','seventh:',*extra_index(reg),'accepted:',*replay,
            *jump(resume,'resume_word'),'rejected:',*jump(native,'native_word')])
        replacement=asm(jump(helper,'helper_word'),cmp.address)
        replacement+=bytes.fromhex('00bf')*((span-len(replacement))//2)
        patch(cmp.address,read(cmp.address,span),replacement,name+'_slot7')

    low_gate('grid_reader_gate',hooks.HELPER,100,'r3')
    low_gate('grid_update_guard',hooks.HELPER+0x90,0x38,'r0')
    low_gate('grid_switch_bridge',fixedbankcode.CHECKER_END,0x40,'r2')
    # The reader decodes style a second time after the mode gate. Retain its
    # original following MOVW, which the absolute jump occupies too.
    subs=[i for i in instructions(hooks.HELPER,100)if i.mnemonic=='sub.w'and
          i.reg_name(i.operands[0].reg)=='r3'and i.operands[-1].imm==249]
    if len(subs)!=2:raise ValueError('Native grid reader style decoders differ')
    sub=subs[1];following=instructions(sub.address+4,4)[0]
    if sub.address&3 or following.mnemonic!='movw':raise ValueError('Grid index literal boundary differs')
    index_decode=['cmn r3,#1','it eq','moveq r3,#6']if slots==7 else[
        f'cmn r3,#{extra}','blo original_index','rsb.w r3,r3,#5','original_index:']
    helper=emit('grid_reader_index',[sub.mnemonic+' '+sub.op_str,*index_decode,
        following.mnemonic+' '+following.op_str,*jump(sub.address+8,'resume_word')])
    patch(sub.address,read(sub.address,8),asm(jump(helper,'helper_word'),sub.address),'grid_index_slot7')

    for offset in [0x32325c,0x323278,0x9cf404]:
        address=BASE+offset
        maximum=50+slots*2
        patch(address,asm(['cmp r0,#62'],address),asm([f'cmp r0,#{maximum}'],address),'Gamma_mode'+str(maximum))
    row=layout['labels']['profile_changed'];items=instructions(row['address'],row['bytes'])
    cap=[i for i in items if i.mnemonic=='cmp'and i.op_str=='r5, #6']
    if len(cap)!=1:raise ValueError('Native leaving-source scan cap differs')
    address=cap[0].address
    patch(address,asm(['cmp r5,#6','it hi','movhi r5,#6'],address),
          asm([f'cmp r5,#{slots}','it hi',f'movhi r5,#{slots}'],address),'leaving_scan'+str(slots))

    copies=fixedbank.startup_copies(cp)
    code=[row for row in copies if row['destination']==CODE]
    if len(code)!=1 or code[0]['bytes']!=code_bytes:raise ValueError('Existing fixed code copy differs')
    length=code[0]['length_words']
    arm=Ks(KS_ARCH_ARM,KS_MODE_ARM)
    for key,half,mnemonic in [('low',cursor&65535,'movw'),('high',cursor>>16,'movt')]:
        offset=length[key];address=BASE+offset
        payload=bytes(arm.asm(f'{mnemonic} r2,#{half}',address)[0])
        patch(address,cp[offset:offset+4],payload,'code_copy_length')
    result=bytes(target);inverse=bytearray(result)
    for change in reversed(changes):
        at=change['offset'];inverse[at:at+len(bytes.fromhex(change['before']))]=bytes.fromhex(change['before'])
    if bytes(inverse)!=cp:raise ValueError('Seventh-slot consumer inverse differs')
    after=fixedbank.startup_copies(result)
    if [r for r in after if r['destination']!=CODE]!=[r for r in copies if r['destination']!=CODE]:
        raise ValueError('Seventh-slot overlay changed a data/state copy')
    return result,dict(status='BUILT',custom_slots=slots,wire_style=248,
        extra_wire_styles=list(range(255-slots,249)),old_wire_styles=list(range(249,255)),
        sentinel255_preserved=True,helpers=helpers,patches=changes,
        original_code_copy_bytes=code_bytes,code_copy_bytes=cursor,
        remaining_source_bytes=SOURCE_END-SOURCE-cursor,
        existing_function_positions_preserved=True,data_and_state_copies_unchanged=True,
        exact_inverse=True,camera_io=False,native_execution_verified=False)


def canonical(cp):
    """Verify and undo only this overlay in memory for the retained reader."""
    from . import fixedbank,fixedbankcode
    raw=bytes(cp);bank=fixedbank.parse(fixedbank.extract_cp(raw))
    if bank['count']==6:return raw,None
    if not 7<=bank['count']<=18:raise ValueError('Native extra-look consumers are not connected for this count')
    original,_,layout=fixedbankcode.generate()
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB);decoder.detail=True
    row=layout['labels']['matrix']
    reference=original[row['address']-CODE:row['address']-CODE+row['bytes']]
    limits=[i for i in decoder.disasm(reference,row['address'])if i.mnemonic in ('cmp','cmp.w')
        and len(i.operands)==2 and i.reg_name(i.operands[0].reg)=='ip'and i.operands[1].imm==5]
    if len(limits)!=1:raise ValueError('Native extra-look matrix limit differs')
    at=SOURCE+limits[0].address-CODE
    branch=next(decoder.disasm(raw[at:at+4],limits[0].address),None)
    if branch is None or branch.mnemonic!='b.w':raise ValueError('Native extra-look matrix entry missing')
    begin=branch.operands[0].imm-CODE
    copies=[r for r in fixedbank.startup_copies(raw)if r['destination']==CODE]
    if len(copies)!=1:raise ValueError('Native extra-look program copy missing')
    end=copies[0]['bytes']
    if not len(original)<=begin<end<=SOURCE_END-SOURCE or begin&3:
        raise ValueError('Native extra-look code lies outside the copied source')
    before=bytearray(raw)
    before[SOURCE:SOURCE+len(original)]=original
    before[SOURCE+begin:SOURCE+end]=bytes(end-begin)
    for offset,value in GRID_WINDOWS.items():before[offset:offset+len(value)]=value
    thumb=Ks(KS_ARCH_ARM,KS_MODE_THUMB|KS_MODE_V8)
    for offset in [0x32325c,0x323278,0x9cf404]:
        value=bytes(thumb.asm('cmp r0,#62',BASE+offset)[0]);before[offset:offset+len(value)]=value
    arm=Ks(KS_ARCH_ARM,KS_MODE_ARM)
    for key,half,mnemonic in [('low',begin&65535,'movw'),('high',begin>>16,'movt')]:
        offset=copies[0]['length_words'][key]
        before[offset:offset+4]=bytes(arm.asm(f'{mnemonic} r2,#{half}',BASE+offset)[0])
    expected,report=build(bytes(before),begin)
    if expected!=raw:raise ValueError('Native extra-look consumer instructions differ')
    return bytes(before),report
