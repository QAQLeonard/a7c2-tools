"""Find original Thumb references; source inspection only, no firmware edits."""
import json,struct
from pathlib import Path
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB

TASK=Path('E:/CodexData/a7c2-precapture-20261110')
OUT=TASK/'capture-source-audit-20261113'
raw=Path('P:/a7c2-fl23/firmware/a7c2-2.01/components/cpapp-b.bin').read_bytes()
BASE=0x108000
md=Cs(CS_ARCH_ARM,CS_MODE_THUMB);md.skipdata=True

def show(lo,hi):
    return '\n'.join(f'{a:08x} {m:9} {o}' for a,s,m,o in md.disasm_lite(raw[lo-BASE:hi-BASE],lo))

def callers(target):
    found=[]
    for off in range(0,min(len(raw)-4,0xc80000-BASE),2):
        h1,h2=struct.unpack_from('<HH',raw,off)
        if h1&0xf800!=0xf000 or h2&0xd000!=0xd000:continue
        s=(h1>>10)&1;j1=(h2>>13)&1;j2=(h2>>11)&1
        imm=(s<<24)|((1^(j1^s))<<23)|((1^(j2^s))<<22)|((h1&0x3ff)<<12)|((h2&0x7ff)<<1)
        if s:imm-=1<<25
        if off+BASE+4+imm==target:found.append(off+BASE)
    return found

if __name__=='__main__':
    hits=[]
    # Decode every aligned candidate, avoiding synchronization loss in data.
    for off in range(0,min(len(raw)-4,0xc80000-BASE),2):
        h1,h2=struct.unpack_from('<HH',raw,off)
        if h1&0xfbf0!=0xf240:continue
        imm=((h1&15)<<12)|(((h1>>10)&1)<<11)|(((h2>>12)&7)<<8)|(h2&255)
        if imm in (0x2210,0x220c,0x2208):hits.append(off+BASE)
    calls=callers(0xb36e16)
    (OUT/'sync-mode-references.txt').write_text('\n\n'.join(['MOVW candidates']+[show(a-24,a+80) for a in hits]+['Getter callers']+[show(a-36,a+36) for a in calls]),encoding='utf-8')
    print(json.dumps(dict(movw=list(map(hex,hits)),getter_calls=list(map(hex,calls)))))
