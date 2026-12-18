"""Optional A7C II 2.01 DISP page: histogram and digital level together.

The shooting presenters already decide every layout node's visibility per DISP
page from Sony data tables. Monitor rows have five columns (all info, no info,
level, histogram, histogram&level) and viewfinder rows eight (the same five
plus custom 1-3). The A7C II keeps the older DISP enums, whose histogram page
reads the histogram column; Sony's combined column is only reached by the
split still/movie DISP capability, which this body does not report. In that
column only the digital-level node differs from the histogram column.

The change retargets the old histogram case in both jump tables to Sony's own
combined-column load and relabels the two DISP-setting rows with Sony's
existing "Histogram&Level" string. No code, layout geometry, DISP enum, stored
setting value or histogram/level detection predicate changes, so disabling
restores the original bytes exactly.
"""
import struct

MONITOR_JUMP=0x4135138     # old disp_mode_shoot_monitor 0..5, base 0x20e3974
FINDER_JUMP=0x413cb78      # old disp_mode_shoot_finder 0..3, base 0x20f4574
MONITOR_TABLE=0x41388d0    # 565 monitor nodes x 5 columns
FINDER_TABLE=0x413f040     # 383 viewfinder nodes x 8 columns
MONITOR_NODES=565
FINDER_NODES=383
MONITOR_LEVEL_NODE=6
FINDER_LEVEL_NODE=5
HISTOGRAM_LABEL=0x0204e0bc
COMBINED_LABEL=0x021c6e3b
# DISP setting rows (attribute id, file offset): monitor 0xb7d, finder 0xb76.
MENU_ROWS=((0xb7d,0x5a1c708),(0xb76,0x5a239d0))

WINDOWS=((MONITOR_JUMP+2,b'\x28',b'\x0a'),  # 0x20e3a14 -> 0x20e399c
         (FINDER_JUMP+2,b'\x24',b'\x18'))   # 0x20f4604 -> 0x20f45d4
MENU_WINDOWS=tuple((at+8,struct.pack('<I',HISTOGRAM_LABEL),struct.pack('<I',COMBINED_LABEL)) for _,at in MENU_ROWS)
# Reader code, the combined-column loads and the untouched jump-table entries.
CONTEXT=(
    (0x20e3950,bytes.fromhex('a14242b93f14007128070054800201d000e0049100486138610000102088208b00001fd6')),
    (0x20e399c,bytes.fromhex('a1d501f0730a138b212c40f93300138b60124039')),
    (0x20f4544,bytes.fromhex('830a47b97f0c0071280300544202019080d301f042e02d91617e4093008045f942486338630000106288228b40001fd6')),
    (0x20f45d4,bytes.fromhex('010c018b20104039f5ffff17')),
    (MONITOR_JUMP,bytes.fromhex('1e2d')),(MONITOR_JUMP+3,bytes.fromhex('23322d')),
    (MONITOR_JUMP+8,bytes.fromhex('14231e1900052300')),
    (FINDER_JUMP,bytes.fromhex('1b1e')),(FINDER_JUMP+3,bytes.fromhex('21')),
    (FINDER_JUMP+4,bytes.fromhex('0e1117140b000508')),
)


def _columns(ap,base,count,width,level):
    rows=[ap[base+i*width:base+(i+1)*width] for i in range(count)]
    if any(set(row)-{0,1} for row in rows):raise ValueError('DISP visibility table differs at '+hex(base))
    # Combined column = histogram column plus the level node only.
    if [i for i,row in enumerate(rows) if row[4]!=row[3]]!=[level]:
        raise ValueError('DISP histogram&level column differs at '+hex(base))
    if rows[level][2:5]!=b'\1\0\1':raise ValueError('Digital-level visibility differs at '+hex(base))


def check(ap):
    for at,expected in CONTEXT:
        if ap[at:at+len(expected)]!=expected:raise ValueError('A7C II 2.01 DISP code differs at '+hex(at))
    _columns(ap,MONITOR_TABLE,MONITOR_NODES,5,MONITOR_LEVEL_NODE)
    _columns(ap,FINDER_TABLE,FINDER_NODES,8,FINDER_LEVEL_NODE)
    for attribute,at in MENU_ROWS:
        if struct.unpack_from('<2I',ap,at)!=(attribute,attribute):
            raise ValueError('DISP setting row differs: '+hex(attribute))


def active(ap):
    check(ap)
    states=[]
    for at,old,new in WINDOWS+MENU_WINDOWS:
        current=ap[at:at+len(old)]
        if current not in (old,new):raise ValueError('Histogram&level region conflicts at '+hex(at))
        states.append(current==new)
    if len(set(states))!=1:raise ValueError('Incomplete histogram&level change at '+hex(WINDOWS[0][0]))
    return states[0]


def patch(ap,enabled=True):
    active(ap)
    result=bytearray(ap)
    for at,old,new in WINDOWS+MENU_WINDOWS:result[at:at+len(old)]=new if enabled else old
    return bytes(result)
