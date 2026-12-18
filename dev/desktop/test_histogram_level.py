"""DISP histogram page with digital level: offline byte and emulation checks; no USB."""
import hashlib
import json
import os
from pathlib import Path
import struct

import pytest

from looktool import histlevel

ROOT=Path(__file__).resolve().parents[2]
MONITOR=0x20e3914   # scr0132_0001 node visibility for the current DISP page
FINDER=0x20f4508    # viewfinder presenter equivalent
CAPABILITY=0x1b6b224
OBJECT=0x60000000


@pytest.fixture(scope='module')
def ap():
    root=os.environ.get('A7C2_FIRMWARE_ROOT')
    if not root:pytest.skip('Set A7C2_FIRMWARE_ROOT to private official inputs')
    return (Path(root)/'a7c2-2.01/components/appFw.so').read_bytes()


def columns(ap,base,count,width):
    return [[ap[base+i*width+c] for i in range(count)] for c in range(width)]


def visibility(program,split=False):
    """Run Sony's two presenter lookups for every node and DISP value."""
    from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE
    from unicorn.arm64_const import UC_ARM64_REG_X0,UC_ARM64_REG_X1,UC_ARM64_REG_X30,UC_ARM64_REG_SP,UC_ARM64_REG_PC
    cpu=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    for start,end in ((0x20e3000,0x20e4000),(0x20f4000,0x20f5000),(0x1b6b000,0x1b6c000),
                      (0x4135000,0x413a000),(0x413c000,0x4140000)):
        cpu.mem_map(start,end-start);cpu.mem_write(start,program[start:end])
    # GOT slots hold relocated table addresses; rodata VA equals the file offset.
    cpu.mem_map(0x5b67000,0x1000);cpu.mem_write(0x5b67b00,struct.pack('<Q',histlevel.FINDER_TABLE))
    cpu.mem_map(0x5b9a000,0x1000);cpu.mem_write(0x5b9a058,struct.pack('<Q',histlevel.MONITOR_TABLE))
    cpu.mem_map(OBJECT,0x50000);cpu.mem_map(0x70000000,0x10000);cpu.mem_map(0x7f000000,0x1000)
    calls=[]
    def capability(u,at,size,data):
        calls.append(u.reg_read(UC_ARM64_REG_X0))
        u.reg_write(UC_ARM64_REG_X0,int(split));u.reg_write(UC_ARM64_REG_PC,u.reg_read(UC_ARM64_REG_X30))
    cpu.hook_add(UC_HOOK_CODE,capability,begin=CAPABILITY,end=CAPABILITY)
    def run(fn,field,mode,count):
        cpu.mem_write(OBJECT,bytes(0x50000));cpu.mem_write(OBJECT+field,struct.pack('<I',mode))
        rows=[]
        for node in range(count):
            cpu.reg_write(UC_ARM64_REG_X0,OBJECT);cpu.reg_write(UC_ARM64_REG_X1,node)
            cpu.reg_write(UC_ARM64_REG_SP,0x70008000);cpu.reg_write(UC_ARM64_REG_X30,0x7f000000)
            cpu.emu_start(fn,0x7f000000,count=200)
            assert cpu.reg_read(UC_ARM64_REG_PC)==0x7f000000 and cpu.reg_read(UC_ARM64_REG_SP)==0x70008000
            rows.append(cpu.reg_read(UC_ARM64_REG_X0)&0xff)
        return rows
    # Old fields: monitor +0x3c240 (0..5), viewfinder +0x38708 (0..3). Split
    # still fields, reached only with the capability: +0x4a8a8 and +0x390a8.
    if split:
        result=dict(monitor={m:run(MONITOR,0x4a8a8,m,histlevel.MONITOR_NODES) for m in range(7)},
                    finder={m:run(FINDER,0x390a8,m,histlevel.FINDER_NODES) for m in range(8)})
    else:
        result=dict(monitor={m:run(MONITOR,0x3c240,m,histlevel.MONITOR_NODES) for m in range(6)},
                    finder={m:run(FINDER,0x38708,m,histlevel.FINDER_NODES) for m in range(4)})
    assert set(calls)<={0x3a7,0x3aa}
    return result


def test_patch_is_eight_bytes_reversible_and_guarded(ap):
    assert not histlevel.active(ap)
    target=histlevel.patch(ap)
    assert histlevel.active(target) and histlevel.patch(target)==target and histlevel.patch(target,False)==ap
    assert len(target)==len(ap)
    changed=[i for at,old,_ in histlevel.WINDOWS+histlevel.MENU_WINDOWS for i in range(at,at+len(old)) if ap[i]!=target[i]]
    assert changed==[0x413513a,0x413cb7a,0x5a1c710,0x5a1c711,0x5a1c712,0x5a239d8,0x5a239d9,0x5a239da]
    assert sum(a!=b for a,b in zip(ap[0x4130000:0x5a30000],target[0x4130000:0x5a30000]))==8
    for at,_,new in histlevel.MENU_WINDOWS:assert struct.unpack('<I',target[at:at+4])==(histlevel.COMBINED_LABEL,)
    partial=bytearray(ap);at,old,new=histlevel.WINDOWS[0];partial[at:at+1]=new
    with pytest.raises(ValueError,match='Incomplete'):histlevel.patch(bytes(partial))
    foreign=bytearray(ap);foreign[histlevel.WINDOWS[1][0]]=0x1b
    with pytest.raises(ValueError,match='conflicts'):histlevel.patch(bytes(foreign))
    moved=bytearray(ap);moved[0x20e39ac]^=1
    with pytest.raises(ValueError,match='DISP code differs'):histlevel.patch(bytes(moved))
    table=bytearray(ap);table[histlevel.MONITOR_TABLE+5*0x27+4]=0
    with pytest.raises(ValueError,match='histogram&level column'):histlevel.patch(bytes(table))


def test_sony_combined_column_is_histogram_plus_level_only(ap):
    monitor=columns(ap,histlevel.MONITOR_TABLE,histlevel.MONITOR_NODES,5)
    finder=columns(ap,histlevel.FINDER_TABLE,histlevel.FINDER_NODES,8)
    assert [i for i in range(histlevel.MONITOR_NODES) if monitor[4][i]!=monitor[3][i]]==[6]
    assert [i for i in range(histlevel.FINDER_NODES) if finder[4][i]!=finder[3][i]]==[5]
    # Histogram nodes (incl. the touch-function variants) stay visible.
    assert all(monitor[4][i]==monitor[3][i]==1 for i in (0x27,0x28,0x29,0x2a))
    assert all(finder[4][i]==finder[3][i]==1 for i in (0x1b,0x1c))


def test_presenters_switch_only_the_histogram_page_to_the_combined_column(ap):
    monitor=columns(ap,histlevel.MONITOR_TABLE,histlevel.MONITOR_NODES,5)
    finder=columns(ap,histlevel.FINDER_TABLE,histlevel.FINDER_NODES,8)
    before=visibility(ap);after=visibility(histlevel.patch(ap))
    # Old enum order: all info, no info, histogram, level, (monitor) for viewfinder, monitor off.
    assert before['monitor']==dict(zip(range(6),(monitor[0],monitor[1],monitor[3],monitor[2],[1]*histlevel.MONITOR_NODES,monitor[1])))
    assert before['finder']==dict(zip(range(4),(finder[0],finder[1],finder[3],finder[2])))
    assert after['monitor'][2]==monitor[4] and after['finder'][2]==finder[4]
    for name,modes in after.items():
        for mode,rows in modes.items():
            changed=[i for i,(a,b) in enumerate(zip(before[name][mode],rows)) if a!=b]
            assert changed==([histlevel.MONITOR_LEVEL_NODE] if name=='monitor' else [histlevel.FINDER_LEVEL_NODE])*(mode==2)


def test_patched_old_page_matches_sonys_own_split_histogram_level_page(ap):
    target=histlevel.patch(ap)
    old=visibility(target);split=visibility(target,split=True)
    assert old['monitor'][2]==split['monitor'][4] and old['finder'][2]==split['finder'][4]
    assert visibility(ap,split=True)==split


def test_factory_reference_restores_the_original_bytes(ap):
    reference=json.loads((ROOT/'src/looks/assets/factory-layout-2.01.json').read_text(encoding='utf-8'))
    regions={row['offset']:row for row in reference['programs']['appFw.so']['regions']}
    for at,old,_ in histlevel.WINDOWS+histlevel.MENU_WINDOWS:
        assert regions[at]['bytes']==len(old) and regions[at]['sha256']==hashlib.sha256(ap[at:at+len(old)]).hexdigest()


def test_composition_owns_bytes_without_overlapping_other_ap_features(ap):
    from desktopapp.firmwarefeatures import Composition,options
    from looktool import voicelock
    import boot_sound,targeted_sound
    assert options({})['histogram_level'] is False and options(dict(histogram_level=True))['histogram_level']
    composition=Composition({'appFw.so':ap})
    composition.apply('sound-loader',{'appFw.so':boot_sound.patch(ap,targeted_sound.windows(ap))})
    composition.apply('voice-disable',{'appFw.so':voicelock.patch(composition.current['appFw.so'])})
    composition.apply('histogram-level',{'appFw.so':histlevel.patch(composition.current['appFw.so'])})
    assert composition.rows[-1]==dict(feature='histogram-level',changed_bytes=8)
    with pytest.raises(ValueError,match='功能写入冲突'):
        clash=bytearray(composition.current['appFw.so']);clash[histlevel.WINDOWS[0][0]]=0x28
        composition.apply('other',{'appFw.so':bytes(clash)})
