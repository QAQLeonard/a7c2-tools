"""Optional /2 identity and cold-source consistency; no device access."""
import base64
import copy
import json
import struct

import pytest
from desktopapp import cameraapi, iconprotocol
from looktool import fixedbank, lookfile, iconfile
from test_editrecipe import recipe


def document(full=True, artwork=False):
    result=dict(schema=lookfile.FULL_SCHEMA if full else lookfile.SCHEMA,
                name='Identity',target=lookfile.TARGET,base='ST',
                table_format=lookfile.FORMAT,table_base64=base64.b64encode(bytes(1215)).decode())
    if full:result['edit_native']=recipe()
    if artwork:result['menu_icon']=iconfile.from_mask(bytes([255])*494)
    return result


@pytest.mark.parametrize('full',[False,True])
@pytest.mark.parametrize('artwork',[False,True])
@pytest.mark.parametrize('identity',['N',' nc ','K400','5207'])
def test_identity_only_extends_color_body(full,artwork,identity):
    old=document(full,artwork);new=copy.deepcopy(old);new['id']=identity
    before=copy.deepcopy(new)
    old_packet=cameraapi.look_payload(old);new_packet=cameraapi.look_payload(new)
    if artwork:
        old_color,old_masks=iconprotocol.unpack(old_packet)
        new_color,new_masks=iconprotocol.unpack(new_packet)
        assert old_masks==new_masks
        assert struct.unpack_from('<I',new_packet,8)[0]==len(new_color)
    else:old_color,new_color=old_packet,new_packet
    assert new_color==old_color+identity.strip().upper().encode('ascii').ljust(4,b'\0')
    assert len(new_packet)==len(old_packet)+4
    assert new==before


@pytest.mark.parametrize('identity',['','ABCDE','A-B','相机',None,12,'N\0C'])
def test_invalid_present_identity_is_not_silently_dropped(identity):
    doc=document();doc['id']=identity
    with pytest.raises(ValueError,match='id'):cameraapi.look_payload(doc)


def test_file_roundtrip_normalizes_only_optional_identity(tmp_path):
    doc=document();doc['id']=' k400 '
    path=tmp_path/'look.a7look';path.write_text(json.dumps(doc),encoding='utf-8')
    assert lookfile.read(path)==dict(doc,id='K400')
    emitted=lookfile.write(tmp_path/'out.a7look',doc['name'],bytes(1215),method='fixture',
                           attribution='test',edit_native=doc['edit_native'],id=' nc ')
    assert emitted['schema']==lookfile.FULL_SCHEMA and emitted['id']=='NC'
    del doc['id'];path.write_text(json.dumps(doc),encoding='utf-8')
    assert lookfile.read(path)==doc


def native_record():
    from test_photoformat import curve
    record=bytearray(fixedbank.FIXED_RECORD+4)
    record[912:912+14*576]=curve()*14
    return bytes(record)


def bank():
    record=native_record()
    entries=[(bytes([i])*1215,record,0) for i in range(6)]
    return fixedbank.build(bytes(1400),bytes(fixedbank.BASIS_BYTES),entries,63,
                           ids=['NC','CC','NN','AS','RP','RN'])


def test_disk_replace_and_cold_copy_keep_identity_with_color():
    disk=bank();running=bytes(bytearray(disk));old=fixedbank.parse(disk)
    replacement=(bytes([15])*1215,old['entries'][1][1],0)
    disk=fixedbank.replace(disk,{2:replacement},ids={2:' k400 '})
    current=fixedbank.parse(running);pending=fixedbank.parse(disk)
    assert current['ids'][1]=='CC' and current['entries'][1][0]==bytes([1])*1215
    assert pending['ids'][1]=='K400' and pending['entries'][1][0]==bytes([15])*1215
    for index in (0,2,3,4,5):
        at=fixedbank.SLOTS_OFFSET+index*fixedbank.SLOT_STRIDE
        assert running[at:at+fixedbank.SLOT_STRIDE]==disk[at:at+fixedbank.SLOT_STRIDE]
    assert len(disk)==len(running)
    running=bytes(bytearray(disk))  # Existing whole-image boot copy.
    assert fixedbank.parse(running)['ids']==pending['ids']
    anonymous=fixedbank.replace(disk,{2:replacement})
    assert fixedbank.parse(anonymous)['ids']==['NC',None,'NN','AS','RP','RN']


def test_native_refresh_preserves_ids_and_all_slot_records():
    from looktool.fixedregion import SOURCE_DATA_START
    from looktool.fixedlayout import ROOT_VA,DATA_START,DATA_BYTES
    raw=bank();cp=bytearray(SOURCE_DATA_START+len(raw))
    cp[SOURCE_DATA_START:]=raw
    struct.pack_into('<2I',cp,ROOT_VA-0x108000,DATA_START,DATA_BYTES)
    native_at=fixedbank.NATIVE_TABLE-0x108000
    cp[native_at:native_at+1400]=bytes([23])*1400
    refreshed=fixedbank.refresh_native(bytes(cp))
    new=fixedbank.parse(fixedbank.extract_cp(refreshed))
    assert new['ids']==fixedbank.parse(raw)['ids']
    assert refreshed[SOURCE_DATA_START+fixedbank.SLOTS_OFFSET:]==raw[fixedbank.SLOTS_OFFSET:]
    assert refreshed[:SOURCE_DATA_START]==bytes(cp[:SOURCE_DATA_START])


def test_static_migration_attaches_ids_without_changing_records():
    from looktool import six
    cp=bytearray(0x1140b80);record=native_record()
    size=1920+6*len(record)
    struct.pack_into('<4I',cp,0xa000,0x33465041,1,size,63)
    for i in range(6):
        at=1920+i*len(record)
        struct.pack_into('<4I',cp,0xa020+i*16,at,len(record),0,0)
        cp[0xa000+at:0xa000+at+len(record)]=record
        grid=six.TABLE_FILE+32+i*1215
        cp[grid:grid+1215]=bytes([i])*1215
    anonymous=fixedbank.from_cp(cp)
    identified=fixedbank.from_cp(cp,ids=['NC','CC','NN','AS','RP','RN'])
    assert fixedbank.parse(identified)['entries']==fixedbank.parse(anonymous)['entries']
    assert fixedbank.parse(identified)['ids']==['NC','CC','NN','AS','RP','RN']
    assert len(identified)==len(anonymous)


def test_post_reload_slot_comparison_keeps_selected_identity():
    from looktool import fixedbankcode,device_layout
    from looktool.fixedregion import SOURCE_CODE_START,SOURCE_DATA_START
    code,patches,_=fixedbankcode.generate()
    cp=bytearray(0x1140b80)
    cp[SOURCE_CODE_START:SOURCE_CODE_START+len(code)]=code
    for at,data in patches.items():cp[at:at+len(data)]=data
    struct.pack_into('<2I',cp,fixedbank.ROOT_VA-0x108000,fixedbank.DATA_START,fixedbank.DATA_BYTES)
    raw=bank();cp[SOURCE_DATA_START:SOURCE_DATA_START+len(raw)]=raw
    original=bytes(cp);entry=fixedbank.parse(raw)['entries'][1]
    later=fixedbank.replace_cp(original,fixedbank.replace(raw,{2:entry},ids={2:'K400'}))
    assert device_layout.same_selected_programs({'appFw.so':b'AP','cpapp-b.bin':original},
        {'appFw.so':b'AP','cpapp-b.bin':later},1)
    assert not device_layout.same_selected_programs({'appFw.so':b'AP','cpapp-b.bin':original},
        {'appFw.so':b'AP','cpapp-b.bin':later},2)


def test_consumer_windows_exclude_padding_but_keep_every_live_veneer():
    from looktool import fixedbankcode
    code,whole,info=fixedbankcode.generate()
    _,active,_=fixedbankcode.consumer_windows()
    for row in info['veneers'].values():
        at=row['address']-fixedbankcode.BASE
        assert len(active[at])==row['bytes']
        origin=fixedbankcode.START if row['address']<fixedbankcode.END else fixedbankcode.CHECKER
        assert active[at]==whole[origin-fixedbankcode.BASE][row['address']-origin:row['address']-origin+row['bytes']]
    # This region was explicitly retired by the look builder and is now owned
    # by the 4.11 pre-capture forwarders. A color update must leave it alone.
    assert all(not(at<=0xc2f600-fixedbankcode.BASE<at+len(raw))for at,raw in active.items())
    assert sum(map(len,active.values()))<sum(map(len,whole.values()))
