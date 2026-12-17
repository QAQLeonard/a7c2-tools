"""Disable the reviewed screen-reader gate and clamp its ordinary setters off.

Existing functions keep speech off. No global menu/setter hook or new storage
is added, and no native menu row is changed.
"""
import struct

SETTING=0x02cf0475
TRIGGER=0x02cf13c5
WINDOWS=((0x17b06ec,bytes.fromhex('807e805215eb0e14'),bytes.fromhex('00008052c0035fd6')),
         (0x1c11e20,bytes.fromhex('f303002a'),bytes.fromhex('33008052')),
         (0x2578610,bytes.fromhex('f303012a'),bytes.fromhex('33008052')),
         (0x2b2c1d4,bytes.fromhex('610240b9'),bytes.fromhex('21008052')))
# Issue #101: builds up to 3.11 changed the thirteen mode flags of these five
# option rows from 1 to 2, taking them for screen-reader controls because their
# IDs equal the setting-descriptor ordinals 0x7d0..0x7d4. Sony's own label IDs
# say otherwise: they are White Balance Incandescent and Fluor.: Warm White,
# Cool White, Day White and Daylight, so those presets vanished from the menu.
# They are now only ever written back to their original flags.
WB_PRESET_ROWS=tuple((0x7d0+i,0x59925f0+i*0xb8) for i in range(5))
WB_PRESET_LABELS=(0x0200a575,0x0200a574,0x0200a571,0x0200a573,0x0200a572)
WB_PRESET_WINDOWS=tuple((at+0x2c,b'\1\0'*13,b'\2\0'*13) for _,at in WB_PRESET_ROWS)


def active(ap):
    return any(ap[at:at+len(old)]==new for at,old,new in WINDOWS)


def wb_presets_hidden(ap):
    return any(ap[at:at+len(old)]==new for at,old,new in WB_PRESET_WINDOWS)


def _lcd_color_menu(ap):
    from . import screencolormenu
    return screencolormenu.ap_menu_installed(ap)


def patch(ap,enabled=True):
    """Apply or remove the speech guards; always restore the five WB preset rows."""
    if not enabled and _lcd_color_menu(ap):
        # The LCD colour menu lives in the speech body that the gate makes dead.
        raise ValueError('LCD color menu occupies the disabled speech code; restore the original AP first')
    result=bytearray(ap)
    for (attribute,at),label in zip(WB_PRESET_ROWS,WB_PRESET_LABELS):
        if struct.unpack_from('<3I',ap,at)!=(attribute,attribute,label):
            raise ValueError('White-balance preset menu row differs: '+hex(attribute))
    for at,old,new in WINDOWS+WB_PRESET_WINDOWS:
        if ap[at:at+len(old)] not in (old,new):
            raise ValueError('Voice-guide disable region differs: '+hex(at))
    for at,old,new in WINDOWS:
        result[at:at+len(old)]=new if enabled else old
    for at,old,_ in WB_PRESET_WINDOWS:
        result[at:at+len(old)]=old
    return bytes(result)


def settings(ap,records):
    fields=((SETTING,0x57bb990,0x7d2,b'\1'),(TRIGGER,0x57bb9f0,0x7d5,b'\0'))
    result={}
    for key,at,attribute,value in fields:
        row=struct.unpack_from('<8I',ap,at)
        if row[:3]!=(3,key,0x10000) or row[6]!=attribute or len(records[0][key].data)!=1:
            raise ValueError('Voice-guide setting descriptor differs: '+hex(key))
        result[key]=value
    return result
