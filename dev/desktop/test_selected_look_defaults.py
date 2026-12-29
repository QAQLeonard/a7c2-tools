"""Preservation of an already saved choice during offline BK4 expansion.

All data is synthetic. This does not exercise a camera's shutdown or save path.
"""
from io import BytesIO
from pathlib import Path
import struct
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT/'src/fl23/vendor'), str(ROOT/'desktop-assets/native-looks')]
try:
    from pmca.backup import (BackupFile, BackupHeader, PropertyTableEntryV4,
                             SubsystemTableEntry)
    from extend_look_defaults import TEMPLATES, extend
finally:
    del sys.path[:2]

SELECTED = 0x02cf0cbb
OLD_CHOICE, RESET = b'\x0a', b'\x02'


def synthetic_bank(fields):
    # Sparse subsystem 02cf with exactly the original property count.
    # An empty bank supplies the untouched second half of the fixture.
    count = 0x1ad9 if fields else 0
    subsystems = 0x2d0 if fields else 0
    groups = bytearray(subsystems * SubsystemTableEntry.size)
    if fields:
        groups[-SubsystemTableEntry.size:] = SubsystemTableEntry.pack(numProperties=count, ptr=0)
    entries = bytearray(PropertyTableEntryV4.pack(attr=0, ptr=0xffffffff) * count)
    offset = BackupHeader.size + len(groups) + len(entries)
    data = bytearray()
    for key, (value, reset) in fields.items():
        assert len(value) == len(reset)
        pos = (key & 0xffff) * PropertyTableEntryV4.size
        entries[pos:pos+PropertyTableEntryV4.size] = PropertyTableEntryV4.pack(
            attr=0x60, ptr=(len(value) << 24) | (offset+len(data)))
        data.extend(value+reset)
    header = BackupHeader.pack(magic=0, cookie=0, writeComp=0, revision=b'BK4\0',
        numSubsystems=subsystems, numProperties=count, dataOffset=offset,
        dataSize=len(data), checksum=0, id1=0, version=b'', region=b'')
    result = bytearray(header) + groups + entries + data
    struct.pack_into('<I', result, 0x20, sum(result))
    return bytes(result)


@pytest.mark.parametrize('initial, final', [(7, 12), (12, 18), (18, 18)])
def test_selected_look_survives_expansion(initial, final):
    fields = {SELECTED: (OLD_CHOICE, RESET)}
    for family, key in enumerate(TEMPLATES):
        width = 1 if family < 3 else 4
        fields[key] = (bytes(width), bytes(width))
        # Each synthetic setting has 13 distinct mode values.
        modes = b''.join(i.to_bytes(width, 'little') for i in range(13))
        fields[key+1] = (modes, bytes(len(modes)))
    ap, cp = synthetic_bank(fields), synthetic_bank({})
    raw, info = extend(ap + bytes(-len(ap) % 4096) + cp, initial)
    saved = BytesIO(raw)
    bank = BackupFile(saved)
    row = next(r for r in info['mapping'] if r['slot'] == initial and r['family'] == 3)
    live, setting = row['live']['key'], row['setting']['key']
    choice = bytes([19 + initial - 7])  # last existing extra slot
    assert bank.getProperty(SELECTED).data == OLD_CHOICE
    original_parameter = bank.getProperty(live)
    bank.setProperty(SELECTED, choice)
    assert bank.getProperty(live) == original_parameter
    bank.setProperty(live, struct.pack('<i', -3))
    bank.setProperty(setting, struct.pack('<13i', *range(-6, 7)))
    assert bank.getProperty(SELECTED).data == choice
    bank.updateChecksum()

    # Re-open the serialized input before expansion and compare every existing
    # value, reset value and property attribute with the resulting bank.
    before = BackupFile(BytesIO(saved.getvalue()))
    expanded, report = extend(saved.getvalue(), final)
    after = BackupFile(BytesIO(expanded))
    selected = after.getProperty(SELECTED)
    assert selected.data == choice and selected.data not in (OLD_CHOICE, RESET)
    assert selected.resetData == RESET
    assert after.getProperty(live).data == struct.pack('<i', -3)
    assert struct.unpack('<13i', after.getProperty(setting).data) == tuple(range(-6, 7))
    for key, prop in before.listProperties():
        assert after.getProperty(key) == prop, hex(key)
    assert len(report['mapping']) == 11 * (final - 6)
    for record in report['mapping']:
        if record['slot'] > initial:
            for side in ('live', 'setting'):
                field = record[side]
                assert after.getProperty(field['key']) == before.getProperty(field['template'])
    assert expanded[report['new_CP_offset']:] == cp
