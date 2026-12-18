"""Initialize hidden FL2/FL3 Fade once while retaining existing adjustments."""
from collections import namedtuple
import copy
import struct
import pytest
from looktool import devicesettings
from desktopapp import usbsettings

Property = namedtuple('Property', 'attr data')


@pytest.fixture
def source():
    ap = bytearray(0x57c7700)
    records = [{}, {}]
    for base, key, attribute in ((0x02cf1287, 0x02cf12a8, 0x1565),
                                  (0x02cf1289, 0x02cf1352, 0x1566)):
        struct.pack_into('<Q4IQ', ap, 0x57c6708 + (attribute - 0x14e9) * 32,
                         attribute, 0, key, 0x40000, 0, 0)
        records[0][base] = Property(0x60, b'\0')
        records[0][key] = Property(0x60, bytes(4))
    return ap, records


def test_initial_fade_matches_patched_reset_default(source):
    ap, records = source
    assert devicesettings.fl23_initial_fields(ap, records) == {
        0x02cf12a8: struct.pack('<I', 1), 0x02cf1352: struct.pack('<I', 1)}


@pytest.mark.parametrize('value', [0, 1, 3])
def test_enabled_presets_retain_all_existing_fade_values(source, value):
    ap, records = source
    records[0][0x02cf1287] = Property(0x60, b'\x0a')
    records[0][0x02cf1289] = Property(0x60, b'\x0b')
    for key in (0x02cf12a8, 0x02cf1352):
        records[0][key] = Property(0x60, struct.pack('<I', value))
    assert devicesettings.fl23_initial_fields(ap, records) == {}


def test_hidden_nonzero_adjustments_are_retained(source):
    ap, records = source
    records[0][0x02cf12a8] = Property(0x60, struct.pack('<I', 2))
    assert devicesettings.fl23_initial_fields(ap, records) == {0x02cf1352: struct.pack('<I', 1)}


def test_preflash_entry_includes_fade_fields(source, monkeypatch):
    ap, records = source
    monkeypatch.setattr('looktool.device_layout.structural_ap', lambda ap: None)
    fields = usbsettings.plan({'fl23': True}, ap, records, records)
    assert fields == {0x02cf1287: b'\x0a', 0x02cf1289: b'\x0b',
                      0x02cf12a8: struct.pack('<I', 1), 0x02cf1352: struct.pack('<I', 1)}


def test_conflicting_descriptor_is_rejected(source):
    ap, records = source
    ap[0x57c6708 + (0x1565 - 0x14e9) * 32] ^= 1
    with pytest.raises(ValueError, match='descriptor'):
        devicesettings.fl23_initial_fields(ap, records)


def test_unsaved_fade_is_preserved(source):
    ap, records = source
    saved = copy.deepcopy(records)
    saved[0][0x02cf12a8] = Property(0x60, struct.pack('<I', 2))
    assert devicesettings.fl23_initial_fields(ap, records, saved) == {0x02cf1352: struct.pack('<I', 1)}
