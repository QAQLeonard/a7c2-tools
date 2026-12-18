"""Public slot selection and removal of the optional group-only controller."""
import struct

import pytest

from desktopapp import firmwarefeatures, firmwareprecapture


def test_public_look_default_is_twelve_slots():
    features = firmwarefeatures.options(dict(custom_looks=True))
    assert features['custom_slots'] == 12
    assert not features['precapture']


@pytest.mark.parametrize('slots', [6, 12, 18])
def test_explicit_slot_selection_reaches_feature_plan(slots):
    features = firmwarefeatures.options(dict(custom_looks=True, custom_slots=slots))
    assert features['custom_slots'] == slots


@pytest.mark.parametrize('slots', [0, 7, 19, True])
def test_slot_selector_rejects_unsupported_values(slots):
    with pytest.raises(ValueError):
        firmwarefeatures.options(dict(custom_looks=True, custom_slots=slots))


def test_extra_slots_require_the_fixed_look_source():
    with pytest.raises(ValueError):
        firmwarefeatures.options(dict(custom_looks=False, custom_slots=12))
    with pytest.raises(ValueError):
        firmwarefeatures.options(dict(custom_looks=True, fixed_looks=False, custom_slots=18))


@pytest.mark.parametrize('version,enabled', [('3.20', False), ('4.20', True)])
def test_precapture_follows_the_output_family(version, enabled):
    features = firmwarefeatures.options(dict(custom_looks=True, update_version=version),
        existing_precapture=True)
    assert features['precapture'] is enabled


def test_public_removal_keeps_the_model_constructor_chain_and_other_bytes():
    from keystone import Ks, KS_ARCH_ARM, KS_MODE_THUMB
    ap = bytearray(8192)
    ap[:16] = b'\x7fELF\x02\x01\x01' + bytes(9)
    struct.pack_into('<HHIQQQIHHHHHH', ap, 16,
        3, 183, 1, 0, 64, 0, 0, 64, 56, 1, 64, 0, 0)
    struct.pack_into('<II6Q', ap, 64, 1, 5, 4096, 0x51A6000, 0x51A6000, 4096, 4096, 4096)
    position = 4096 + firmwareprecapture.ENTRY - 0x51A6000
    original = bytes.fromhex('fd7bbfa9fd03009174d812970000009000803891410080d2a6dd1297fd7bc1a8c0035fd6')
    ap[position:position + len(original)] = original
    ap[position + 64:position + 64 + len(firmwareprecapture.LIBRARY)] = firmwareprecapture.LIBRARY
    cp = bytearray(0x4B66F4 - 0x108000 + 4)
    for offset, data in ((0xCCE4, '100012e30300001a'), (0xA97C, '30109fe50000a0e3'),
                         (0xACF4, 'f0412de918d04de2')):
        cp[offset:offset + 8] = bytes.fromhex(data)
    assembler = Ks(KS_ARCH_ARM, KS_MODE_THUMB)
    cp[-4:] = bytes(assembler.asm('bl 0xc2f780', 0x4B66F4)[0])
    current = {'appFw.so': bytes(ap), 'cpapp-b.bin': bytes(cp)}
    changes, report = firmwareprecapture.remove(current)
    assert len(changes['appFw.so']) == len(ap)
    assert changes['appFw.so'][:position] == ap[:position]
    end = position + 64 + len(firmwareprecapture.LIBRARY)
    assert changes['appFw.so'][end:] == ap[end:]
    assert not firmwareprecapture.present(changes['appFw.so'])
    assert report['removed_modules'] == list(firmwareprecapture.MODULES)
    assert firmwareprecapture.remove(changes)[0] == {}
    assert current == {'appFw.so': bytes(ap), 'cpapp-b.bin': bytes(cp)}
