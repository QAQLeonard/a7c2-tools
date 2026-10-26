"""Original target menu-property conversion to command6c, offline only.

Execute original getter and converter instructions. Lock acquisition/release,
notification allocation and transport remain explicit boundaries. In particular,
the converter's command6c is not the experimental command4172 CP sender.
"""
import argparse
import hashlib
import json
import struct
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE
from unicorn import arm64_const as R

from support.native_menu import AP_SHA, TIMES, native_rows

STACK, STOP = 0x30000000, 0x40000000
GETTERS = (0x2867cd4, 0x2867cfc, 0x2867d24,
           0x286824c, 0x2868db4, 0x2868ddc)
SEND, LOGGER = 0x36e9048, 0x36e9310


def audit(raw):
    if hashlib.sha256(raw).hexdigest() != AP_SHA:
        raise ValueError('Unsupported original target AP')
    u = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    pages = set()

    def map_page(at):
        page = at & ~4095
        if page not in pages:
            u.mem_map(page, 4096)
            pages.add(page)

    spans = ((0x2dfd624, 0x5b0), (0x4b91770, 0x3e),
             *((at, 20) for at in GETTERS),
             (0x1bf7ff4, 0x34), (0x1bf80e8, 0x34), (0x1bf81dc, 0x34))
    for at, size in spans:
        for page in range(at & ~4095, (at + size + 4095) & ~4095, 4096):
            map_page(page)
        u.mem_write(at, raw[at:at + size])
    for at in (STACK, STACK + 4096, STOP):
        map_page(at)
    boundaries = set()
    reached = []

    def boundary(cpu, at, size, _):
        if at in boundaries:
            reached.append(at)
            cpu.emu_stop()

    u.hook_add(UC_HOOK_CODE, boundary)

    def run(at, stops, inputs=()):
        boundaries.clear()
        boundaries.update(stops)
        reached.clear()
        for reg, value in inputs:
            u.reg_write(reg, value)
        u.emu_start(at, 0xffffffffffffffff, count=1000)
        assert len(reached) == 1
        assert u.reg_read(R.UC_ARM64_REG_PC) == reached[0]
        return reached[0]

    addresses = []
    for at in GETTERS:
        run(at, (STOP,), ((R.UC_ARM64_REG_LR, STOP),))
        address = u.reg_read(R.UC_ARM64_REG_X0)
        map_page(address)
        addresses.append(address)
    assert len(set(addresses)) == 6
    assert native_rows(raw, 0x5a31160) == list(range(20))
    assert native_rows(raw, 0x59fa790) == [1, 2, 0]
    # Refuse any unexpected original call, instead of implicitly returning it.
    md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    calls = {int(i.op_str[1:], 16) for i in md.disasm(raw[0x2dfd624:0x2dfdbd4], 0x2dfd624)
             if i.mnemonic == 'bl'}
    for at in calls | {0x2506ff0}:
        map_page(at)
    allowed = set(GETTERS)
    stops = (calls - allowed) | {0x2dfd67c}

    def convert(values):
        for at, value in zip(addresses, values):
            u.mem_write(at, struct.pack('<I', value))
        # The lock services themselves are NOT supplied with success. First
        # stop at acquisition, then execute a separate explicit input slice.
        assert run(0x2dfd624, stops,
                   ((R.UC_ARM64_REG_SP, STACK + 0x1000),
                    (R.UC_ARM64_REG_LR, STOP))) == 0x2e06cc0
        assert run(0x2dfd64c, stops) == 0x2dfd67c
        properties = bytes().join(struct.pack('<I', v) for v in values)
        # Starts AFTER the unexecuted release call; no lock result is claimed.
        destination = run(0x2dfd684, calls - allowed)
        assert properties == bytes().join(bytes(u.mem_read(at, 4)) for at in addresses)
        if destination != SEND:
            assert destination == LOGGER
            return None
        assert u.reg_read(R.UC_ARM64_REG_W0) == 0x6c
        return bytes(u.mem_read(u.reg_read(R.UC_ARM64_REG_X1), 8))

    cases = []
    # Full Cartesian product of native switch/time/trigger menus. Other
    # property inputs are explicit; their meanings are not inferred here.
    for switch in (0, 1):
        for duration in range(20):
            for trigger in (0, 1, 2):
                packet = convert((switch, duration, trigger, 0, 0, 0))
                ms = TIMES[duration] if switch == 0 else 0
                bits = (trigger or 3) if switch == 0 else 0
                assert packet[:4] == struct.pack('<HBB', ms, bits, 0)
                assert packet[6:] == bytes(2)
                cases.append(dict(switch=switch, time=duration, trigger=trigger,
                                  packet_hex=packet.hex()))
    other_fields = []
    # All valid ranges of the three additional properties, retaining their
    # original conversion. This does not change or name those settings.
    for fourth in range(3):
        for fifth in range(7):
            for sixth in range(6):
                packet = convert((0, 14, 0, fourth, fifth, sixth))
                assert packet[:3] == struct.pack('<HB', 500, 3)
                assert packet[3] == fourth
                assert packet[6:] == bytes(2)
                other_fields.append(dict(inputs=[fourth, fifth, sixth],
                                         packet_hex=packet.hex()))
    negatives = ((2, 14, 0, 0, 0, 0), (0, 20, 0, 0, 0, 0),
                 (0, 14, 3, 0, 0, 0), (0, 14, 0, 3, 0, 0),
                 (0, 14, 0, 0, 7, 0), (0, 14, 0, 0, 0, 6))
    for values in negatives:
        assert convert(values) is None

    # Execute original property notifier tails without substituting a
    # successful dispatch. Changed values reach the common notify boundary;
    # unchanged values return and never notify. Optional mirror copy is real.
    notifications = []
    record, value_at, mirror, mirror_info = (STACK + x for x in (0x100, 0x200, 0x300, 0x400))
    for entry, prop in ((0x1bf7ff4, 0x5c8), (0x1bf80e8, 0x5c9), (0x1bf81dc, 0x5ca)):
        for changed in (0, 1):
            for already_mirrored in (0, 1):
                for has_mirror in (0, 1):
                    u.mem_write(value_at, struct.pack('<I', 14))
                    u.mem_write(mirror, struct.pack('<I', 0xa5a5a5a5))
                    u.mem_write(mirror_info, struct.pack('<QQ', 0, mirror if has_mirror else 0))
                    u.mem_write(record, struct.pack('<QQIBBHQ', value_at, mirror_info,
                                                   prop, changed, already_mirrored, 0, 0))
                    target = run(entry, (0x2506ff0, STOP),
                                 ((R.UC_ARM64_REG_X0, record), (R.UC_ARM64_REG_LR, STOP)))
                    assert target == (0x2506ff0 if changed else STOP)
                    if changed:
                        assert u.reg_read(R.UC_ARM64_REG_W0) == prop
                    copied = changed and not already_mirrored and has_mirror
                    assert struct.unpack('<I', u.mem_read(mirror, 4))[0] == (14 if copied else 0xa5a5a5a5)
                    notifications.append(dict(property=prop, changed=changed,
                        already_mirrored=already_mirrored, has_mirror=has_mirror,
                        dispatch_boundary_reached=bool(changed), mirror_copied=bool(copied)))
    return dict(schema='OFFLINE_ORIGINAL_TARGET_MENU_UPDATE/1', camera_IO=False,
        source_sha256=hashlib.sha256(raw).hexdigest(), property_addresses=addresses,
        menu_cases=cases, additional_property_cases=other_fields,
        invalid_inputs_stop_before_original_logger=len(negatives),
        property_notification_cases=notifications, command=0x6c,
        lock_services_executed=False, sender_executed=False,
        notification_dispatch_executed=False, menu_callback_installed=False,
        CP4172_route_equivalence_proven=False, physical_precapture_complete=False,
        source_spans={hex(at): dict(bytes=n, sha256=hashlib.sha256(raw[at:at+n]).hexdigest())
                      for at, n in spans})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ap', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    report = audit(args.ap.read_bytes())
    with args.output.open('x', encoding='utf-8') as f:
        json.dump(report, f, indent=2)
    print('120 native menu +126 additional-property +6 refusal +24 notifier cases; no camera I/O')


if __name__ == '__main__':
    main()
