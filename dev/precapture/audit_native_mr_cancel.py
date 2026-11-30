"""Original MR forced-cancel production and deferred-queue decision slices.

Explicit AP/CP RAM fixtures; no transport, queue admission or origin getter is
executed. C2 and donor prefixes remain separate model-specific bindings.
"""
import argparse
import io
import itertools
import json
import struct
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM
from unicorn import arm64_const as R
from audit_native_end_preclean import Native, STACK


def audit(cp, donor, ap, output):
    output.mkdir(exist_ok=False)
    a, c = Native(donor, output), Native(cp, output)
    message = 0x33000000
    for n, master, debug in ((a, 0x1502ec8, 0x19386ac), (c, 0x165a720, 0x1a533a4)):
        n.map(message, 4096)
        n.map(master, 0x1000)
        n.map(debug, 4096)
    forced_cases = []
    for forced in (0, 1, 255):
        packet = bytearray(20)
        struct.pack_into('<II', packet, 0, 0x40df0005, 0x12345678)
        packet[8:11] = bytes((2, 1, 0))
        struct.pack_into('<HH', packet, 12, 0x123, 0x456)
        packet[16] = forced
        for n, start, stop, master, fields, delta in (
                (a, 0x3838f0, 0xc82ee0, 0x1502ec8, (0x400, 0x401, 0x402, 0x404, 0x406), -48),
                (c, 0x359bf8, 0xbec02a, 0x165a720, (0x3cc, 0x3cd, 0x3ce, 0x3d0, 0x3d2), -40)):
            n.cpu.mem_write(message, bytes(packet))
            n.run(start, stop, ((0, message),), stack_delta=delta)
            got = [n.cpu.mem_read(master + off, 1 if index < 3 else 2)
                   for index, off in enumerate(fields)]
            assert [int.from_bytes(v, 'little') for v in got] == [2, 1, 0, 0x123, 0x456]
        assert a.word(0x1502ec8 + 0x408) == forced
        forced_cases.append(dict(input_byte=forced, donor_forced_cancel_cache=forced,
                                 common_five_fields_match=True))
    decisions = []
    for mode, forced in itertools.product((0, 1, 2, 8, 10, 0x1a, 0xffffffff), (0, 1, 255)):
        a.put(0x1502ec8 + 0x148, mode)
        a.put(0x1502ec8 + 0x408, forced)
        deferred = mode in (1, 0x1a)
        end = 0xba17ee if deferred else 0x94b2c4
        a.run(0x3839d6, end, ((8, 0x1502ec8), (5, 0x40df), (6, 0x12345678)))
        decisions.append(dict(mode=mode, forced=forced, native_deferred_path=deferred,
                              stop_before_native_service=hex(end)))

    raw = ap.read_bytes()
    elf = ELFFile(io.BytesIO(raw))
    segments = [s for s in elf.iter_segments() if s['p_type'] == 'PT_LOAD']

    def read(at, size):
        seg = next(s for s in segments if s['p_vaddr'] <= at
                   and at + size <= s['p_vaddr'] + s['p_filesz'])
        off = seg['p_offset'] + at - seg['p_vaddr']
        return raw[off:off + size]

    u = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    for at, size in ((0x31ea000, 0x3000), (0x30d7000, 4096), (0x2e42000, 4096), (0x4825000, 4096)):
        u.mem_map(at, size)
        u.mem_write(at, read(at, size))
    u.mem_map(STACK, 0x10000)
    u.mem_map(message, 4096)

    def run(start, end, registers):
        for i in range(31):
            u.reg_write(getattr(R, 'UC_ARM64_REG_X' + str(i)), 0xabc00000 + i)
        u.reg_write(R.UC_ARM64_REG_SP, STACK + 0x8000)
        u.reg_write(R.UC_ARM64_REG_X29, STACK + 0x8000)
        for index, value in registers:
            u.reg_write(getattr(R, 'UC_ARM64_REG_X' + str(index)), value)
        u.emu_start(start, end, count=1000)
        assert u.reg_read(R.UC_ARM64_REG_PC) == end

    produced = []
    for forced, status in itertools.product((0, 1, 255), range(4)):
        # Actual constructor copies two input bytes. The remaining constructor
        # property queries are explicitly omitted, not made successful.
        u.mem_write(message, bytes(512))
        u.mem_write(message + 0x100, bytes((forced, 0)))
        run(0x2e42068, 0x2e42070, ((19, message), (20, message + 0x100)))
        assert bytes(u.mem_read(message + 0x10, 1)) == bytes([forced])
        # Original run copies that byte to the set_push_mr input at +58.
        run(0x30d78d0, 0x30d7950, ((0, message), (19, message)))
        assert bytes(u.mem_read(STACK + 0x80c8, 1)) == bytes([forced])
        # A fresh explicit input isolates sender production from the omitted
        # wrapper/profile calls; zero iris/shutter fixture values are valid.
        u.mem_write(message + 0x100, bytes(128))
        u.mem_write(message + 0x100, struct.pack('<I', 0x12345678))
        u.mem_write(message + 0x154, struct.pack('<I', status))
        u.mem_write(message + 0x158, bytes([forced]))
        u.mem_write(STACK + 0x8058, bytes(24))
        run(0x31ea4cc, 0x31ea580, ((19, message + 0x100), (1, 5)))
        packet = bytes(u.mem_read(STACK + 0x8058, 20))
        assert struct.unpack_from('<H', packet, 2)[0] == 0x40df
        assert struct.unpack_from('<I', packet, 4)[0] == 0x12345678
        assert packet[16] == bool(forced)
        if forced:
            # R0=4 selects a local conversion route; R1=0 is the actual
            # stored MR status. Do not mistake an index for packet data.
            assert packet[8] == 0
        produced.append(dict(source_forced=forced, source_status=status,
                             packet_forced=packet[16], packet_status=packet[8]))
    report = dict(camera_IO=False, installed=False, production_changes=False,
                  original_common_field_and_donor_forced_cache_cases=forced_cases,
                  original_donor_mode_decisions=decisions,
                  original_AP_forced_input_constructor_run_sender_cases=produced,
                  mode_deferred_predicate_does_not_test_forced_cancel_byte=True,
                  native_queue_origin_copy_profile_and_transport_not_executed=True,
                  source_of_constructor_forced_argument_not_qualified=True,
                  precapture_membership_proven=False, complete_precapture=False)
    (output / 'report.private.json').write_text(json.dumps(report, indent=2))
    return report


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('cp', 'donor', 'ap', 'output'):
        p.add_argument('--' + name, type=Path, required=True)
    args = p.parse_args()
    result = audit(args.cp, args.donor, args.ap, args.output)
    print(json.dumps({k: (len(v) if isinstance(v, list) else v) for k, v in result.items()}, indent=2))
