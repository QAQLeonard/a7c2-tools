"""Bounded original AP packet/registry and CP3033 request decoding.

Shared IDs are evidence to investigate, not a proved event-to-IPC call chain.
No transport, memcpy, registry constructor or capture is made successful.
"""
import argparse
import io
import json
import struct
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM
from unicorn import arm64_const as A
from audit_native_end_preclean import Native, STACK, STOP


def audit(cp, ap, output):
    output.mkdir(exist_ok=False)
    n = Native(cp, output)
    message = 0x33000000
    n.map(message, 4096)
    decoding = []
    for flag in (0, 1, 2, 255):
        for context in (0, 16, 0xffffffff):
            n.cpu.mem_write(message, bytes(32))
            n.put(message, 0x30330001, context)
            n.cpu.mem_write(message + 8, bytes([flag]))
            n.run(0x4ffdce, 0x50009c, ((5, message), (4, 0x12345678)))
            packet = struct.unpack('<8I', n.cpu.mem_read(STACK + 0x8010, 32))
            assert packet[:4] == (0, 0x20 if flag == 1 else 0x21, context, 0x12345678)
            decoding.append(dict(flag=flag, context=context, native_event=packet[1],
                                 native_enqueue_executed=False))

    # Execute the real manager's table selection for event20. Stop before
    # the handler's first native call, rather than inventing its services.
    n.put(message, 0x20)
    n.run(0x4fdc7a, 0x4fe2d2, ((8, message),))
    # The later handler slice selects command3049 through its real wrapper;
    # stop at admission, before mode changes or enqueue can be claimed.
    n.put(message + 0xc, message + 0x100)
    n.put(message + 4, 16)
    n.run(0x4fe300, 0x500844, ((8, message), (9, message)), stack_delta=-24)
    from unicorn import arm_const as C
    assert n.cpu.reg_read(C.UC_ARM_REG_R1) == 0x3049

    raw = ap.read_bytes()
    elf = ELFFile(io.BytesIO(raw))
    segments = [s for s in elf.iter_segments() if s['p_type'] == 'PT_LOAD']

    def read(at, size):
        seg = next(s for s in segments if s['p_vaddr'] <= at
                   and at + size <= s['p_vaddr'] + s['p_filesz'])
        off = seg['p_offset'] + at - seg['p_vaddr']
        return raw[off:off + size]

    u = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    for at in (0x1609000, 0x31f0000, 0x317f000, 0x2dea000):
        u.mem_map(at, 4096)
        u.mem_write(at, read(at, 4096))
    u.mem_map(STACK, 0x10000)
    u.mem_map(message, 4096)

    def run(at, end, registers):
        for i in range(31):
            u.reg_write(getattr(A, 'UC_ARM64_REG_X' + str(i)), 0xabc00000 + i)
        u.reg_write(A.UC_ARM64_REG_SP, STACK + 0x8000)
        u.reg_write(A.UC_ARM64_REG_X29, STACK + 0x8000)
        for index, value in registers:
            u.reg_write(getattr(A, 'UC_ARM64_REG_X' + str(index)), value)
        u.emu_start(at, end, count=100)
        assert u.reg_read(A.UC_ARM64_REG_PC) == end

    # Original registration argument construction, stop before registry call.
    run(0x1609464, 0x1609478, ())
    event_id = u.reg_read(A.UC_ARM64_REG_X1)
    event_name_at = u.reg_read(A.UC_ARM64_REG_X2)
    event_name = read(event_name_at, 32).split(b'\0')[0].decode('ascii')
    assert (event_id, event_name) == (0x3033, 'EID_FLK_SCAN_REQ')
    assert u.reg_read(A.UC_ARM64_REG_X0) == 0x8b9c548

    # The virtual run's own diagnostic names its class. Its state0 branch
    # executes into the request method, stopping at the platform query.
    run_name = read(0x47d61e8, 100).split(b'\0')[0].decode('ascii')
    assert run_name == 'virtual void model::sequence_flicker_scan::run()'
    u.mem_write(message, bytes(64))
    run(0x2dead08, 0x2deabd0, ((0, message),))
    assert u.reg_read(A.UC_ARM64_REG_X21) == message
    # Explicit post-platform-query slice of that method reaches the real
    # wrapper with its context word; profiling/query calls remain boundaries.
    u.mem_write(message + 0x14, struct.pack('<I', 16))
    run(0x2deabec, 0x317f59c, ((21, message),))
    request_pointer = u.reg_read(A.UC_ARM64_REG_X0)
    result_pointer = u.reg_read(A.UC_ARM64_REG_X1)
    assert bytes(u.mem_read(request_pointer, 4)) == struct.pack('<I', 16)
    run(0x317f5bc, 0x31f087c, ((19, request_pointer), (20, result_pointer)))
    assert u.reg_read(A.UC_ARM64_REG_X0) == request_pointer
    assert u.reg_read(A.UC_ARM64_REG_X1) == result_pointer

    # The real type2 packet prefix prepares bool1 and command3033. Stop at
    # the actual memcpy service entry call site, before copying/transmitting.
    packet_cases = []
    for context in (0, 16, 0xffffffff):
        u.mem_write(STACK + 0x8000, bytes(128))
        run(0x31f08a8, 0x31f08d4, ((1, context),))
        packet = bytes(u.mem_read(STACK + 0x8030, 12))
        assert struct.unpack_from('<H', packet, 2)[0] == 0x3033
        assert struct.unpack_from('<I', packet, 4)[0] == context
        assert packet[8] == 1
        assert u.reg_read(A.UC_ARM64_REG_X1) == STACK + 0x8038
        assert u.reg_read(A.UC_ARM64_REG_X2) == 4
        packet_cases.append(dict(context=context, command=0x3033, first_payload_byte=1,
                                 copy_executed=False, transport_executed=False))
    report = dict(camera_IO=False, installed=False, production_changes=False,
                  original_CP_request_decode_cases=decoding,
                  original_AP_registry_arguments=dict(id=event_id, name=event_name,
                                                      constructor_executed=False),
                  original_AP_type2_packet_prefix_cases=packet_cases,
                  original_AP_run_diagnostic=run_name,
                  original_flicker_run_state0_to_request_slice=True,
                  original_request_to_wrapper_to_packet_function_slices=True,
                  original_CP_event20_dispatch_and_command3049_prefix=True,
                  platform_query_profile_copy_transport_and_admission_not_executed=True,
                  AP_event_to_packet_call_chain_proven=False,
                  common_ID_alone_proves_semantics=False,
                  precapture_membership_proven=False, complete_precapture=False)
    (output / 'report.private.json').write_text(json.dumps(report, indent=2))
    return report


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('cp', 'ap', 'output'):
        p.add_argument('--' + name, type=Path, required=True)
    args = p.parse_args()
    print(json.dumps(audit(args.cp, args.ap, args.output), indent=2))
