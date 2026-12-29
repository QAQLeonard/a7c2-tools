"""Run the remote presenter copy and read wrappers on synthetic AArch64 data."""
from pathlib import Path
import struct
import sys
import unittest

SOURCE = Path(__file__).resolve().parents[2] / 'desktop-assets' / 'native-looks'


class RemoteSnapshotTests(unittest.TestCase):
    def test_active_edits_and_cancellation(self):
        from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM
        from unicorn.arm64_const import (UC_ARM64_REG_LR, UC_ARM64_REG_PC,
            UC_ARM64_REG_SP, UC_ARM64_REG_X0, UC_ARM64_REG_X19, UC_ARM64_REG_X25)
        sys.path.insert(0, str(SOURCE))
        try:
            from ap_extra_look_layout import LookLayout
            from ap_extra_look_remote import remote_hooks
            from link_ap_extra_look_model import asm
        finally:
            sys.path.pop(0)

        owner, ref = 0x5000000, 0x6000000
        values, descriptors = 0x6100f80, 0x6200fa0
        stack, stop = 0x6301000, 0x400f000
        for slots in range(7, 19):
            with self.subTest(slots=slots):
                m = LookLayout(slots)
                layout = dict(values=[values+4*i for i in range(m.fields)],
                              descriptors=[descriptors+40*i for i in range(m.fields)],
                              attributes=[m.attribute(i) for i in range(m.fields)])
                u = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
                for addr, size in [(0x165d000, 0x1000), (0x240e000, 0x2000),
                                   (0x4000000, 0x10000), (owner, 0x100000),
                                   (ref, 0x1000), (0x6100000, 0x2000),
                                   (0x6200000, 0x3000), (stack-4096, 4096)]:
                    u.mem_map(addr, size)
                # The original copy serves only the original slots.
                u.mem_write(0x165d3e0, asm(['ret'], 0x165d3e0))
                cursor = 0x4000000

                def emit(lines):
                    nonlocal cursor
                    addr = cursor
                    code = asm(lines(addr) if callable(lines) else lines, addr)
                    u.mem_write(addr, code)
                    cursor += len(code)
                    return addr

                def ptr(reg, addr):
                    return [f'adrp {reg},{addr & ~4095}', f'add {reg},{reg},#{addr & 4095}']

                def run(wrapper, end):
                    u.reg_write(UC_ARM64_REG_SP, stack)
                    u.reg_write(UC_ARM64_REG_LR, stop)
                    u.emu_start(wrapper, end, count=512)
                    self.assertEqual(u.reg_read(UC_ARM64_REG_PC), end)
                    self.assertEqual(u.reg_read(UC_ARM64_REG_SP), stack)

                remote = remote_hooks(emit, ptr, layout, slots)
                tail = owner + remote['prefix_bytes']
                u.mem_write(ref, struct.pack('<Q', owner+remote['snapshot_offset']))
                for editing in (True, False):
                    expected = bytearray(b'\xaa' * (m.snapshot_bytes+8))
                    u.mem_write(tail-4, bytes(expected))
                    for i in range(m.fields):
                        family = i % 11
                        committed = 100+i
                        active = 200+i if editing else committed
                        # Include a distinct base, staged value and inhibit byte.
                        desc = struct.pack('<I12xIB19x', active, 300+i, (i+editing) & 1)
                        u.mem_write(values+4*i, struct.pack('<I', committed))
                        u.mem_write(descriptors+40*i, desc)
                        if family in (1, 2):
                            continue
                        struct.pack_into('<I', expected, 4+4*i, active if family else committed)
                        at = 4 + m.descriptor_offset + 40*i
                        expected[at:at+40] = desc
                    u.reg_write(UC_ARM64_REG_X19, owner)
                    for copy in remote['copies']:
                        run(copy['wrapper'], stop)
                        self.assertEqual(u.reg_read(UC_ARM64_REG_X19), owner)
                    # Further edits must not change an already captured frame.
                    u.mem_write(values, bytes(m.value_bytes))
                    u.mem_write(descriptors, bytes(m.fields*40))
                    for read in remote['reads']:
                        for extra in range(m.extras):
                            i = 11*extra + read['family']
                            u.reg_write(UC_ARM64_REG_X19, ref)
                            u.reg_write(UC_ARM64_REG_X25, ref)
                            u.reg_write(UC_ARM64_REG_X0+int(read['index'][1:]), 18+extra)
                            run(read['wrapper'], read['site']+4)
                            actual = u.reg_read(UC_ARM64_REG_X0+int(read['destination'][1:]))
                            wanted = (tail+m.descriptor_offset+40*i if read['kind']=='descriptor'
                                      else struct.unpack_from('<I', expected, 4+4*i)[0])
                            self.assertEqual(actual, wanted, (slots, i, editing, read['kind']))
                    # Check all descriptor bytes, reserved entries, padding and guards.
                    self.assertEqual(u.mem_read(tail-4, len(expected)), expected)


if __name__ == '__main__':
    unittest.main()
