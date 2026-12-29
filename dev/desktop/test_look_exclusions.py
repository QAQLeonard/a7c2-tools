"""Camera-free regression for #142/#144/#146. Requires Zig, pyelftools and Unicorn.

Run the compiled AArch64 model with synthetic descriptors and stubbed native
calls. Model Type-1 iteration and EV inputs in Python (see #146 comment
8176830970). This does not run Sony's exclusion engine or test physical boot.
"""
import contextlib
import io
import os
from pathlib import Path
import shutil
import struct
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / 'desktop-assets' / 'native-looks'
sys.path.insert(0, str(SOURCE))
try:
    from ap_extra_look_layout import checked_enum_sources, enum_header, enum_targets_for_looks
finally:
    sys.path.pop(0)
LO, HI, OFF = 0x3e0d, 0x3e20, 0x3e1f
EV = 0x3fa4
CUSTOM = 10
STOP = 0x10ff000
STACK = 0x10fe000
FLAGS = 0x1010000
BLOB = 0xb000000


def type1(lo, hi, ev_already_disabled, count):
    """Model the first 0->1 transition. Never silently accept foreign IDs."""
    visited, invalid = set(), []
    for token in range(lo, hi + 1):
        if token == OFF:
            continue
        visited.add(token)
        if EV + ev_already_disabled <= token <= EV + 40:
            raw = 40 - (token - EV)
            if raw >= count:
                invalid.append(raw)
    return visited - set(range(LO, HI + 1)), invalid


class NativeModel:
    def __init__(self, slots, folder):
        from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE
        from unicorn.arm64_const import UC_ARM64_REG_X0, UC_ARM64_REG_LR, UC_ARM64_REG_SP
        from elftools.elf.elffile import ELFFile
        sys.path.insert(0, str(SOURCE))
        try:
            from build_ap_extra_look_model import build
            zig = os.environ.get('ZIG') or shutil.which('zig')
            if not zig:
                import ziglang
                zig = Path(ziglang.__file__).parent / ('zig.exe' if os.name == 'nt' else 'zig')
            with contextlib.redirect_stdout(io.StringIO()):
                info = build(zig, folder, BLOB, slots, native_enums=True)
        finally:
            sys.path.pop(0)
        self.layout, self.symbols = info['layout'], info['symbols']
        self.uc = u = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        self.regs = UC_ARM64_REG_X0, UC_ARM64_REG_LR, UC_ARM64_REG_SP
        # Synthetic memory only. Make unexpected calls fail (zero instruction).
        for page in (0x10, 0x24, 0x28, 0x2e, 0x3d, 0x42, 0x4b, 0x50,
                     0x55, 0x56, 0x57, 0x59, 0x5d, 0x5e):
            u.mem_map(page << 20, 1 << 20)
        with (folder / 'model.elf').open('rb') as f:
            for seg in ELFFile(f).iter_segments():
                if seg['p_type'] != 'PT_LOAD':
                    continue
                addr, size = seg['p_vaddr'], seg['p_memsz']
                u.mem_map(addr, (size + 4095) & ~4095)
                if seg['p_filesz']:
                    u.mem_write(addr, seg.data())
        # A64 RET for the lock and enum map stubs. Descriptor getters return
        # the same empty template. No application or device code is loaded.
        for at in (0x2e06cc0, 0x2e068cc, 0x247ad24, 0x247ad5c, 0x247a650):
            self.put(at, 'I', 0xd65f03c0)
        for family in range(11):
            self.put(0x287ee24 + 40 * family, 'II', 0xd2a02000, 0xd65f03c0)
            attr = 0x14f3 + 18 * family
            self.put(0x562c050 + 8 * attr, 'Q', 0x1000000)
            self.put(0x502ba98 + 16 * attr, '4I', 0, attr, 8, 0)
        self.put(0x421f1f8 + 12 * 0x5f5, '3I', LO, HI, 0)
        self.sources = [self.get(self.layout['enum_sources'] + i * 16, 'QQ')
                        for i in range(self.layout['enum_source_count'])]
        for i, (pointer, source) in enumerate(self.sources):
            self.put(pointer + 12, 'I', 0x5f5)
            # Give each vector a distinct non-custom rule. Keep all six
            # custom trees equivalent, as the production linker requires.
            self.put(source, '20Q', FLAGS + 1024 + i * 16, *([0] * 19))
        self.put(0x5998e48 + 12 * 184 + 0x60, 'I', CUSTOM)
        self.put(0x562c050 + 8 * 0x66b, 'Q', FLAGS)
        self.put(FLAGS, 'QII19Q', FLAGS + 256, 19, 0, *range(FLAGS + 257, FLAGS + 276))
        self.put(0x56c4118 + 24 * 0x66b, '3Q', 0, FLAGS + 512, 19)
        self.call(self.symbols['a7look_model_init'], 0, 0x1020000, 0x1021000)
        # Deliberately shuffled map. Raw 10..15 corresponds to indices 12..17.
        # 16 is hidden, 17/18 are the two additional built-in looks.
        self.native = {raw: LO + i for i, raw in
                       enumerate([*range(10), 17, 18, *range(10, 16), 16])}
        rows, nodes = 0x1030000, 0x1060000
        self.put(rows, 'I', 0x66b)
        self.put(rows + 24, 'QQ', nodes, 19)
        self.put(rows + 64, 'I', 0x14f3)
        for i, (raw, token) in enumerate(reversed(list(self.native.items()))):
            nxt = nodes + (i + 1) * 16 if i < 18 else 0
            self.put(nodes + i * 16, 'QII', nxt, raw, token)
        def capture_map(cpu, address, size, user_data):
            address, count = cpu.reg_read(UC_ARM64_REG_X0 + 1), cpu.reg_read(UC_ARM64_REG_X0 + 2)
            self.pairs = [self.get(address + 8 * i, 'II') for i in range(count)]

        self.hook = u.hook_add(UC_HOOK_CODE, capture_map, begin=0x247ad24, end=0x247ad24)
        self.register = (self.symbols['a7look_model_register_enums'], 0x1000000,
                         rows, rows + 2135 * 64, 0)
        self.template = nodes + (18 - list(self.native).index(CUSTOM)) * 16
        self.call(*self.register)
        self.count = self.get(self.layout['current_look_flags'] + 8, 'I')[0]
        self.bounds = self.get(self.layout['enum_ranges'] + 12 * 0x5f5, 'II')

    def put(self, addr, fmt, *args):
        self.uc.mem_write(addr, struct.pack('<' + fmt, *args))

    def get(self, addr, fmt):
        return struct.unpack('<' + fmt, self.uc.mem_read(addr, struct.calcsize('<' + fmt)))

    def call(self, address, *args):
        x0, lr, sp = self.regs
        self.uc.reg_write(lr, STOP)
        self.uc.reg_write(sp, STACK)
        for i, arg in enumerate(args):
            self.uc.reg_write(x0 + i, arg)
        self.uc.emu_start(address, STOP, count=8_000_000)
        from unicorn.arm64_const import UC_ARM64_REG_PC
        if self.uc.reg_read(UC_ARM64_REG_PC) != STOP:
            raise RuntimeError('Model did not return')
        return self.uc.reg_read(x0)


class LookExclusionTest(unittest.TestCase):
    def test_no_legacy_reuse(self):
        for extras in (1, 6, 12):
            body = b''.join(struct.pack('<2Q', i, i + 100) for i in range(22))
            marker = enum_header(extras) + body
            self.assertEqual(len(checked_enum_sources(marker, extras)), 22)
            old = [struct.pack('<4I', 0x4e453741, v, 2135, extras) + body for v in range(2, 7)]
            for wrong in (*old, b'', marker[:-1], enum_header(extras + 1) + body):
                with self.assertRaises(ValueError):
                    checked_enum_sources(wrong, extras)

    def check_vectors(self, m):
        read = m.uc.mem_read
        targets = enum_targets_for_looks(m.layout, m.sources, read)
        self.assertEqual(len(targets), 23)
        self.assertEqual(m.layout['enum_vector_bytes'], 160)
        for i, (pointer, address) in enumerate(m.sources):
            src, dst = targets[pointer]
            self.assertEqual((src, dst), (address, m.layout['enum_vectors'] + 160 * i))
            self.assertEqual(read(src, 160), read(dst, 160))
        with self.assertRaises(ValueError):
            enum_targets_for_looks(dict(m.layout, enum_vector_bytes=429 * 8), m.sources, read)
        m.put(0x421f1f8 + 12 * 0x5f5 + 4, 'I', 0x3fb9)
        with self.assertRaises(ValueError):
            enum_targets_for_looks(m.layout, m.sources, read)
        m.put(0x421f1f8 + 12 * 0x5f5 + 4, 'I', HI)
        m.put(m.sources[-1][1] + 17 * 8, 'Q', FLAGS + 1024)
        with self.assertRaises(ValueError):
            enum_targets_for_looks(m.layout, m.sources, read)

    def check_snapshot(self, m):
        # Shared eligibility must not collapse distinct parameter snapshots.
        values = m.layout['values']
        self.assertEqual(len(values), (m.count - 19) * 11)
        for n, (value, descriptor) in enumerate(zip(values, m.layout['descriptors'])):
            m.put(value if n % 11 in (1, 2) else descriptor, 'I', n + 1)
        m.call(m.symbols['a7look_model_capture_full_setting'], 0x8894a78)
        self.assertEqual(m.get(m.layout['full_fields'], f'{len(values)}I'),
                         tuple(range(1, len(values) + 1)))

    def test_original_failure_signature(self):
        # Negative control. An 18-slot build can corrupt EV even in the case
        # where option 28 fits within its 31 flags.
        for count in (20, 25, 31):
            foreign, invalid = type1(LO, 0x3fb9, 0, count)
            self.assertEqual((len(foreign), invalid[0]), (409, 40))
            foreign, invalid = type1(LO, 0x3fb9, 12, count)
            self.assertTrue(foreign)
            self.assertEqual(invalid[:1], [28] if count < 31 else [])

    def check_pp_overlap(self, m, tokens):
        # Model two Type-1 rules, e.g. PP and AUTO, in both release orders.
        # Only the native raw index owns a counter. Aliases are consumers.
        callbacks = [m.get(m.layout['menu_items'] + 184 * raw + 0x98, 'Q')[0]
                     for raw in range(19, m.count)]
        for first in ('PP', 'AUTO'):
            other = 'AUTO' if first == 'PP' else 'PP'
            counts = dict.fromkeys(range(LO, HI + 1), 0)
            for rule, change, expected in [('PP', 1, 1), ('AUTO', 1, 2),
                                           (first, -1, 1), (other, -1, 0)]:
                with self.subTest(rule=rule, transition=change):
                    for token in range(m.bounds[0], m.bounds[1] + 1):
                        if token != OFF:
                            counts[token] += change
                    self.assertEqual(counts[OFF], 0)
                    self.assertEqual(counts[tokens[CUSTOM]], expected)
                    m.put(FLAGS + 257 + CUSTOM, 'B', int(expected > 0))
                    for callback in callbacks:
                        self.assertEqual(m.call(callback), int(expected > 0))

    def test_mode_exclusions(self):
        for slots in range(7, 19):
            with self.subTest(slots=slots), tempfile.TemporaryDirectory() as temp:
                m = NativeModel(slots, Path(temp) / 'build')
                self.assertEqual(m.count, slots + 13)
                for label, disabled in [('AUTO/PP', 0), ('Movie/S&Q with EV limits', 12)]:
                    with self.subTest(mode=label):
                        foreign, invalid = type1(*m.bounds, disabled, m.count)
                        self.assertEqual((len(foreign), invalid[:1]), (0, []))
                self.assertEqual(m.bounds, (LO, HI))
                self.check_vectors(m)
                self.check_snapshot(m)
                tokens = dict(m.pairs)
                self.assertEqual(len(m.pairs), m.count)
                self.assertEqual(set(tokens), set(range(m.count)))
                self.assertEqual({n: tokens[n] for n in m.native}, m.native)
                self.check_pp_overlap(m, tokens)
                for raw in range(19, m.count):
                    self.assertEqual(tokens[raw], tokens[CUSTOM])
                    self.assertNotEqual(tokens[raw], OFF)
                    item = m.layout['menu_items'] + raw * 184
                    self.assertEqual(m.get(item + 0x60, 'I')[0], raw)
                    self.assertEqual(m.get(item, 'I')[0], 0x1532 + raw - 19)
                    callback = m.get(item + 0x98, 'Q')[0]
                    flag = m.get(m.layout['current_look_flags'] + 16 + 8 * raw, 'Q')[0]
                    # The native engine owns the counts. Supply the resulting
                    # byte for two restrictions being entered then released.
                    for state in (0, 1, 1, 0):
                        m.put(FLAGS + 257 + CUSTOM, 'B', state)
                        self.assertEqual(m.get(flag, 'B')[0], state)
                        self.assertEqual(m.call(callback), state)
                # Reject a template belonging to EV or OFF, and a missing
                # template. An unmodified constructor must not see new pairs.
                for value, token in [(CUSTOM, EV), (CUSTOM, OFF), (99, 0)]:
                    m.put(m.template + 8, 'II', value, token)
                    m.pairs = None
                    m.call(*m.register)
                    self.assertIsNone(m.pairs)
                    self.assertEqual(m.call(callback), 1)
                    self.assertEqual(m.get(FLAGS + 257 + CUSTOM, 'B')[0], 0)
                    # A later valid registration on the same initialized
                    # model must reconnect every menu entry to the live byte.
                    m.put(m.template + 8, 'II', CUSTOM, m.native[CUSTOM])
                    m.call(*m.register)
                    self.assertEqual(dict(m.pairs), tokens)
                    for raw in range(19, m.count):
                        item = m.layout['menu_items'] + raw * 184
                        restored = m.get(item + 0x98, 'Q')[0]
                        for state in (0, 1, 0):
                            m.put(FLAGS + 257 + CUSTOM, 'B', state)
                            self.assertEqual(m.call(restored), state)
                m.uc.hook_del(m.hook)


if __name__ == '__main__':
    unittest.main()
