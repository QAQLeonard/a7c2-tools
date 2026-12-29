"""Run native look settings against synthetic records only. No device or firmware."""
import sys
import tempfile
import unittest
from pathlib import Path

from test_look_exclusions import NativeModel, SOURCE, STACK

MODE, TEMP, STRIDE, LOCAL = 0x8839ae8, 0x88a06c8, 0x2074, 0x1070000
OPEN, LOCK, UNLOCK, CLOSE, NOTIFY = 0x178f950, 0x2e06cc0, 0x2e068cc, 0x178f974, 0x2506218
UPDATES = [0x2c80cd8] * 3 + [0x2c8288c, 0x2c8323c, 0x2c83bec, 0x2c8459c,
                              0x2c84f4c, 0x2c858fc, 0x2c862ac, 0x2c86c5c]
FINISH = [0x2614b98] * 3 + [0x2614e00, 0x2615060, 0x26152c0, 0x2615520,
                             0x2615780, 0x26159e0, 0x2615c40, 0x2615ea0]


def execute(m, name, *args):
    return m.call(m.symbols['a7look_model_' + name], *args)


class LookSettingsTest(unittest.TestCase):
    def test_scene_follows_active_adjustment_without_committing_staged_values(self):
        for slots in (7,12,18):
            with self.subTest(slots=slots), tempfile.TemporaryDirectory() as temp:
                m = NativeModel(slots, Path(temp) / 'build')
                attrs = m.layout['attributes']
                n = len(attrs)
                desc = LOCAL + ((4 * n + 15) & ~15)
                end = desc + 40 * n
                m.put(LOCAL - 4, 'I', 0xabc)
                m.put(end, 'I', 0xdef)
                for i, attr in enumerate(attrs):
                    notice = m.layout['notices'] + 48 * attr
                    set_active, set_value = m.get(notice + 16, 'QQ')
                    m.call(set_value, 0)
                    m.call(set_active, i + 1)
                    m.put(m.layout['descriptors'][i] + 16, 'I', 8)
                    m.put(m.layout['descriptors'][i] + 20, 'B', i & 1)
                execute(m, 'capture_scene', LOCAL)
                self.assertEqual(m.get(LOCAL, f'{n}I'),
                                 tuple(i + 1 if i % 11 else 0 for i in range(n)))
                for i,ptr in enumerate(m.layout['descriptors']):
                    self.assertEqual(m.get(desc + i * 40, '40s'), m.get(ptr, '40s'))
                    self.assertEqual(m.get(desc + i * 40 + 16, 'IB'), (8, i & 1))
                    if i % 11 >= 3:
                        self.assertEqual(m.get(m.layout['values'][i], 'I'), (0,))
                self.assertEqual(m.get(LOCAL - 4, 'I'), (0xabc,))
                self.assertEqual(m.get(end, 'I'), (0xdef,))
                # A later edit cannot change the previous frame in place.
                m.call(m.get(m.layout['notices'] + 48 * attrs[-1] + 16, 'Q')[0], 4)
                self.assertEqual(m.get(LOCAL + 4*(n-1), 'I'), (n,))
                execute(m, 'capture_scene', LOCAL)
                self.assertEqual(m.get(LOCAL + 4*(n-1), 'I'), (4,))
                # A cancelled edit returns to the previous committed zero.
                m.call(m.get(m.layout['notices'] + 48 * attrs[-1] + 16, 'Q')[0], 0)
                execute(m, 'capture_scene', LOCAL)
                self.assertEqual(m.get(LOCAL + 4*(n-1), 'I'), (0,))

    def test_snapshots(self):
        for slots in (7, 12, 18):
            with self.subTest(slots=slots), tempfile.TemporaryDirectory() as temp:
                m = NativeModel(slots, Path(temp) / 'build')
                n = len(m.layout['values'])
                fmt = f'{n}I'
                expected = tuple(i + 1 if i % 11 else 0 for i in range(n))
                for i, attr in enumerate(m.layout['attributes']):
                    notice = m.layout['notices'] + 48 * attr
                    set_active, set_value = m.get(notice + 16, 'QQ')
                    m.call(set_value, 99)
                    m.call(set_active, i + 1)
                    # Numeric edits do not commit the independent value store.
                    self.assertEqual(m.get(m.layout['values'][i], 'I')[0],
                                     i + 1 if i % 11 in (1, 2) else 99)
                execute(m, 'capture_full_setting', 0x8894a78)
                execute(m, 'capture_alternate_setting')
                for field in ('full_fields', 'alternate_fields'):
                    self.assertEqual(m.get(m.layout[field], fmt), tuple(range(1, n + 1)))
                execute(m, 'capture_native_setting', 0, LOCAL)
                self.assertEqual(m.get(LOCAL, fmt), expected)
                for index in range(13):
                    persistent, temporary = MODE + STRIDE * index, TEMP + STRIDE * index
                    buf = m.layout['temporary_setting'] + 4 * n * index
                    execute(m, 'capture_native_setting', persistent, 0)
                    execute(m, 'copy_setting', temporary, persistent)
                    self.assertEqual(m.get(buf, fmt), expected)
                    m.put(buf, fmt, *([0] * n))
                    execute(m, 'capture_native_setting', temporary, 0)
                    self.assertEqual(m.get(buf, fmt), expected)

    def test_mode_recall(self):
        # Exercise the emitted copy wrapper with volatile arguments clobbered
        # by the synthetic native copy. Keep its return value and stack intact.
        sys.path.insert(0, str(SOURCE))
        try:
            from link_ap_extra_look_model import asm, mode_recall_code
        finally:
            sys.path.pop(0)
        with tempfile.TemporaryDirectory() as temp:
            m = NativeModel(12, Path(temp) / 'build')
            wrapper = 0x7000000
            m.uc.mem_map(wrapper, 4096)
            m.uc.mem_map(0x165d000, 4096)
            m.uc.mem_write(0x165d3e0, asm(['mov x0,#77', 'mov x1,#0', 'ret'], 0x165d3e0))
            m.uc.mem_write(wrapper, asm(mode_recall_code(['mov x16,#0xd3e0',
                'movk x16,#0x165,lsl #16'], m.symbols), wrapper))
            n = len(m.layout['values'])
            fmt, buf = f'{n}I', m.layout['temporary_setting']
            src = tuple(i + 10 for i in range(n))
            m.put(buf, fmt, *src)
            for i, desc in enumerate(m.layout['descriptors']):
                m.put(desc, 'I', 8)
                m.put(m.layout['values'][i], 'I', 8)
            for dest, source in [(MODE + STRIDE, TEMP), (MODE, MODE + STRIDE), (MODE, MODE)]:
                self.assertEqual(m.call(wrapper, dest, source, STRIDE), 77)
                self.assertEqual(m.uc.reg_read(m.regs[2]), STACK)
                execute(m, 'copy_setting', TEMP + STRIDE, dest)
                self.assertEqual(m.get(buf + 4 * n, fmt), src)
            for unknown in (0, MODE + 1, TEMP + 13 * STRIDE, MODE + 13 * STRIDE):
                m.call(wrapper, unknown, TEMP, STRIDE)
                m.call(wrapper, MODE, unknown, STRIDE)
                execute(m, 'copy_setting', TEMP + STRIDE, MODE)
                self.assertEqual(m.get(buf + 4 * n, fmt),
                                 tuple(8 if i % 11 else 0 for i in range(n)))
                self.assertEqual(m.get(buf, fmt), src)

    def test_restore_order(self):
        from unicorn import UC_HOOK_CODE
        for slots in (7, 12, 18):
            with self.subTest(slots=slots), tempfile.TemporaryDirectory() as temp:
                m = NativeModel(slots, Path(temp) / 'build')
                n = len(m.layout['values'])
                for page in (0x17, 0x25, 0x26, 0x2c):
                    m.uc.mem_map(page << 20, 1 << 20)
                events = []
                def observe(cpu, addr, size, data):
                    x0 = m.regs[0]
                    if addr == NOTIFY:
                        events.append((addr, cpu.reg_read(x0)))
                    elif addr in UPDATES:
                        value, descriptor, attr = m.get(cpu.reg_read(x0), 'QQI')
                        events.append((addr, attr, cpu.reg_read(x0 + 1), m.get(descriptor + 16, 'I')[0]))
                    else:
                        events.append(addr)
                for site in set([OPEN, LOCK, UNLOCK, CLOSE, NOTIFY, *UPDATES, *FINISH]):
                    m.put(site, 'I', 0xd65f03c0)
                    m.uc.hook_add(UC_HOOK_CODE, observe, begin=site, end=site)
                values = tuple(range(1, n + 1))
                for buf in (m.layout['full_fields'], m.layout['temporary_setting']):
                    m.put(buf, f'{n}I', *values)
                execute(m, 'copy_setting', MODE + 12 * STRIDE, TEMP)
                def transaction(i):
                    k = i % 11
                    v = values[i] if k else 0
                    return [OPEN, LOCK, (UPDATES[k], m.layout['attributes'][i], v, v),
                            FINISH[k], UNLOCK, CLOSE]
                expected = [e for i in range(n) for e in transaction(i)]
                expected += [(NOTIFY, 0x14e9 + 18 * i) for i in range(11)]
                for call in [('restore_native_setting', TEMP), ('load_setting', 12),
                             ('load_saved',), ('restore_native_setting', MODE + 12 * STRIDE)]:
                    events.clear()
                    execute(m, *call)
                    self.assertEqual(len(events), len(expected))
                    self.assertEqual(events, expected)
                events.clear()
                for call in [('restore_native_setting', MODE + 1), ('load_setting', 13),
                             ('load_setting', 0xffffffff)]:
                    execute(m, *call)
                self.assertEqual(events, [])
                attr = m.layout['attributes'][-1]
                write = m.get(m.layout['operations'] + 48 * attr + 32, 'Q')[0]
                m.put(LOCAL, 'I', n)
                m.call(write, LOCAL)
                self.assertEqual(events, transaction(n - 1) + [(NOTIFY, 0x14e9 + 180)])


if __name__ == '__main__':
    unittest.main()
