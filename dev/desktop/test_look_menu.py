"""Check Creative Look registration and classification for #139.

Only generated code runs. The original rows, property reader and menu
constructors are fixtures. This does not simulate dial events or stepping.
"""
from pathlib import Path
import struct
import sys
import tempfile
import unittest

from test_look_exclusions import FLAGS, NativeModel, ROOT, SOURCE

sys.path[:0] = [str(SOURCE), str(ROOT / 'src' / 'looks')]
try:
    from ap_extra_look_activation import activation_hooks
    from ap_extra_look_attributes import attribute_range_selector
    from ap_extra_look_menu import menu_hooks
    from link_ap_extra_look_model import asm
    from looktool.fixedlookscode import CLASSIFY, PREDICATE, code
finally:
    del sys.path[:2]


ITEMS = 0x5998e48
REVERSE = 0x3dd2960
PROPERTY = 0x1e1
CURRENT = 0x1080000
CATALOG = 0x1081000


class LookMenuTests(unittest.TestCase):
    def test_expansion_requires_an_unambiguous_reverse_mapping(self):
        from ap_extra_look_menu import checked_menu_property

        def check(*pairs, extras=6):
            data = b''.join(struct.pack('<II', *p) for p in pairs)
            data = data.rjust(5424 * 8, b'\0')
            def read(addr, count):
                self.assertEqual((addr, count), (REVERSE, len(data)))
                return data
            return checked_menu_property(read, extras)

        first = (0x7f8, PROPERTY)
        for extras in (1, 6, 12):
            self.assertEqual(check((0x7f9, PROPERTY), first, extras=extras), PROPERTY)
            self.assertEqual(check(first, (0x1532 + extras, PROPERTY), extras=extras), PROPERTY)
            for invalid in ((), ((0x7f9, PROPERTY),), ((0x7f8, 0),),
                            (first, (0x7f8, 2)), (first, (0x1531 + extras, 2))):
                with self.subTest(extras=extras, invalid=invalid), self.assertRaises(ValueError):
                    check(*invalid, extras=extras)
        with self.assertRaises(ValueError):
            checked_menu_property(lambda addr, count: b'\0' * (count - 1), 1)

    def read_registration(self, model, row, extras):
        """Capture both calls and decode the appended records by constructor."""
        from unicorn import UC_HOOK_CODE
        from unicorn.arm64_const import UC_ARM64_REG_X0

        calls = []

        def capture(cpu, address, size, data):
            calls.append(tuple(cpu.reg_read(UC_ARM64_REG_X0 + i) for i in range(3)))
            # Distinct results check that the wrapper preserves the original.
            cpu.reg_write(UC_ARM64_REG_X0, len(calls))

        address = row['original']
        model.uc.mem_write(address, asm(['ret'], address))
        hook = model.uc.hook_add(UC_HOOK_CODE, capture, begin=address, end=address)
        args = (CATALOG, CATALOG + 32, CATALOG + 48)
        try:
            self.assertEqual(model.call(row['wrapper'], *args), 1)
        finally:
            model.uc.hook_del(hook)
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[0], args)
        target, first, end = calls[1]
        self.assertEqual(target, CATALOG)
        stride, fmt = (16, 'QQ') if row['kind'] == 0 else (8, 'II')
        self.assertEqual(end - first, extras * stride)
        result = dict(model.get(at, fmt) for at in range(first, end, stride))
        self.assertEqual(set(result), set(range(0x1532, 0x1532 + extras)))
        return result

    def test_menu_records_reverse_property_aliases_and_activation(self):
        with tempfile.TemporaryDirectory() as temp:
            for slots in range(7, 19):
                with self.subTest(slots=slots):
                    model = NativeModel(slots, Path(temp) / str(slots))
                    self.check_menu(model, slots)

    def check_menu(self, model, slots):
        extras = slots - 6
        # The original nineteen records include raw 16 (hidden) and the
        # two built-in looks whose raw values are 17 and 18.
        for i, raw in enumerate([*range(10), 17, 18, *range(10, 16), 16]):
            at = ITEMS + 184 * i
            model.put(at, 'II', 0x7ec + i, 0x7ec + i)
            model.put(at + 0x60, 'I', raw)
        # Unrelated rows precede the original six. Do not rely on array order.
        for i in range(6):
            model.put(REVERSE + 8 * (5423 - i), 'II', 0x7f8 + i, PROPERTY)
        # Exercise the model's actual Current Look range route separately
        # from the per-slot settings. No shutdown event runs here.
        allowed = bytes(int(i != 16) for i in range(19))
        model.uc.mem_write(FLAGS + 512, allowed)
        model.put(0x56c4118 + 24 * 0x66b, 'Q', 0x1234)
        model.call(model.symbols['a7look_model_init'], 0, 0x1020000, 0x1021000)
        model.call(*model.register)
        self.assertEqual(set(dict(model.pairs)), set(range(19 + extras)))
        base = model.layout['menu_items']
        self.assertEqual(model.uc.mem_read(base, 19 * 184), model.uc.mem_read(ITEMS, 19 * 184))

        model.uc.mem_map(0x1c20000, 0x10000)
        cursor = 0x4000000
        model.uc.mem_map(cursor, 0x10000)

        def emit(lines):
            nonlocal cursor
            address = cursor
            data = asm(lines(address) if callable(lines) else lines, address)
            model.uc.mem_write(address, data)
            cursor += len(data)
            return address

        menu = menu_hooks(emit, model.symbols, model.layout, slots)
        activation = activation_hooks(emit, slots)
        def ptr(reg, addr):
            return [f'adrp {reg},{addr & ~4095}',f'add {reg},{reg},#{addr & 4095}']
        selector = attribute_range_selector(emit, ptr, model.layout)
        from unicorn.arm64_const import UC_ARM64_REG_X19, UC_ARM64_REG_X3, UC_ARM64_REG_X4
        model.put(selector['site'] + 8, 'I', 0xd65f03c0)  # stop before the native validator
        model.uc.reg_write(UC_ARM64_REG_X19, 0x66b)
        model.call(selector['wrapper'])
        descriptor = model.uc.reg_read(UC_ARM64_REG_X4)
        self.assertEqual(descriptor, model.layout['current_look_range'])
        validator, bitmap, count = model.get(descriptor, 'QQQ')
        self.assertEqual(model.uc.reg_read(UC_ARM64_REG_X3), validator)
        self.assertEqual((validator, count), (0x1234, 19 + extras))
        self.assertEqual(model.uc.mem_read(bitmap, count), allowed + bytes([1]) * extras)
        self.assertEqual(model.uc.mem_read(FLAGS + 512, 19), allowed)
        self.assertEqual(menu['menu_items'], 19 + extras)
        self.assertEqual(menu['model_items'], 18 + extras)
        self.assertEqual([row['kind'] for row in menu['entries']], [0, 1, 2, 3])
        items, reverse, alias_a, alias_b = [
            self.read_registration(model, row, extras) for row in menu['entries']]
        for offset in range(extras):
            key, raw = 0x1532 + offset, 19 + offset
            item = items[key]
            self.assertEqual(item, base + 184 * raw)
            self.assertEqual(model.get(item, 'III'), (key, key, 0x0200ab32 + offset))
            self.assertEqual(model.get(item + 0x60, 'I'), (raw,))
            self.assertEqual(reverse[key], PROPERTY)
            self.assertEqual((alias_a[key], alias_b[key]), (key, key))
            self.assertEqual(model.call(model.get(item + 0x98, 'Q')[0]), 0)
            self.assertEqual(model.call(model.symbols['a7look_model_index'], raw), 18 + offset)
            self.assertEqual(model.call(activation['rows'][0]['wrapper'], raw), 18 + offset)
            model.call(activation['rows'][1]['wrapper'], raw, 0, CURRENT)
            self.assertEqual(model.get(CURRENT, 'B'), (248 - offset,))

    def test_classifier_and_predicate_for_every_mask(self):
        """Only unassigned native customs should offer the mutable base picker."""
        from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM
        from unicorn.arm64_const import (UC_ARM64_REG_LR, UC_ARM64_REG_PC,
                                        UC_ARM64_REG_SP, UC_ARM64_REG_X0, UC_ARM64_REG_X1)

        stop, stack = CURRENT + 0x100, CURRENT + 0xff0
        for mask in range(64):
            cpu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
            for page in (CURRENT, CLASSIFY & ~4095, PREDICATE & ~4095, 0x2e06000):
                cpu.mem_map(page, 4096)
            generated = code(mask)
            for site in (CLASSIFY, PREDICATE):
                cpu.mem_write(site, generated[site])
            for site in (0x2e06cc0, 0x2e068cc):
                cpu.mem_write(site, asm(['ret'], site))
            cpu.mem_write(0x21ab658, asm([f'mov x0,#{CURRENT & 65535}',
                f'movk x0,#{CURRENT >> 16},lsl #16', 'ret'], 0x21ab658))
            for slots in range(7, 19):
                for slot in range(1, slots + 1):
                    key = 0x7f8 + slot - 1 if slot <= 6 else 0x1532 + slot - 7
                    expected = int(slot <= 6 and not mask & (1 << (slot - 1)))
                    cpu.mem_write(CURRENT, key.to_bytes(4, 'little'))
                    for site in (CLASSIFY, PREDICATE):
                        cpu.reg_write(UC_ARM64_REG_LR, stop)
                        cpu.reg_write(UC_ARM64_REG_SP, stack)
                        # The classifier must fetch the current property.
                        # Only the direct predicate receives the ID in X1.
                        cpu.reg_write(UC_ARM64_REG_X1, key if site == PREDICATE else 0)
                        cpu.emu_start(site, stop, count=64)
                        self.assertEqual(cpu.reg_read(UC_ARM64_REG_PC), stop)
                        self.assertEqual(cpu.reg_read(UC_ARM64_REG_SP), stack)
                        self.assertEqual(cpu.reg_read(UC_ARM64_REG_X0), expected,
                                         (mask, slots, slot, site))


if __name__ == '__main__':
    unittest.main()
