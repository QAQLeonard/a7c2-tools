"""Offline checks of the public look UI adapters during a simulated PP change.

The caller supplies the inhibition and index transitions. No firmware image,
physical Fn events, device connection or Sony PP routines are used.
"""
from pathlib import Path
import sys
import tempfile
import unittest

from test_look_exclusions import FLAGS, NativeModel, SOURCE, STACK

sys.path.insert(0, str(SOURCE))
try:
    from ap_extra_look_attributes import attribute_flag_guards
    from ap_extra_look_ui import OLD_DESCRIPTORS, ui_descriptor_hooks
    from link_ap_extra_look_model import asm
finally:
    sys.path.pop(0)


class InhibitionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.models = {}
        for slots in range(7, 19):
            model = NativeModel(slots, Path(temp.name) / str(slots))
            model.uc.mem_map(0x4000000, 0x10000)
            cursor = 0x4000000

            def emit(lines):
                nonlocal cursor
                addr = cursor
                code = asm(lines(addr) if callable(lines) else lines, addr)
                model.uc.mem_write(addr, code)
                cursor += len(code)
                return addr

            def ptr(reg, address):
                return [f'adrp {reg},{address & ~4095}', f'add {reg},{reg},#{address & 4095}']

            hooks = ui_descriptor_hooks(emit, ptr, model.layout, slots)
            guards = attribute_flag_guards(emit, 0x379e)
            cls.models[slots] = model, hooks, guards

    def test_group_and_item_inhibition_release_independently(self):
        for slots, (m, _, _) in self.models.items():
            with self.subTest(slots=slots):
                group, item = FLAGS + 256, FLAGS + 257 + 10
                try:
                    for a,b in ((0,0),(1,0),(1,1),(0,1),(0,0),(0,1),(1,1),(1,0),(0,0)):
                        m.put(group, 'B', a)
                        m.put(item, 'B', b)
                        for raw in range(19, m.count):
                            callback = m.get(m.layout['menu_items'] + 184*raw + 0x98, 'Q')[0]
                            self.assertEqual(m.call(callback), a or b, (slots,raw,a,b))
                        self.assertEqual(m.get(group, 'B'), (a,))
                        self.assertEqual(m.get(item, 'B'), (b,))
                    # When the whole group is disabled the per-item flag
                    # may be unavailable too. Do not consume its old value.
                    m.put(group,'B',1)
                    original=m.get(m.layout['current_look_flags']+16+8*19,'Q')[0]
                    try:
                        m.put(m.layout['current_look_flags']+16+8*19,'Q',0)
                        first=m.get(m.layout['menu_items']+184*19+0x98,'Q')[0]
                        self.assertEqual(m.call(first),1)
                        m.put(group,'B',0)
                        self.assertEqual(m.call(first),1)
                    finally:
                        m.put(m.layout['current_look_flags']+16+8*19,'Q',original)
                    self.assertEqual(m.call(first),0)
                finally:
                    m.put(group, 'B', 0)
                    m.put(item, 'B', 0)

    def test_menu_availability_and_editors_reject_unavailable_index(self):
        from unicorn.arm64_const import (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X20,
            UC_ARM64_REG_X21, UC_ARM64_REG_SP, UC_ARM64_REG_PC, UC_ARM64_REG_NZCV)
        for slots, (m, hooks, _) in self.models.items():
            u = m.uc
            count = slots + 12  # 18 native parameter rows plus slots above six
            def availability(base, index):
                for reg,val in [(UC_ARM64_REG_X0,base),(UC_ARM64_REG_X1,24),(UC_ARM64_REG_X20,index),
                                (UC_ARM64_REG_SP,STACK),(UC_ARM64_REG_NZCV,0xa0000000)]:
                    u.reg_write(reg,val)
                u.emu_start(hooks[-1]['wrapper'],0x21ae03c,count=180)
                self.assertEqual(u.reg_read(UC_ARM64_REG_PC),0x21ae03c)
                self.assertEqual(u.reg_read(UC_ARM64_REG_SP),STACK)
                self.assertEqual(u.reg_read(UC_ARM64_REG_NZCV),0xa0000000)
                return u.reg_read(UC_ARM64_REG_X0)
            for n, base in enumerate(OLD_DESCRIPTORS):
                with self.subTest(slots=slots, family=n+3):
                    sentinel = m.layout['unavailable_descriptor']
                    self.assertNotIn(sentinel,m.layout['descriptors'])
                    last = m.layout['descriptors'][-11+n+3]
                    m.put(last,'I',123+n)
                    for index in [*range(count), count, 40, 0xffffffff, 0xffffffffffffffff, count-1, 0]:
                        available = availability(base, index)
                        u.reg_write(UC_ARM64_REG_X21, index)
                        m.call(hooks[n]['wrapper'])
                        editor = u.reg_read(UC_ARM64_REG_X21)
                        if index < 18:
                            self.assertEqual(available, base + index*24)
                            # The synthetic descriptor getter returns 0x1000000.
                            self.assertEqual(editor, 0x1000000 + index*24)
                        elif index < count:
                            want = m.layout['descriptors'][(index-18)*11 + n+3]
                            self.assertEqual((available,editor), (want,want))
                        else:
                            self.assertEqual((available,editor), (sentinel,sentinel))
                            self.assertEqual(m.get(sentinel + 20,'B'), (1,))
                            self.assertEqual(m.get(sentinel + 8,'Q'), (sentinel,))
                    self.assertEqual(m.get(last,'I'),(123+n,))
            # The shared site also handles unrelated native descriptor groups.
            self.assertEqual(availability(0x1090000, count), 0x1090000 + count*24)

    def test_repeated_menu_transitions_preserve_the_selected_field(self):
        """Vary restriction order, missing-index encodings and the active slot."""
        from unicorn.arm64_const import UC_ARM64_REG_X21
        for slots, (m, hooks, _) in self.models.items():
            with self.subTest(slots=slots):
                group, item = FLAGS + 256, FLAGS + 257 + 10
                invalid = (0xffffffffffffffff, 0xffffffff, slots + 12, 40)
                # Leave every slot at a distinct edit, separate from its
                # committed value. Simulated PP transitions own only flags.
                for i, address in enumerate(m.layout['descriptors']):
                    m.put(address, 'I', 1+i)
                    m.put(address+16, 'I', 200+i)
                start = m.layout['descriptors'][0]
                size = 40 * len(m.layout['descriptors'])
                before = m.uc.mem_read(start,size)
                try:
                    for cycle in range(128):
                        extra = cycle % (slots-6)
                        family = (cycle + cycle//(slots-6)) % 8
                        editor = hooks[family]['wrapper']
                        callback = m.get(m.layout['menu_items'] + 184*(19+extra) + 0x98,'Q')[0]
                        field = m.layout['descriptors'][11*extra+3+family]
                        first,second = (group,item) if cycle%2 else (item,group)
                        for a,b in ((0,0),(1,0),(1,1),(0,1),(0,0)):
                            m.put(first,'B',a)
                            m.put(second,'B',b)
                            unavailable = a or b
                            self.assertEqual(m.call(callback), unavailable)
                            index = invalid[cycle%4] if unavailable else 18+extra
                            m.uc.reg_write(UC_ARM64_REG_X21,index)
                            m.call(editor)
                            expected = m.layout['unavailable_descriptor'] if unavailable else field
                            self.assertEqual(m.uc.reg_read(UC_ARM64_REG_X21),expected)
                            self.assertEqual(m.uc.reg_read(m.regs[2]),STACK)
                finally:
                    m.put(group,'B',0)
                    m.put(item,'B',0)
                self.assertEqual(m.uc.mem_read(start,size),before)

    def test_attribute_dispatch_rejects_reserved_and_negative_values(self):
        from unicorn import UC_HOOK_CODE
        from unicorn.arm64_const import (UC_ARM64_REG_X0, UC_ARM64_REG_X16, UC_ARM64_REG_X17,
            UC_ARM64_REG_SP, UC_ARM64_REG_PC, UC_ARM64_REG_NZCV)
        for slots, (m, _, guards) in self.models.items():
            u = m.uc
            maximum = m.layout['attributes'][-1]
            for guard in guards:
                valid = 0x28bbcfc if guard['site']==0x28bbce0 else guard['site']+4
                for exit_at in (valid,guard['invalid']):
                    u.hook_add(UC_HOOK_CODE,lambda cpu,*_:cpu.emu_stop(),begin=exit_at,end=exit_at)
                for attr in [0, 0x66b, 0x379c, *m.layout['attributes'], 0x379e, maximum+1, 0xffffffff]:
                    expected = valid if attr<=maximum and attr!=0x379e else guard['invalid']
                    # Produce the flags of the preceding 32-bit comparison.
                    flags = 0x60000000 if attr==maximum else 0x80000000 if attr<maximum else (
                        0xa0000000 if attr==0xffffffff else 0x20000000)
                    u.reg_write(UC_ARM64_REG_X0,attr)
                    u.reg_write(UC_ARM64_REG_X16,123)
                    u.reg_write(UC_ARM64_REG_X17,456)
                    u.reg_write(UC_ARM64_REG_SP,STACK)
                    u.reg_write(UC_ARM64_REG_NZCV,flags)
                    u.emu_start(guard['wrapper'],expected,count=18)
                    self.assertEqual(u.reg_read(UC_ARM64_REG_PC),expected,(slots,guard,attr))
                    self.assertEqual(u.reg_read(UC_ARM64_REG_NZCV),flags)
                    self.assertEqual(u.reg_read(UC_ARM64_REG_SP),STACK)
                    self.assertEqual((u.reg_read(UC_ARM64_REG_X16),u.reg_read(UC_ARM64_REG_X17)),(123,456))


if __name__=='__main__':
    unittest.main()
