"""Exercise the public mode codec adapters with synthetic map entries only."""
from pathlib import Path
import struct
import sys
import tempfile
import unittest

from test_look_exclusions import NativeModel, SOURCE

MODE, TEMP, STRIDE = 0x8839ae8, 0x88a06c8, 0x2074
STACK_FIELDS, PAYLOADS = 0x1070000, 0x1080000
LOOKUP, CATALOG = 0x2f3b3f8, 0x88d9260


class LookCodecTests(unittest.TestCase):
    def test_rebind_between_export_import_and_backup(self):
        from unicorn import UC_HOOK_CODE
        from unicorn.arm64_const import UC_ARM64_REG_X21, UC_ARM64_REG_X27
        sys.path.insert(0, str(SOURCE))
        try:
            from ap_extra_look_codec import codec_hooks
            from link_ap_extra_look_model import asm
        finally:
            sys.path.pop(0)

        for slots in (7, 12, 18):
            with self.subTest(slots=slots), tempfile.TemporaryDirectory() as temp:
                m = NativeModel(slots, Path(temp) / 'build')
                n = len(m.layout['attributes'])
                live = [0x02cf1ad9+2*i for i in range(n)]
                m.put(0x1020000, f'{n}I', *live)
                m.put(0x1021000, f'{n}I', *(k+1 for k in live))
                m.call(m.symbols['a7look_model_init'], 0, 0x1020000, 0x1021000)
                fixed = m.get(m.layout['setting_fields']+24, 'Q')[0]
                temporary = m.layout['temporary_setting']
                m.uc.mem_map(0x2f00000, 1 << 20)
                m.uc.mem_map(0x4000000, 0x10000)
                cursor = 0x4000000

                def emit(lines):
                    nonlocal cursor
                    addr = cursor
                    code = asm(lines(addr) if callable(lines) else lines, addr)
                    m.uc.mem_write(addr, code)
                    cursor += len(code)
                    return addr

                def ptr(reg, addr):
                    return [f'adrp {reg},{addr & ~4095}', f'add {reg},{reg},#{addr & 4095}']

                hooks = codec_hooks(emit, ptr, m.symbols, slots)
                for row in hooks['rows']:
                    m.put(row['original'], 'I', 0xd65f03c0)  # stub serializer
                export, load = (r['wrapper'] for r in hooks['rows'])
                backup = hooks['backup']['wrapper']
                actions = {export: 'export', load: 'import', backup: 'backup'}
                records = {key: PAYLOADS+48*i for i, key in enumerate(live)}
                metadata = []
                for i, key in enumerate(live):
                    prefix = struct.pack('<IIQH', m.layout['attributes'][i], 1, 4, 0x1234)
                    metadata.append(prefix)
                    m.put(records[key], '18sBBIQQQ', prefix, 0, 0, 0xfeed, 0, 0, 4)

                def lookup(cpu, address, size, user_data):
                    x0 = m.regs[0]
                    self.assertEqual(cpu.reg_read(x0), CATALOG)
                    key = m.get(cpu.reg_read(x0+1), 'I')[0]
                    cpu.reg_write(x0, records[key])

                m.put(LOOKUP, 'I', 0xd65f03c0)
                m.uc.hook_add(UC_HOOK_CODE, lookup, begin=LOOKUP, end=LOOKUP)
                # Reuse the very same 48-byte rows. The previous operation's
                # source or destination must be gone, including a stack import.
                for action, owner, stack, buffer in (
                    (export, MODE+12*STRIDE, 0, fixed+12*STRIDE),
                    (load, STACK_FIELDS-STRIDE, STACK_FIELDS, STACK_FIELDS),
                    (backup, TEMP+12*STRIDE, 0, temporary+12*n*4),
                    (load, TEMP, 0, temporary),
                    (export, MODE+1, 0, 0),
                    (export, TEMP+STRIDE, 0, temporary+n*4),
                    (load, TEMP+13*STRIDE, 0, 0),
                    (load, MODE, 0, fixed),
                    (backup, 0, 0, 0),
                ):
                    with self.subTest(action=actions[action], owner=hex(owner)):
                        m.uc.reg_write(UC_ARM64_REG_X21, owner+0x2070)
                        m.uc.reg_write(UC_ARM64_REG_X27, stack)
                        m.call(action, CATALOG, 0x1020000, 0)
                        for i, key in enumerate(live):
                            p = buffer+4*i if buffer else 0
                            source, destination = (0, p) if action == load else (p, 0)
                            self.assertEqual(m.get(records[key], '18sBBIQQQ'),
                                (metadata[i], int(bool(buffer)), int(action == backup),
                                 0xfeed, source, destination, 4), hex(key))


if __name__ == '__main__':
    unittest.main()
