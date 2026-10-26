"""Feed original target command6c payloads into the built AP module,offline.

Original property acquisition/notifications stay boundaries in the source
audit. This executes the module ABI,not an installed hook or native sender.
"""
import argparse
import json
import struct
from pathlib import Path

from audit_native_menu_update import audit
from support.elf import image_loader
from support.ap_model import call_component
from support.memory import MEM
from support.native_menu import TIMES
from support.memory import STACK, STOP
from unicorn import UC_HOOK_CODE
from unicorn import arm64_const as R
from elftools.elf.elffile import ELFFile


def verify(module, ap, state_rva):
    with module.open('rb') as stream:
        elf=ELFFile(stream)
        state_bytes=next(s['st_size'] for s in elf.get_section_by_name('.symtab').iter_symbols()
                         if s.name=='storage')
    original = audit(ap)
    cases = []
    for row in original['menu_cases']:
        u, symbols = image_loader(module, 'aarch64', ('precapture_module_call',))
        entry = symbols['precapture_module_call']

        def call(op, body=b'', size=None, output=0, output_size=0):
            if body:
                u.mem_write(MEM, body)
            result = call_component(u, entry, (1, op, MEM if body else 0,
                len(body) if size is None else size, output, output_size))
            return result if result < (1 << 31) else result - (1 << 32)

        def view():
            assert call(7, output=MEM + 0x400, output_size=36) == 1
            return struct.unpack('<9I', u.mem_read(MEM + 0x400, 36))

        event = struct.pack('<2I', 0x6c, 0) + bytes.fromhex(row['packet_hex'])
        assert call(12, event) == -22  # No implicit initialization/enable.
        assert call(1, struct.pack('<8I', 7, 0, 8, 1, 9, 20, 0, 0)) == 1
        before = view()
        assert before[1:3] == (0, 0) and before[7:] == (500, 3)
        assert call(12, event) in (0, 1)
        assert bytes(u.mem_read(MEM, len(event))) == event
        after = view()
        if row['switch']:
            assert after == before  # OFF keeps selected future config internal.
        else:
            assert after[1:3] == (1, 0)
            assert after[7:] == (TIMES[row['time']], row['trigger'] or 3)
        cases.append(dict(switch=row['switch'], time=row['time'], trigger=row['trigger'],
                          module_view=list(after)))

    # Same last module instance is ready. ABI errors never mutate its storage;
    # contention returns to the event owner,which must retain/re-deliver it.
    preserved = bytes(u.mem_read(state_rva, state_bytes))
    for body, size, wanted in (
        (struct.pack('<2I', 0x6d, 0) + bytes(8), 16, -95),
        (struct.pack('<2I', 0x6c, 1) + bytes(8), 16, -22),
        (event, 15, -22),
        (struct.pack('<2I', 0x6c, 0) + struct.pack('<HBBI', 501, 3, 0, 0), 16, -22)):
        assert call(12, body, size) == wanted
        assert bytes(u.mem_read(state_rva, state_bytes)) == preserved
    u.mem_write(state_rva, struct.pack('<I', 1))
    locked = bytes(u.mem_read(state_rva, state_bytes))
    assert call(12, event) == -16
    assert bytes(u.mem_read(state_rva, state_bytes)) == locked
    u.mem_write(state_rva, bytes(4))
    assert call_component(u, entry, (1, 12, state_rva, 16, 0, 0)) == 0xffffffea
    assert bytes(u.mem_read(state_rva, state_bytes)) == preserved
    assert call(13, output=MEM+0x600, output_size=16) == 1
    abi, reserved, callback = struct.unpack('<IIQ', u.mem_read(MEM+0x600, 16))
    assert abi == 1 and reserved == 0 and callback
    sender, payload = 0x21000000, MEM+0x100
    u.mem_map(sender, 4096)
    reached = []

    def boundary(cpu, at, size, _):
        if at == sender:
            reached.append((cpu.reg_read(R.UC_ARM64_REG_X0),cpu.reg_read(R.UC_ARM64_REG_X1)))
            cpu.emu_stop()

    u.hook_add(UC_HOOK_CODE,boundary)

    def bridge(command, packet, *, null_payload=False, null_sender=False):
        before = bytes(u.mem_read(state_rva, 5344))
        u.mem_write(payload, packet)
        p = 0 if null_payload else payload
        for reg, value in ((R.UC_ARM64_REG_X0,command),(R.UC_ARM64_REG_X1,p),
                           (R.UC_ARM64_REG_X2,0 if null_sender else sender),
                           (R.UC_ARM64_REG_SP,STACK+0x3000),(R.UC_ARM64_REG_LR,STOP)):
            u.reg_write(reg,value)
        reached.clear()
        u.emu_start(callback,STOP,count=20000)
        if null_sender:
            assert u.reg_read(R.UC_ARM64_REG_PC)==STOP and not reached
            assert bytes(u.mem_read(state_rva,5344))==before
        else:
            assert u.reg_read(R.UC_ARM64_REG_PC)==sender
            assert reached==[(command,p)]
            assert bytes(u.mem_read(state_rva,5344))==before
            continuation=u.reg_read(R.UC_ARM64_REG_LR)
            # Separate conditional post-call slice. Original native sender
            # remains unexecuted;no status or transport success is invented.
            # Allow caller memory/registers to change before its return.
            u.mem_write(payload,b'\xff'*8)
            for i in range(19):u.reg_write(getattr(R,f'UC_ARM64_REG_X{i}'),0xde000000+i)
            u.emu_start(continuation,STOP,count=20000)
            assert u.reg_read(R.UC_ARM64_REG_PC)==STOP
        value=u.reg_read(R.UC_ARM64_REG_X0)&0xffffffff
        return value if value<1<<31 else value-(1<<32)

    assert bridge(0x6c,struct.pack('<HBBI',500,3,2,0))==1
    assert view()[1:3]==(1,0) and view()[7:]==(500,3)
    held=bytes(u.mem_read(state_rva,5344))
    assert bridge(0x6d,bytes(8))==0
    assert bytes(u.mem_read(state_rva,5344))==held
    assert bridge(0x6c,bytes(8),null_payload=True)==-22
    assert bytes(u.mem_read(state_rva,5344))==held
    assert bridge(0x6c,bytes(8),null_sender=True)==-22
    assert bridge(0x6c,bytes(8))==1 and view()[1:3]==(0,0)
    return dict(schema='OFFLINE_ORIGINAL_MENU_EVENT_TO_AP_MODULE/1', camera_IO=False,
        original_payload_cases=cases, malformed_cases=4, contention_preserves_event_owner=True,
        module_storage_alias_refused=True, no_implicit_initialization=True,
        callback_descriptor_is_loaded_PC_relative=True,callback_cases=5,
        module_owned_bytes=state_bytes,
        original_sender_arguments_preserved=True,copy_precedes_original_sender=True,
        post_sender_slice_uses_explicit_return_context=True,native_sender_executed=False,
        original_dispatch_or_camera_hook_executed=False, physical_precapture_proven=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('module', 'ap', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--state-rva', type=lambda s: int(s, 0), required=True)
    args = parser.parse_args()
    report = verify(args.module, args.ap.read_bytes(), args.state_rva)
    with args.output.open('x', encoding='utf-8') as f:
        json.dump(report, f, indent=2)
    print('120 original menu payloads through AP module ABI;no camera hook installed')


if __name__ == '__main__':
    main()
