"""CAM_CAP_INIT/5056e lease across separate native calls, offline only.

Original task,lock,reference and pin instructions run on explicit synthetic
objects. Stopping at final backing free is an unresolved boundary, not a
successful destructor, pixel read, timer interval or on-camera retention.
"""
import argparse
import hashlib
import io
import json
import struct
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from elftools.elf.elffile import ELFFile
from unicorn import UC_HOOK_CODE
from unicorn import arm_const as R

from support.build import compile_shared
from support.memory import STOP
from support.raw_lease_model import Fixture, LEASE, POOL, NODE, NAMES
from support.reference import CP_LOAD_BASE as BASE, SPECS

KIND, TASK, STACK_BASE = 0x5056e, 134, 0x2c12000


def exercise(elf, cp, *, guard=True):
    f = Fixture(elf, cp, memory_guard=guard,
                component_names=(*NAMES, 'precapture_raw_context'),
                extra_regions=((STACK_BASE, 8192),))
    cases = []

    def reset(**options):
        f.reset(**dict({'task':TASK, 'kind':KIND, 'pins':1, 'size':73400320}, **options))
        f.stack_top = STACK_BASE + 0x1f00

    def held(serial=1):
        assert f.call(NAMES[0], LEASE, 9, serial, 0x8400) == (0, STOP)
        assert f.state() == dict(phase=1, owners=2, pins=2, lock=0, IRQ=False)

    # A return from hold leaves the pin/reference alive after lock/IRQ release.
    reset()
    original = bytes(f.u.mem_read(POOL, 64))
    held()
    assert struct.unpack('<8I', f.u.mem_read(LEASE, 32)) == (
        1, 9, 1, 0x8400, KIND, 77, 1, 0)
    assert struct.unpack('<4I', f.u.mem_read(LEASE+32, 16)) == (
        0x100000, 5, 73400320, 0)
    held_state = f.state()
    assert f.call('precapture_raw_context') == (0, STOP)
    assert f.state() == held_state
    assert f.call(NAMES[1], LEASE, 9, 1) == (0, STOP)
    assert f.state() == dict(phase=2, owners=1, pins=1, lock=0, IRQ=False)
    assert bytes(f.u.mem_read(POOL, 64)) == original
    cases.append(dict(case='separate_hold_and_drop_restore_native_counts',
                      returned_held_state=held_state, final=f.state()))
    before = f.state()
    assert f.call(NAMES[1], LEASE, 9, 1) == (-22, STOP)
    assert f.state() == before and not f.calls
    cases.append(dict(case='duplicate_drop_has_no_native_calls'))

    # Original photography releases ITS pin and owner; the adapter stays held.
    reset()
    held()
    assert f.call(0x4e66f0, 0x6c, native=True, thumb=False) == (0, STOP)
    assert f.call(0xb16b4c, 0x8400, native=True) == (0, STOP)
    assert f.call(0xb16bd6, 0x8400, native=True) == (0, STOP)
    assert f.call(0x4e68a8, 0x6c, native=True, thumb=False) == (0, STOP)
    assert f.state() == dict(phase=1, owners=1, pins=1, lock=0, IRQ=False)
    assert f.get(POOL) == KIND and f.get(POOL+4) == 77
    assert f.get(NODE+0x28) == POOL and f.get(NODE+0x2c) == 77
    cases.append(dict(case='original_unpin_and_owner_drop_leave_our_lease_alive',
                      state=f.state(), original_native_calls=True))
    _, boundary = f.call(NAMES[1], LEASE, 9, 1)
    assert boundary == BASE+0xb14ed6 and f.state()['phase'] == 3
    assert f.state()['owners'] == 1 and f.state()['pins'] == 0
    cases.append(dict(case='final_owner_drop_stops_before_backing_free',
                      state=f.state(), boundary_FILE=hex(boundary-BASE),
                      terminal_release_proven=False, call_returned=False))
    before = f.state()
    assert f.call(NAMES[1], LEASE, 9, 1) == (-22, STOP)
    assert f.state() == before and not f.calls
    cases.append(dict(case='unresolved_final_release_cannot_be_replayed'))

    for label, setup in [
        ('wrong_task', {'task':136}), ('wrong_type', {'kind':0x50504}),
        ('busy_lock', {'occupied':1}), ('stale_generation', {'generation':2}),
        ('owners_full', {'owners':255}), ('pins_full', {'pins':255}),
        ('no_nodes', {'count':0}), ('too_many_nodes', {'count':13}),
        ('wrong_domain', {'high':8}),
        ('span_out_of_root', {'offset':0x3ffff000, 'size':8192}),
    ]:
        reset(**setup)
        f.u.mem_write(LEASE, bytes(4)+b'\xa5'*220)
        original = bytes(f.u.mem_read(POOL, 64))
        status, boundary = f.call(NAMES[0], LEASE, 9, 2, 0x8400)
        assert status != 0 and boundary == STOP
        assert bytes(f.u.mem_read(POOL, 64)) == original
        assert bytes(f.u.mem_read(LEASE, 224)) == bytes(4)+b'\xa5'*220
        assert '0xb16778' not in f.calls and '0xb16a52' not in f.calls
        cases.append(dict(case=label+'_refuses_before_ownership', status=status))

    for label, address, value, setup in [
        ('node_address', POOL+16, 0x35000000, {}),
        ('foreign_node_owner', NODE+0x28, POOL+64, {}),
        ('node_sequence', NODE+0x2c, 78, {}),
        ('duplicate_node', POOL+20, NODE, {'count':2, 'size':4096}),
        ('offset_carry', NODE+16, 0xffffffff, {}),
        ('offset_crosses_root', NODE+16, 0x3fffffff, {}),
    ]:
        reset(**setup)
        f.put(address, value)
        original = bytes(f.u.mem_read(POOL, 64))
        assert f.call(NAMES[0], LEASE, 9, 3, 0x8400) == (-116, STOP)
        assert bytes(f.u.mem_read(POOL, 64)) == original
        assert f.get(LEASE) == 0 and '0xb16778' not in f.calls
        cases.append(dict(case=label+'_refuses_before_ownership'))

    reset()
    f.stack_top = STACK_BASE+0x700
    assert f.call(NAMES[0], LEASE, 9, 4, 0x8400) == (-75, STOP)
    assert '0x4e66f0' not in f.calls and f.get(LEASE) == 0
    cases.append(dict(case='low_stack_refuses_before_lock'))
    reset()
    f.u.reg_write(R.UC_ARM_REG_CPSR, 0x93)
    assert f.call(NAMES[0], LEASE, 9, 4, 0x8400) == (-25, STOP)
    assert '0x4e66f0' not in f.calls and f.get(LEASE) == 0
    cases.append(dict(case='original_get_task_refuses_masked_IRQ'))

    reset(count=12, size=4096)
    f.put(NODE+16, 32)
    assert f.call(NAMES[0], LEASE, 9, 5, 0x8400) == (0, STOP)
    assert f.get(LEASE+24) == 12 and f.get(LEASE+32) == 0x100020
    assert f.call(NAMES[1], LEASE, 9, 5) == (0, STOP)
    cases.append(dict(case='twelve_distinct_nodes_and_native_address_offset'))

    for label, address, value in [
        ('foreign_kind_in_lease', LEASE+16, 0x50504),
        ('oversized_lease_count', LEASE+24, 13),
        ('sequence_changed', POOL+4, 78),
        ('descriptor_changed', LEASE+32, 0x200000),
        ('node_offset_changed', NODE+16, 32),
    ]:
        reset()
        held()
        f.put(address, value)
        original = bytes(f.u.mem_read(POOL, 64))
        assert f.call(NAMES[1], LEASE, 9, 1) == (-116, STOP)
        assert f.get(LEASE) == 3 and bytes(f.u.mem_read(POOL, 64)) == original
        assert '0xb16b4c' not in f.calls and '0xb16bd6' not in f.calls
        cases.append(dict(case=label+'_preserves_unresolved_lease'))

    reset()
    # An explicit adversarial source change AFTER preflight must be caught
    # against the actual original pin output without inventing a pin return.
    def changed(cpu, at, size, user):
        if at == BASE+0xb16a52:
            f.put(NODE+16, 0xffffffff)
    hook = f.u.hook_add(UC_HOOK_CODE, changed)
    assert f.call(NAMES[0], LEASE, 9, 6, 0x8400) == (-5, STOP)
    f.u.hook_del(hook)
    assert f.state() == dict(phase=3, owners=2, pins=2, lock=0, IRQ=False)
    assert '0xb16b4c' not in f.calls and '0xb16bd6' not in f.calls
    cases.append(dict(case='changed_native_pin_output_retains_UNKNOWN', state=f.state()))
    assert not f.pixel_reads
    return cases, f.code_spans


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('cp', 'current-cp', 'zig', 'output'):
        p.add_argument('--'+name, type=Path, required=True)
    p.add_argument('--config', type=Path,
                   help='Retained DmmCfg: execute original allocator and final-release continuation')
    p.add_argument('--execution-control-only', action='store_true')
    a = p.parse_args()
    cp, current = a.cp.read_bytes(), a.current_cp.read_bytes()
    assert hashlib.sha256(cp).hexdigest() == SPECS['a7c2-2.01']['sha256']
    a.output.mkdir(exist_ok=False)
    elf = a.output/'init-retention.elf'
    source = Path(__file__).with_name('cp_raw_lease.c')
    compile_shared(a.zig, 'thumb', elf, [source],
                   extra_flags=('-mrestrict-it', '-DPRECAPTURE_RAW_INIT_PROFILE=1'))
    e = ELFFile(io.BytesIO(elf.read_bytes()))
    text = e.get_section_by_name('.text')
    instructions = list(Cs(CS_ARCH_ARM, CS_MODE_THUMB).disasm(text.data(), text['sh_addr']))
    assert not any(i.mnemonic.startswith('it') and i.mnemonic != 'it' for i in instructions)
    cases, spans = exercise(elf, cp, guard=not a.execution_control_only)
    if not a.execution_control_only:
        assert cases == exercise(elf, cp, guard=False)[0]
    assert len(current) == len(cp)
    assert all(current[at:at+size] == cp[at:at+size] for at, size in spans)
    integration = None
    if a.config:
        if a.execution_control_only:
            p.error('Configuration continuation has its own memory observer;use the primary run')
        from support.backing_config import audit
        integration = audit(cp,a.config.read_bytes(),retained_lease_adapter=elf)
        assert all(current[s['offset']:s['offset']+s['bytes']] ==
                   cp[s['offset']:s['offset']+s['bytes']] for s in integration['source_spans'])
    report = dict(schema='OFFLINE_INIT_RAW_RETENTION/1', camera_io=False,
        installed=False, physical_retention_proven=False, physical_interval_measured=False,
        task=TASK, kind=KIND, cases=cases, original_services_stubbed=False,
        physical_pixels_read=False, terminal_backing_completion_proven=False,
        independent_execution_control=a.execution_control_only,
        current_native_spans_match=True,
        original_configuration_retention=integration,
        source_sha256={str(x):hashlib.sha256(x.read_bytes()).hexdigest()
                       for x in (Path(__file__), source, source.with_suffix('.h'))},
        selected_original_FILE_spans=[dict(offset=hex(at),bytes=size) for at,size in sorted(spans)])
    (a.output/'report.private.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    print(len(cases), 'INIT retention cases passed;final backing free remains an explicit boundary;no USB')


if __name__ == '__main__':
    main()
