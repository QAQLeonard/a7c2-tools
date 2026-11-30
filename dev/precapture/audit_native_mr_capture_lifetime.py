"""Execute original cache-entry/resume/end activity flag trajectories.

Only constructor prefixes through flag publication execute. Cache construction,
queue scheduling and capture are outside this comparison; RAM is synthetic.
"""
import argparse
import itertools
import json
import struct
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from audit_native_end_preclean import Native


def audit(cp, donor, gateways, output):
    output.mkdir(exist_ok=False)
    c, a = Native(cp, output), Native(donor, output)
    flag_ranges = ((c, 0x1b1d000, 0x1a53000), (a, 0x1a07000, 0x1938000))
    for n, flags, debug in flag_ranges:
        n.map(flags, 4096)
        n.map(debug, 4096)
    config = 0x44000000
    a.map(config, 4096)
    decoded = list(Cs(CS_ARCH_ARM, CS_MODE_THUMB).disasm(
        a.raw[0xbc2ca6 - 0x108000:0xbc2cb0 - 0x108000], 0xbc2ca6))
    assert [i.mnemonic for i in decoded] == ['movw', 'movt', 'bx']
    root = int(decoded[0].op_str.split('#')[1], 0) | (int(decoded[1].op_str.split('#')[1], 0) << 16)
    a.map(root, 0x100)
    a.put(root + 0x2c, config)
    windows = json.loads((gateways / 'gateways.private.json').read_text())['windows']
    for at in (0x4751bc, 0xb0df68, 0x476196):
        assert not any(w['address'] <= at < w['address'] + w['bytes'] for w in windows)

    actions = []
    transitions = 0
    for lv, trajectory in itertools.product((0, 1), itertools.product(('construct', 'resume', 'end'), repeat=5)):
        c.cpu.mem_write(0x1b1dea4, bytes(3))
        a.cpu.mem_write(0x1a07041, bytes(3))
        a.cpu.mem_write(config + 0x1b, bytes([lv]))
        for step in trajectory:
            if step == 'construct':
                c.run(0xb0df52, 0xb0df6c, stack_delta=-40)
                a.run(0xba2196, 0xba21b8, stack_delta=-40)
            elif step == 'resume':
                c.run(0x4751ac, 0x4751c0)
                a.run(0x4bba20, 0x4bba30, ((4, config + 0x1b),))
            else:
                c.run(0x476192, 0x47619a)
                a.run(0x4b3b74)
                a.run(0x4b3c80)
            c_flags = bytes(c.cpu.mem_read(0x1b1dea4, 2))
            a_flags = bytes(a.cpu.mem_read(0x1a07041, 3))
            assert c_flags[0] == a_flags[0], (step, c_flags, a_flags)
            assert c_flags[1] == a_flags[1], (step, lv, c_flags, a_flags)
            transitions += 1
        actions.append(dict(lv_input=lv, trajectory=trajectory))
    report = dict(camera_IO=False, installed=False, production_changes=False,
                  native_flag_trajectories=len(actions), original_transition_pairs=transitions,
                  C2_capturing_matches_donor_capturing=True,
                  C2_LV_activity_matches_donor_precapture_activity_on_tested_lifecycle=True,
                  donor_LV_display_choice_not_copied_to_C2=True,
                  current_sequence_windows_do_not_override_these_sites=True,
                  source_C2_calls=dict(construct='b0df68', resume='4751bc', end='476196'),
                  arbitrary_live_states_or_hardware_transitions_qualified=False,
                  constructor_prefix_only=True, complete_precapture=False)
    (output / 'report.private.json').write_text(json.dumps(report, indent=2))
    return report


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('cp', 'donor', 'gateways', 'output'):
        p.add_argument('--' + name, type=Path, required=True)
    args = p.parse_args()
    print(json.dumps(audit(args.cp, args.donor, args.gateways, args.output), indent=2))
