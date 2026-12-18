"""Private firmware fixtures are optional. Synthetic cases need no camera."""
import os
from pathlib import Path
import struct
import sys
import unittest

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from displacement import phase_evidence
from photo_profile import CALL, CP_BASE, END, VECTOR, WAIT, Conflict, compose, cp_edits
from profile_replay import check_pair, check_wait
from raw_group import validate


class GroupTests(unittest.TestCase):
    def test_16_distinct_shots_must_share_exposure_and_group(self):
        rows = [dict(file=f'frame{i}.ARW', model='ILCE-7CM2',
                     pixel_shift=dict(group_id=7, shot=i, count=16),
                     exposure_fields={'33434': '01', '33437': '02', '34855': '03'})
                for i in range(16, 0, -1)]
        result = validate(rows, count=16)
        self.assertEqual(result['ordered_files'][0], 'frame1.ARW')
        self.assertFalse(result['physical_shift_verified'])
        with self.assertRaises(ValueError):
            validate(rows)  # default continues to require exactly four
        with self.assertRaises(ValueError):
            validate(rows[1:], count=16)
        for field, value in [('group_id', 8), ('shot', 15), ('count', 4), ('shot', 0)]:
            bad = dict(rows[0], pixel_shift=dict(rows[0]['pixel_shift'], **{field: value}))
            with self.assertRaises(ValueError):
                validate([bad, *rows[1:]], count=16)
        rows[5]['exposure_fields']['34855'] = '04'
        with self.assertRaises(ValueError):
            validate(rows, count=16)

    def test_ordered_grid_permits_axis_changes_but_rejects_repeated_squares(self):
        xy = np.array([[0,0],[2,0],[2,2],[0,2], [0,1],[2,1],[2,3],[0,3],
                       [1,0],[3,0],[3,2],[1,2], [1,1],[3,1],[3,3],[1,3]]) / 2
        rotated = xy[:, ::-1] * [-1, 1] + [7.1, -4.2]
        self.assertTrue(phase_evidence(rotated)['consistent_with_sixteen_phases'])
        unordered = xy.copy()
        unordered[[8, 9]] = unordered[[9, 8]]
        for inputs in (np.zeros_like(xy), np.tile(xy[:4], (4, 1)), xy * 2, unordered):
            self.assertFalse(phase_evidence(inputs)['consistent_with_sixteen_phases'])
        with self.assertRaises(ValueError):
            phase_evidence(xy[:4])


class ControllerTests(unittest.TestCase):
    def test_wait_wrapper_calls_and_return_abi(self):
        cp = bytearray(0x1140B80)
        for row in cp_edits():
            cp[row.offset:row.offset+len(row.replacement)] = row.replacement
        # The synthetic frame flag getter uses the same register interface.
        from keystone import Ks, KS_ARCH_ARM, KS_MODE_THUMB
        thumb = Ks(KS_ARCH_ARM, KS_MODE_THUMB)
        getter = bytes(thumb.asm('movw r0,#0xba5c; movt r0,#0x171; ldrb r0,[r0]; bx lr')[0])
        at = 0xAC15DE - CP_BASE
        cp[at:at+len(getter)] = getter
        self.assertEqual(check_wait(bytes(cp))['wait_cases'], 4)

    def test_entries_stay_in_pixel_shift_code(self):
        from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
        md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        plans = {e.offset + CP_BASE: e for e in cp_edits()}
        self.assertEqual(set(plans), {VECTOR, CALL, 0x418F26, 0xAA8682})
        self.assertEqual(VECTOR + len(plans[VECTOR].replacement), END)
        code = list(md.disasm(plans[VECTOR].replacement, VECTOR))
        self.assertEqual([i.op_str for i in code if i.mnemonic == 'b.w'], ['#0xaa87ce', '#0xaa8692'])
        self.assertLess(next(i.address for i in code if i.mnemonic == 'b.w'), WAIT)
        self.assertEqual(next(md.disasm(plans[CALL].replacement, CALL)).op_str, f'#{WAIT:#x}')


@unittest.skipUnless(os.environ.get('A7C2_PIXELSHIFT_PAIR'), 'Needs private AP and CP files')
class PrivatePairTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directory = Path(os.environ['A7C2_PIXELSHIFT_PAIR'])
        cls.ap = (directory / 'appFw.so').read_bytes()
        cls.cp = (directory / 'cpapp-b.bin').read_bytes()

    def test_full_native_profile(self):
        report = check_pair(self.ap, self.cp)
        self.assertFalse(report['physical_shift_verified'])
        self.assertTrue(report['ordinary_fallback_verified'])

    def test_foreign_code_and_partial_pairs_rejected(self):
        a, c = compose(self.ap, self.cp, enabled=True)
        for ap, cp in ((a, self.cp), (self.ap, c)):
            with self.assertRaises(Conflict):
                compose(ap, cp, enabled=True)
        bad = bytearray(self.cp)
        bad[WAIT - CP_BASE] ^= 1
        with self.assertRaises(Conflict):
            compose(self.ap, bad, enabled=True)
        bad_ap = bytearray(a)
        from photo_profile import ap_edits
        row = next(r for r in ap_edits(a) if len(r.original) == 8)
        struct.pack_into('<Q', bad_ap, row.offset, 0)
        with self.assertRaises(Conflict):
            compose(bad_ap, c, enabled=False)

    def test_foreign_lcd_and_startup_bytes_survive_apply_and_remove(self):
        cp = bytearray(self.cp)
        cp[0xB273E0:0xB27490] = bytes(range(176))
        original = bytes(cp)
        a, c = compose(self.ap, original, enabled=True)
        self.assertEqual(c[0xB273E0:0xB27490], original[0xB273E0:0xB27490])
        self.assertEqual(c[0xA000:0x20000], original[0xA000:0x20000])
        self.assertEqual(compose(a, c, enabled=False), (self.ap, original))
