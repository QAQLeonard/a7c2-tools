"""Camera-build 2.01 must stop with a precise, non-writing diagnostic."""
import unittest

from looktool import device_layout

AP_BYTES = 99960744


class SparseAP:
    """Zero-filled AP view with a few explicit ranges; no 100 MB allocation."""
    def __init__(self, size, values):
        self.size = size
        self.values = values

    def __getitem__(self, key):
        if isinstance(key, slice):
            start, stop, step = key.indices(self.size)
            if step != 1:
                raise NotImplementedError
            out = bytearray(stop - start)
            for at, raw in self.values.items():
                lo, hi = max(start, at), min(stop, at + len(raw))
                if lo < hi:
                    out[lo - start:hi - start] = raw[lo - at:hi - at]
            return bytes(out)
        return self.values.get(key, 0)


class CameraBuild201Tests(unittest.TestCase):
    def test_camera_build_converter_is_named_and_never_written(self):
        ap = SparseAP(AP_BYTES, {0x3528810: bytes.fromhex('00b03d91')})
        with self.assertRaisesRegex(ValueError, 'camera build') as caught:
            device_layout.structural_ap(ap)
        message = str(caught.exception)
        self.assertIn('#114', message)
        self.assertIn('#91', message)
        self.assertIn('no writes', message)

    def test_public_converter_window_still_passes(self):
        stock = next(row for row in device_layout.runtime()['ap_sources'] if row['kind'] == 'stock')
        window = next(row for row in stock['restore'] if row['offset'] == 0x35287f0)
        ap = SparseAP(AP_BYTES, {window['offset']: bytes.fromhex(window['hex'])})
        identity = device_layout.structural_ap(ap)
        self.assertEqual(identity['mask'], 0)

    def test_unrelated_conflict_keeps_generic_message(self):
        ap = SparseAP(AP_BYTES, {0x35287f0: bytes.fromhex('00000000')})
        with self.assertRaisesRegex(ValueError, 'Custom-slot converter bytes conflict'):
            device_layout.structural_ap(ap)


if __name__ == '__main__':
    unittest.main()
