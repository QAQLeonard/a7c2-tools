"""Read ARM short-descriptor tables in offline model memory only."""
import struct

def translate(u, first, address):
    def get(at):
        return struct.unpack('<I', u.mem_read(at, 4))[0]
    l1 = get(first + (address >> 20) * 4)
    if l1 & 3 == 2:
        return dict(physical=(l1 & 0xFFF00000) + (address & 0xFFFFF),
            xn=bool(l1 & 16), entry_address=first + (address >> 20) * 4, descriptor=l1)
    if l1 & 3 != 1:
        raise AssertionError('Invalid native first-level descriptor')
    pte_at = (l1 & 0xFFFFFC00) + ((address >> 12) & 255) * 4
    l2 = get(pte_at)
    if l2 & 2 != 2:
        raise AssertionError('Invalid native small-page descriptor')
    return dict(physical=(l2 & 0xFFFFF000) + (address & 4095), xn=bool(l2 & 1),
                entry_address=pte_at, descriptor=l2)
