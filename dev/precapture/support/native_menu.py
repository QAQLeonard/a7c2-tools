"""Original target menu rows for offline AP audits; no device access."""
import struct

AP_SHA = '2ea02f7ecbc5bb917316fe8ef4ce5ffd87eb66efaae78ba2ce11420552df539b'
TIMES = (5,10,20,30,40,50,60,70,80,90,100,200,300,400,500,600,700,800,900,1000)


def native_rows(ap, descriptor):
    # Original AP writable segment's VA/file bias is0x10000.
    at = descriptor - 0x10000
    count = struct.unpack_from('<I', ap, at + 0x54)[0]
    pointer = struct.unpack_from('<Q', ap, at + 0x58)[0] - 0x10000
    return [struct.unpack_from('<I', ap, pointer + i * 0xb8 + 0x60)[0]
            for i in range(count)]
