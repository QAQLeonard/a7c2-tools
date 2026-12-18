"""LZ77 decompressor"""
# Kernel source: lib/lz77/lz77_inflate.c

def _readExact(file, n):
 data = file.read(n)
 if len(data) != n:
  raise ValueError('Truncated LZ77 stream')
 return data

def inflateLz77(file):
 """Decodes LZ77 compressed data"""
 type = _readExact(file, 1)[0]

 if type == 0x0f:
  _readExact(file, 1)
  data = _readExact(file, 2)
  l = data[0] | data[1] << 8
  return _readExact(file, l)
 elif type == 0xf0:
  out = bytearray()
  lengths = tuple(range(3, 17)) + (32, 64)

  while True:
   flags = _readExact(file, 1)[0]

   if flags == 0:
    # special case to improve performance
    out.extend(_readExact(file, 8))
   else:
    for i in range(8):
     if (flags >> i) & 0x1:
      data = _readExact(file, 2)
      l = lengths[data[0] >> 4]
      bd = ((data[0] & 0xf) << 8) | data[1]

      if bd == 0:
       return bytes(out)
      if bd > len(out):
       raise ValueError('LZ77 back-reference exceeds output size')

      start = len(out) - bd
      for j in range(l):
       out.append(out[start + (j % bd)])
     else:
      out.extend(_readExact(file, 1))
 else:
  raise ValueError('Unknown LZ77 type')
