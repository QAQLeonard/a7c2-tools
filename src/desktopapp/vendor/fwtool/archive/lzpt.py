"""A decoder for LZPT compressed image files"""
# Kernel source: arch/arm/include/asm/mach/warmboot.h
# Kernel source: arch/arm/mach-cxd90014/include/mach/cmpr.h

import io
from stat import *

from . import *
from .. import lz77
from ..io import *
from ..util import *

# struct wbi_lzp_hdr
LzptHeader = Struct('LzptHeader', [
 ('magic', Struct.STR % 4),
 ('blockSize', Struct.INT32),
 ('tocOffset', Struct.INT32),
 ('tocSize', Struct.INT32),
])
# CMPR_LZPART_MAGIC
lzptHeaderMagic = b'TPZL'

# struct wbi_lzp_entry
LzptTocEntry = Struct('LzptTocEntry', [
 ('offset', Struct.INT32),
 ('size', Struct.INT32),
])

def isLzpt(file):
 """Checks if the LZTP header is present"""
 header = LzptHeader.unpack(file)
 return header and header.magic == lzptHeaderMagic

def readLzpt(file):
 """Decodes an LZTP image and returns its contents"""
 header = LzptHeader.unpack(file)
 if header is None:
  raise ValueError('Truncated LZPT header')

 if header.magic != lzptHeaderMagic:
  raise Exception('Wrong magic')

 if header.blockSize > 26 or header.tocSize % LzptTocEntry.size:
  raise ValueError('Invalid LZPT header bounds')

 file.seek(0, io.SEEK_END)
 fileSize = file.tell()
 if header.tocOffset + header.tocSize > fileSize:
  raise ValueError('LZPT TOC exceeds image length')

 tocEntries = []
 for offset in range(0, header.tocSize, LzptTocEntry.size):
  entry = LzptTocEntry.unpack(file, header.tocOffset + offset)
  if entry is None or entry.offset + entry.size > fileSize:
   raise ValueError('LZPT TOC entry exceeds image length')
  tocEntries.append(entry)

 blockBytes = 1 << header.blockSize

 def generateChunks():
  for entry in tocEntries:
   file.seek(entry.offset)
   raw = file.read(entry.size)
   if len(raw) != entry.size:
    raise ValueError('Truncated LZPT block')
   block = io.BytesIO(raw)

   read = 0
   while read < blockBytes:
    contents = lz77.inflateLz77(block)
    if not contents:
     raise ValueError('Empty LZ77 block in LZPT stream')
    yield contents
    read += len(contents)

 yield UnixFile(
  path = '',
  size = -1,
  mtime = 0,
  mode = S_IFREG,
  uid = 0,
  gid = 0,
  contents = ChunkedFile(generateChunks),
 )
