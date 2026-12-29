"""Parser for the .dat file contained in the updater executable"""

from collections import namedtuple
import io
import re
import shutil

from ..io import FilePart
from ..util import *

DatFile = namedtuple('DatFile', 'normalUsbDescriptors, updaterUsbDescriptors, isLens, firmwareData')

DatHeader = Struct('DatHeader', [
 ('magic', Struct.STR % 8),
])
datHeaderMagic = b'\x89\x55\x46\x55\x0d\x0a\x1a\x0a'

DatChunkHeader = Struct('DatChunkHeader', [
 ('size', Struct.INT32),
 ('type', Struct.STR % 4),
], Struct.BIG_ENDIAN)

DatvChunk = Struct('DatvChunk', [
 ('dataVersion', Struct.INT16),
 ('isLens', Struct.INT16),
], Struct.BIG_ENDIAN)
datvChunkType = b'DATV'
datvDataVersion = 0x100

ProvChunk = Struct('ProvChunk', [
 ('protocolVersion', Struct.INT16),
 ('reserved', 2),
], Struct.BIG_ENDIAN)
provChunkType = b'PROV'
provProtocolVersion = 0x100

UdidChunkHeader = Struct('UdidChunkHeader', [
 ('descriptorCount', Struct.INT32),
], Struct.BIG_ENDIAN)
udidChunkType = b'UDID'

UdidChunkDescriptor = Struct('UdidChunkDescriptor', [
 ('pid', Struct.INT16),
 ('vid', Struct.INT16),
 ('mode', Struct.INT8),
 ('reserved', 3),
], Struct.BIG_ENDIAN)
descriptorTypeNormal = 1
descriptorTypeUpdater = 2

fdatChunkType = b'FDAT'

DendChunk = Struct('DendChunk', [
 ('crc', Struct.INT32),
], Struct.BIG_ENDIAN)
dendChunkType = b'DEND'

def findDat(paths):
 """Guesses the .dat file from a list of filenames"""
 return [path for path in paths if re.search(r'/FirmwareData_([^/]+)\.dat$', path)][0]

def isDat(file):
 """Returns true if the data provided is a dat file"""
 header = DatHeader.unpack(file)
 return header and header.magic == datHeaderMagic

def readChunks(file):
 header = DatHeader.unpack(file)
 if header is None or header.magic != datHeaderMagic:
  raise ValueError('Invalid or incomplete DAT header')

 file.seek(0, io.SEEK_END)
 fileSize = file.tell()
 chunks = []
 required = {datvChunkType: DatvChunk.size, provChunkType: ProvChunk.size,
             udidChunkType: UdidChunkHeader.size, fdatChunkType: 1}
 seen = set()
 offset = DatHeader.size
 while True:
  chunk = DatChunkHeader.unpack(file, offset)
  if chunk is None:
   raise ValueError('Incomplete DAT chunk header or missing DEND')
  offset += DatChunkHeader.size
  if offset + chunk.size > fileSize:
   raise ValueError('DAT chunk exceeds file length: %r' % chunk.type)
  if chunk.type in required:
   if chunk.type in seen or chunk.size < required[chunk.type]:
    raise ValueError('Duplicate or incomplete DAT chunk: %r' % chunk.type)
   seen.add(chunk.type)
  chunks.append((chunk.type, FilePart(file, offset, chunk.size)))
  offset += chunk.size
  if chunk.type == dendChunkType:
   if chunk.size != DendChunk.size or offset != fileSize:
    raise ValueError('Invalid DAT terminator or trailing data')
   break

 if seen != required.keys():
  raise ValueError('Missing required DAT chunks: %r' % sorted(required.keys() - seen))
 dend = DendChunk.unpack(file, fileSize - DendChunk.size)
 if _calcCrc(file, fileSize) != dend.crc:
  raise ValueError('Wrong DAT checksum')
 return chunks, offset

def writeChunks(chunks, file):
 file.seek(0)
 file.write(DatHeader.pack(magic=datHeaderMagic))
 offset = DatHeader.size

 for type, contents in chunks:
  file.seek(offset)
  file.write(b'\0' * DatChunkHeader.size)
  contents.seek(0)
  shutil.copyfileobj(contents, file)
  size = contents.tell()
  if size > 0xffffffff:
   raise ValueError('DAT chunk exceeds 32-bit length: %r' % type)
  file.seek(offset)
  file.write(DatChunkHeader.pack(type=type, size=size))
  offset += DatChunkHeader.size + size

 return offset

def _calcCrc(file, fileSize):
 return crc32(FilePart(file, 0, fileSize - DatChunkHeader.size - DendChunk.size))

def readDat(file):
 """Reads a .dat file"""
 chunkList, _ = readChunks(file)
 chunks = dict(chunkList)

 datv = DatvChunk.unpack(chunks[datvChunkType])
 if datv.dataVersion != datvDataVersion or datv.isLens not in [0, 1]:
  raise Exception('Wrong data version')

 prov = ProvChunk.unpack(chunks[provChunkType])
 if prov.protocolVersion != provProtocolVersion:
  raise Exception('Wrong protocol version')

 descriptors = {descriptorTypeNormal: [], descriptorTypeUpdater: []}
 udid = chunks[udidChunkType]
 count = UdidChunkHeader.unpack(udid).descriptorCount
 if UdidChunkHeader.size + count * UdidChunkDescriptor.size > udid.size:
  raise ValueError('Incomplete DAT USB descriptor table')
 for i in range(count):
  descriptor = UdidChunkDescriptor.unpack(udid, UdidChunkHeader.size + i * UdidChunkDescriptor.size)
  if descriptor.mode not in descriptors:
   raise ValueError('Unknown DAT USB descriptor mode')
  descriptors[descriptor.mode].append((descriptor.vid, descriptor.pid))

 return DatFile(
  normalUsbDescriptors = descriptors[descriptorTypeNormal],
  updaterUsbDescriptors = descriptors[descriptorTypeUpdater],
  isLens = bool(datv.isLens),
  firmwareData = chunks[fdatChunkType],
 )

def writeDat(dat, file):
 descriptors = [(descriptorTypeNormal, dat.normalUsbDescriptors), (descriptorTypeUpdater, dat.updaterUsbDescriptors)]
 udidChunk = io.BytesIO()
 udidChunk.write(UdidChunkHeader.pack(descriptorCount=sum(len(descs) for type, descs in descriptors)))
 for type, descs in descriptors:
  for vid, pid in descs:
   udidChunk.write(UdidChunkDescriptor.pack(vid=vid, pid=pid, mode=type))

 fileSize = writeChunks([
  (datvChunkType, io.BytesIO(DatvChunk.pack(dataVersion=datvDataVersion, isLens=dat.isLens))),
  (provChunkType, io.BytesIO(ProvChunk.pack(protocolVersion=provProtocolVersion))),
  (udidChunkType, udidChunk),
  (fdatChunkType, dat.firmwareData),
  (dendChunkType, io.BytesIO(b'\0' * DendChunk.size)),
 ], file)

 crc = _calcCrc(file, fileSize)
 file.seek(fileSize - DendChunk.size)
 file.write(DendChunk.pack(crc=crc))
