"""A parser for axfs file system images"""

from stat import *
import zlib

from . import *
from ..io import *
from ..util import *

AxfsHeader = Struct('AxfsHeader', [
 ('magic', Struct.STR % 4),
 ('signature', Struct.STR % 16),
 ('digest', Struct.STR % 40),
 ('blockSize', Struct.INT32),
 ('files', Struct.INT64),
 ('size', Struct.INT64),
 ('blocks', Struct.INT64),
 ('mmapSize', Struct.INT64),
 ('regions', Struct.STR % 144),
 ('...', 13),
], Struct.BIG_ENDIAN)
axfsHeaderMagic = b'\x48\xA0\xE4\xCD'
axfsHeaderSignature = b'Advanced XIP FS\0'

AxfsRegionDesc = Struct('AxfsRegionDesc', [
 ('offset', Struct.INT64),
 ('size', Struct.INT64),
 ('compressedSize', Struct.INT64),
 ('maxIndex', Struct.INT64),
 ('tableByteDepth', Struct.INT8),
 ('incore', Struct.INT8),
], Struct.BIG_ENDIAN)

axfsRegions = [
 'strings',
 'xip',
 'byteAligned',
 'compressed',

 # tableRegions:
 'nodeType',
 'nodeIndex',
 'cnodeOffset',
 'cnodeIndex',
 'banodeOffset',
 'cblockOffset',
 'fileSize',
 'nameOffset',
 'numEntries',
 'modeIndex',
 'arrayIndex',
 'modes',
 'uids',
 'gids',
]

def isAxfs(file):
 header = AxfsHeader.unpack(file)
 return header and header.magic == axfsHeaderMagic and header.signature == axfsHeaderSignature

def readAxfs(file):
 header = AxfsHeader.unpack(file)
 if header is None or header.magic != axfsHeaderMagic or header.signature != axfsHeaderSignature:
  raise ValueError('Wrong magic')

 regions = {}
 tables = {}
 for i, k in enumerate(axfsRegions):
  region = AxfsRegionDesc.unpack(file, parse64be(header.regions[i*8:(i+1)*8]))
  if region is None:
   raise ValueError('Truncated AXFS region descriptor')
  regions[k] = FilePart(file, region.offset, region.size)
  if i >= 4:
   regionData = regions[k].read()
   if len(regionData) < region.tableByteDepth * region.maxIndex:
    raise ValueError('Truncated AXFS table region')
   tables[k] = [sum([regionData[j*region.maxIndex+idx] << (8*j) for j in range(region.tableByteDepth)]) for idx in range(region.maxIndex)]

 def readInode(id, path='', visited=frozenset()):
  if id in visited:
   raise ValueError('AXFS directory cycle detected')
  if id < 0 or id >= len(tables['fileSize']):
   raise ValueError('AXFS inode index out of range')
  size = tables['fileSize'][id]
  nameOffset = tables['nameOffset'][id]
  mode = tables['modes'][tables['modeIndex'][id]]
  uid = tables['uids'][tables['modeIndex'][id]]
  gid = tables['gids'][tables['modeIndex'][id]]
  numEntries = tables['numEntries'][id]
  arrayIndex = tables['arrayIndex'][id]

  name = bytearray()
  regions['strings'].seek(nameOffset)
  while b'\0' not in name:
   chunk = regions['strings'].read(1024)
   if not chunk:
    raise ValueError('Unterminated AXFS filename')
   name.extend(chunk)
   if len(name) > 65536:
    raise ValueError('AXFS filename exceeds limit')
  name = bytes(name).partition(b'\0')[0].decode('ascii')

  path += name if id != 0 else ''
  isDir = S_ISDIR(mode)

  def generateChunks(arrayIndex=arrayIndex, numEntries=numEntries, size=size):
   read = 0
   for i in range(numEntries):
    nodeType = tables['nodeType'][arrayIndex + i]
    nodeIndex = tables['nodeIndex'][arrayIndex + i]
    if nodeType == 0:
     regions['xip'].seek(nodeIndex << 12)
     contents = regions['xip'].read(4096)
    elif nodeType == 1:
     cnodeIndex = tables['cnodeIndex'][nodeIndex]
     startOff = tables['cblockOffset'][cnodeIndex]
     endOff = tables['cblockOffset'][cnodeIndex+1]
     if endOff < startOff:
      raise ValueError('Invalid AXFS compressed block range')
     regions['compressed'].seek(startOff)
     contents = zlib.decompress(regions['compressed'].read(endOff - startOff))
    elif nodeType == 2:
     regions['byteAligned'].seek(tables['banodeOffset'][nodeIndex])
     if size < read:
      raise ValueError('AXFS chunk read overflow')
     contents = regions['byteAligned'].read(size - read)
    else:
     raise ValueError('Unknown type')
    yield contents
    read += len(contents)

  yield UnixFile(
   path = path,
   size = size if not isDir else 0,
   mtime = 0,
   mode = mode,
   uid = uid,
   gid = gid,
   contents = ChunkedFile(generateChunks, size) if S_ISREG(mode) or S_ISLNK(mode) else None,
  )

  if isDir:
   seen = visited | {id}
   for i in range(numEntries):
    for f in readInode(arrayIndex + i, path + '/', seen):
     yield f

 for f in readInode(0):
  yield f
