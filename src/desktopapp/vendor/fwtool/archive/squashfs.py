import io
from stat import *
import zlib

from . import *
from ..util import *

SquashfsSuper = Struct('SquashfsSuper', [
 ('magic', Struct.STR % 4),
 ('inodeCount', Struct.INT32),
 ('modificationTime', Struct.INT32),
 ('blockSize', Struct.INT32),
 ('fragmentEntryCount', Struct.INT32),
 ('compressionId', Struct.INT16),
 ('blockLog', Struct.INT16),
 ('flags', Struct.INT16),
 ('idCount', Struct.INT16),
 ('versionMajor', Struct.INT16),
 ('versionMinor', Struct.INT16),
 ('rootInodeRef', Struct.INT64),
 ('bytesUsed', Struct.INT64),
 ('idTableStart', Struct.INT64),
 ('xattrIdTableStart', Struct.INT64),
 ('inodeTableStart', Struct.INT64),
 ('directoryTableStart', Struct.INT64),
 ('fragmentTableStart', Struct.INT64),
 ('exportTableStart', Struct.INT64),
])
squashfsSuperMagic = b'hsqs'

SquashfsInodeHeader = Struct('SquashfsInodeHeader', [
 ('inodeType', Struct.INT16),
 ('permissions', Struct.INT16),
 ('uidIdx', Struct.INT16),
 ('gidIdx', Struct.INT16),
 ('modifiedTime', Struct.INT32),
 ('inodeNumber', Struct.INT32),
])
squashfsInodeTypeBasicDirectory = 1
squashfsInodeTypeBasicFile = 2
squashfsInodeTypeBasicSymlink = 3
squashfsInodeTypeExtendedDirectory = 8
squashfsInodeTypeExtendedFile = 9
squashfsInodeTypeExtendedSymlink = 10

SquashfsBasicDirectoryInode = Struct('SquashfsBasicDirectoryInode', [
 ('dirBlockStart', Struct.INT32),
 ('hardLinkCount', Struct.INT32),
 ('fileSize', Struct.INT16),
 ('blockOffset', Struct.INT16),
 ('parentInodeNumber', Struct.INT32),
])

SquashfsExtendedDirectoryInode = Struct('SquashfsExtendedDirectoryInode', [
 ('hardLinkCount', Struct.INT32),
 ('fileSize', Struct.INT32),
 ('dirBlockStart', Struct.INT32),
 ('parentInodeNumber', Struct.INT32),
 ('indexCount', Struct.INT16),
 ('blockOffset', Struct.INT16),
 ('xattrIdx', Struct.INT32),
])

SquashfsBasicFileInode = Struct('SquashfsBasicFileInode', [
 ('blocksStart', Struct.INT32),
 ('fragmentBlockIndex', Struct.INT32),
 ('blockOffset', Struct.INT32),
 ('fileSize', Struct.INT32),
])

SquashfsExtendedFileInode = Struct('SquashfsExtendedFileInode', [
 ('blocksStart', Struct.INT64),
 ('fileSize', Struct.INT64),
 ('sparse', Struct.INT64),
 ('hardLinkCount', Struct.INT32),
 ('fragmentBlockIndex', Struct.INT32),
 ('blockOffset', Struct.INT32),
 ('xattrIdx', Struct.INT32),
])

SquashfsSymlinkInode = Struct('SquashfsSymlinkInode', [
 ('hardLinkCount', Struct.INT32),
 ('targetSize', Struct.INT32),
])

SquashfsDirectoryHeader = Struct('SquashfsDirectoryHeader', [
 ('count', Struct.INT32),
 ('start', Struct.INT32),
 ('inodeNumber', Struct.INT32),
])

SquashfsDirectoryEntry = Struct('SquashfsDirectoryEntry', [
 ('offset', Struct.INT16),
 ('inodeOffset', Struct.INT16),
 ('type', Struct.INT16),
 ('nameSize', Struct.INT16),
])

SquashfsFragmentBlockEntry = Struct('SquashfsFragmentBlockEntry', [
 ('start', Struct.INT64),
 ('size', Struct.INT32),
 ('unused', 4),
])

def isSquashfs(file):
 super = SquashfsSuper.unpack(file)
 return super and super.magic == squashfsSuperMagic

def readSquashfs(file):
 super = SquashfsSuper.unpack(file)

 if not super or super.magic != squashfsSuperMagic:
  raise Exception('Wrong magic')
 if super.versionMajor != 4 or super.versionMinor != 0:
  raise Exception('Wrong version')
 if super.blockLog > 20 or not super.blockSize or (1 << super.blockLog) != super.blockSize:
  raise Exception('Wrong block size')
 if super.compressionId != 1:
  raise Exception('Compression unsupported')

 def readMetadata(start, offset, size):
  if offset < 0 or size < 0:
   raise Exception('Invalid SquashFS metadata range')
  block = io.BytesIO()
  file.seek(start)
  while block.tell() < offset + size:
   rawHeader = file.read(2)
   if len(rawHeader) < 2:
    raise Exception('Truncated SquashFS metadata header')
   header = parse16le(rawHeader)
   length = header & 0x7fff
   if length == 0:
    raise Exception('Zero-length SquashFS metadata block')
   data = file.read(length)
   if len(data) < length:
    raise Exception('Truncated SquashFS metadata block')
   if not (header & 0x8000):
    data = zlib.decompress(data)
   if not data:
    raise Exception('Empty SquashFS metadata block')
   block.write(data)
  result = block.getvalue()[offset:offset+size]
  if len(result) < size:
   raise Exception('Truncated SquashFS metadata slice')
  return result

 def readTable(start, count, size):
  if count == 0:
   return []
  entriesPerBlock = 0x2000 // size
  file.seek(start)
  blockOffsets = []
  for i in range((count + entriesPerBlock - 1) // entriesPerBlock):
   rawOffset = file.read(8)
   if len(rawOffset) < 8:
    raise Exception('Truncated SquashFS table offset')
   blockOffsets.append(parse64le(rawOffset))
  blocks = [readMetadata(o, 0, min(((count - i * entriesPerBlock) * size), 0x2000)) for i, o in enumerate(blockOffsets)]
  return [block[i:i+size] for block in blocks for i in range(0, len(block), size)]

 fragments = [SquashfsFragmentBlockEntry.unpack(entry) for entry in readTable(super.fragmentTableStart, super.fragmentEntryCount, SquashfsFragmentBlockEntry.size)]
 ids = [parse32le(entry) for entry in readTable(super.idTableStart, super.idCount, 4)]

 def readInode(start, offset, path='', activeDirs=frozenset()):
  nodeKey = (start, offset)
  start += super.inodeTableStart
  inode = SquashfsInodeHeader.unpack(readMetadata(start, offset, SquashfsInodeHeader.size))

  if inode.inodeType in (squashfsInodeTypeBasicDirectory, squashfsInodeTypeExtendedDirectory):
   if nodeKey in activeDirs:
    raise Exception('Cyclic SquashFS directory')
   nextDirs = activeDirs | {nodeKey}
   inodeStruct = SquashfsBasicDirectoryInode if inode.inodeType == squashfsInodeTypeBasicDirectory else SquashfsExtendedDirectoryInode
   f = inodeStruct.unpack(readMetadata(start, offset + SquashfsInodeHeader.size, inodeStruct.size))
   if f.fileSize < 3:
    raise Exception('Invalid SquashFS directory size')
   dir = io.BytesIO(readMetadata(super.directoryTableStart + f.dirBlockStart, f.blockOffset, f.fileSize - 3))

   yield UnixFile(
    path = path or '/',
    size = 0,
    mtime = inode.modifiedTime,
    mode = S_IFDIR | inode.permissions,
    uid = ids[inode.uidIdx],
    gid = ids[inode.gidIdx],
    contents = None,
   )

   while True:
    header = dir.read(SquashfsDirectoryHeader.size)
    if header == b'':
     break
    if len(header) < SquashfsDirectoryHeader.size:
     raise Exception('Truncated SquashFS directory header')
    header = SquashfsDirectoryHeader.unpack(header)
    for i in range(header.count + 1):
     rawEntry = dir.read(SquashfsDirectoryEntry.size)
     if len(rawEntry) < SquashfsDirectoryEntry.size:
      raise Exception('Truncated SquashFS directory entry')
     entry = SquashfsDirectoryEntry.unpack(rawEntry)
     rawName = dir.read(entry.nameSize + 1)
     if len(rawName) < entry.nameSize + 1:
      raise Exception('Truncated SquashFS directory entry name')
     name = rawName.decode('ascii')
     for f in readInode(header.start, entry.offset, path + '/' + name, nextDirs):
      yield f

  elif inode.inodeType in (squashfsInodeTypeBasicFile, squashfsInodeTypeExtendedFile):
   inodeStruct = SquashfsBasicFileInode if inode.inodeType == squashfsInodeTypeBasicFile else SquashfsExtendedFileInode
   f = inodeStruct.unpack(readMetadata(start, offset + SquashfsInodeHeader.size, inodeStruct.size))
   blockCount = f.fileSize // super.blockSize if f.fragmentBlockIndex != 0xffffffff else (f.fileSize + super.blockSize - 1) // super.blockSize
   blockSizes = readMetadata(start, offset + SquashfsInodeHeader.size + inodeStruct.size, blockCount * 4)
   blockSizes = [parse32le(blockSizes[i:i+4]) for i in range(0, len(blockSizes), 4)]

   contents = io.BytesIO()
   file.seek(f.blocksStart)
   for blockSize in blockSizes:
    s = min(f.fileSize - contents.tell(), super.blockSize)
    if blockSize == 0:
     contents.write(b'\0' * s)
    else:
     stored = blockSize & ~(1 << 24)
     block = file.read(stored)
     if len(block) < stored:
      raise Exception('Truncated SquashFS data block')
     if not (blockSize & (1 << 24)):
      block = zlib.decompress(block)
     if len(block) > s:
      raise Exception('Oversized SquashFS data block')
     contents.write(block.ljust(s, b'\0'))
   if f.fragmentBlockIndex != 0xffffffff:
    if f.fragmentBlockIndex >= len(fragments):
     raise Exception('Invalid SquashFS fragment index')
    fragment = fragments[f.fragmentBlockIndex]
    file.seek(fragment.start)
    stored = fragment.size & ~(1 << 24)
    block = file.read(stored)
    if len(block) < stored:
     raise Exception('Truncated SquashFS fragment block')
    if not (fragment.size & (1 << 24)):
     block = zlib.decompress(block)
    remaining = f.fileSize - contents.tell()
    piece = block[f.blockOffset:f.blockOffset+remaining]
    if len(piece) != remaining:
     raise Exception('Truncated SquashFS fragment slice')
    contents.write(piece)

   contents.seek(0)
   yield UnixFile(
    path = path,
    size = f.fileSize,
    mtime = inode.modifiedTime,
    mode = S_IFREG | inode.permissions,
    uid = ids[inode.uidIdx],
    gid = ids[inode.gidIdx],
    contents = contents,
   )

  elif inode.inodeType in (squashfsInodeTypeBasicSymlink, squashfsInodeTypeExtendedSymlink):
   f = SquashfsSymlinkInode.unpack(readMetadata(start, offset + SquashfsInodeHeader.size, SquashfsSymlinkInode.size))
   target = readMetadata(start, offset + SquashfsInodeHeader.size + SquashfsSymlinkInode.size, f.targetSize)

   yield UnixFile(
    path = path,
    size = len(target),
    mtime = inode.modifiedTime,
    mode = S_IFLNK | inode.permissions,
    uid = ids[inode.uidIdx],
    gid = ids[inode.gidIdx],
    contents = io.BytesIO(target),
   )

  else:
   raise Exception('Unknown inode type')

 for f in readInode((super.rootInodeRef >> 16) & 0xffffffff, super.rootInodeRef & 0xffff):
  yield f
