"""A parser for ext2 file system images"""

import os
from stat import *

from . import *
from ..io import *
from ..util import *

Ext2Header = Struct('Ext2Header', [
 ('bootRecord', 1024),
 ('inodesCount', Struct.INT32),
 ('blocksCount', Struct.INT32),
 ('...', 16),
 ('blockSize', Struct.INT32),
 ('...', 4),
 ('blocksPerGroup', Struct.INT32),
 ('...', 4),
 ('inodesPerGroup', Struct.INT32),
 ('...', 12),
 ('magic', Struct.STR % 2),
 ('...', 30),
 ('inodeSize', Struct.INT16),
 ('...', 934),
])
ext2HeaderMagic = b'\x53\xef'

Ext2Bgd = Struct('Ext2BlockGroupDescriptor', [
 ('...', 8),
 ('inodeTableBlock', Struct.INT32),
 ('...', 20),
])

Ext2Inode = Struct('Ext2Inode', [
 ('mode', Struct.INT16),
 ('uid', Struct.INT16),
 ('size', Struct.INT32),
 ('atime', Struct.INT32),
 ('ctime', Struct.INT32),
 ('mtime', Struct.INT32),
 ('dtime', Struct.INT32),
 ('gid', Struct.INT16),
 ('...', 14),
 ('blocks', Struct.STR % 60),
 ('...', 28),
])

Ext2DirEntry = Struct('Ext2DirEntry', [
 ('inode', Struct.INT32),
 ('size', Struct.INT16),
 ('nameSize', Struct.INT8),
 ('fileType', Struct.INT8),
])

def isExt2(file):
 header = Ext2Header.unpack(file)
 if not header or header.magic != ext2HeaderMagic:
  return False
 if header.blockSize > 6 or not (header.blocksCount and header.blocksPerGroup and header.inodesPerGroup):
  return False
 file.seek(0, os.SEEK_END)
 return file.tell() >= (1024 << header.blockSize) * header.blocksCount

def readExt2(file):
 header = Ext2Header.unpack(file)

 if not header or header.magic != ext2HeaderMagic:
  raise Exception('Wrong magic')
 if header.blockSize > 6 or not (header.blocksCount and header.blocksPerGroup and header.inodesPerGroup and header.inodesCount):
  raise Exception('Invalid ext2 superblock')
 inodeSize = header.inodeSize or Ext2Inode.size
 if inodeSize < Ext2Inode.size:
  raise Exception('Invalid ext2 inode size')

 blockSize = 1024 << header.blockSize

 bdgOffset = max(blockSize, 2048)
 numBlockGroups = (header.blocksCount-1) // header.blocksPerGroup + 1
 inodeTables = []
 for i in range(numBlockGroups):
  bgd = Ext2Bgd.unpack(file, bdgOffset + i * Ext2Bgd.size)
  if not bgd or bgd.inodeTableBlock >= header.blocksCount:
   raise Exception('Invalid ext2 block group descriptor')
  inodeTables.append(bgd.inodeTableBlock)

 def readInode(i, path = '', activeDirs = frozenset()):
  if i < 1 or i > header.inodesCount:
   raise Exception('Invalid ext2 inode number')
  group = (i - 1) // header.inodesPerGroup
  if group >= len(inodeTables):
   raise Exception('Invalid ext2 inode group')
  inode = Ext2Inode.unpack(file, inodeTables[group] * blockSize + ((i-1) % header.inodesPerGroup) * inodeSize)
  if not inode:
   raise Exception('Truncated ext2 inode table')

  def generateChunks(contents=inode.blocks, size=inode.size, mode=inode.mode):
   if S_ISLNK(mode) and size <= len(contents):
    # Fast symlinks
    yield contents[:size]
    return

   ptrs = []
   for level in range(15, 11, -1):
    # resolve indirect pointers
    contents = contents[:level*4]
    for ptr in ptrs[level:]:
     if ptr != 0:
      if ptr >= header.blocksCount:
       raise Exception('Invalid ext2 indirect block pointer')
      file.seek(ptr * blockSize)
      block = file.read(blockSize)
      if len(block) < blockSize:
       raise Exception('Truncated ext2 indirect block')
      contents += block
    ptrs = [parse32le(contents[j:j+4]) for j in range(0, len(contents), 4)]

   read = 0
   for ptr in ptrs:
    if read < size:
     if ptr == 0:
      block = b'\0' * blockSize
     else:
      if ptr >= header.blocksCount:
       raise Exception('Invalid ext2 data block pointer')
      file.seek(ptr * blockSize)
      block = file.read(blockSize)
      if len(block) < blockSize:
       raise Exception('Truncated ext2 data block')
     chunk = block[:size-read]
     yield chunk
     read += len(chunk)

  isDir = S_ISDIR(inode.mode)

  contents = ChunkedFile(generateChunks, inode.size)
  yield UnixFile(
   path = path,
   size = inode.size if not isDir else 0,
   mtime = inode.mtime,
   mode = inode.mode,
   uid = inode.uid,
   gid = inode.gid,
   contents = contents if S_ISREG(inode.mode) or S_ISLNK(inode.mode) else None,
  )

  if isDir:
   if i in activeDirs:
    raise Exception('Cyclic ext2 directory')
   nextDirs = activeDirs | {i}
   while contents.tell() < inode.size:
    rawEntry = contents.read(Ext2DirEntry.size)
    if len(rawEntry) < Ext2DirEntry.size:
     raise Exception('Truncated ext2 directory entry')
    entry = Ext2DirEntry.unpack(rawEntry)
    if entry.size < Ext2DirEntry.size or entry.size % 4 != 0:
     raise Exception('Invalid ext2 directory entry size')
    if contents.tell() - Ext2DirEntry.size + entry.size > inode.size:
     raise Exception('Ext2 directory entry exceeds directory size')
    rest = contents.read(entry.size - Ext2DirEntry.size)
    if len(rest) < entry.size - Ext2DirEntry.size:
     raise Exception('Truncated ext2 directory entry payload')
    if entry.inode == 0:
     continue
    if entry.size < Ext2DirEntry.size + entry.nameSize:
     raise Exception('Invalid ext2 directory entry name size')
    name = rest[:entry.nameSize].decode('ascii')
    if name != '.' and name != '..':
     for f in readInode(entry.inode, path + '/' + name, nextDirs):
      yield f

 for f in readInode(2):
  yield f
