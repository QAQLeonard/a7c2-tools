import os

class FilePart(object):
 """A view of a part of a file. Can be used like a regular file"""
 def __init__(self, file, offset=0, size=-1):
  if offset < 0:
   raise ValueError('Negative FilePart offset')
  if size < 0:
   if size != -1:
    raise ValueError('Negative FilePart size')
   file.seek(0, os.SEEK_END)
   size = max(0, file.tell() - offset)
  self.file = file
  self.offset = offset
  self.size = size
  self.pos = 0

 def seekable(self):
  return True

 def seek(self, pos, ref=os.SEEK_SET):
  if ref == os.SEEK_CUR:
   pos += self.pos
  elif ref == os.SEEK_END:
   pos += self.size
  elif ref != os.SEEK_SET:
   raise ValueError('Invalid seek origin')
  self.pos = min(max(pos, 0), self.size)
  return self.pos

 def tell(self):
  return self.pos

 def read(self, size=-1):
  remaining = self.size - self.pos
  if remaining <= 0:
   return b''
  if size < 0:
   size = remaining
  self.file.seek(self.offset + self.pos)
  data = self.file.read(min(size, remaining))
  self.pos += len(data)
  return data


class ChunkedFile(object):
 def __init__(self, generateChunks, size=-1):
  self._generateChunks = generateChunks
  self._size = size
  self.seek(0)

 def read(self, n=-1):
  if self._chunks is None:
   self._chunks = self._generateChunks()

  try:
   while n < 0 or len(self._buffer) - self._bufPos < n:
    chunk = next(self._chunks)
    if self._bufPos and self._bufPos == len(self._buffer):
     self._buffer.clear()
     self._bufPos = 0
    self._buffer.extend(chunk)
  except StopIteration:
   if self._size >= 0 and self._pos + (len(self._buffer) - self._bufPos) < self._size:
    raise Exception('Not enough bytes returned')
  if self._size >= 0 and self._pos + (len(self._buffer) - self._bufPos) > self._size:
   raise Exception('Too many bytes returned')

  if n < 0:
   contents = bytes(self._buffer[self._bufPos:])
   self._buffer.clear()
   self._bufPos = 0
  else:
   end = min(len(self._buffer), self._bufPos + n)
   contents = bytes(self._buffer[self._bufPos:end])
   self._bufPos = end
   if self._bufPos == len(self._buffer):
    self._buffer.clear()
    self._bufPos = 0
   elif self._bufPos >= 65536 and self._bufPos * 2 >= len(self._buffer):
    del self._buffer[:self._bufPos]
    self._bufPos = 0
  self._pos += len(contents)
  return contents

 def seekable(self):
  return True

 def seek(self, pos, whence=os.SEEK_SET):
  if whence == os.SEEK_SET and pos == 0:
   self._chunks = None
   self._pos = 0
   self._buffer = bytearray()
   self._bufPos = 0
  elif whence == os.SEEK_END and pos == 0 and self._size >= 0:
   self._chunks = iter(())
   self._pos = self._size
   self._buffer = bytearray()
   self._bufPos = 0
  else:
   raise Exception('Seeking is not supported')

 def tell(self):
  return self._pos
