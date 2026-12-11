"""Retain original TAR bytes while replacing programs and extended BK4 defaults."""
import os
from pathlib import Path
import shutil
import tarfile

CHUNK = 4 << 20


def replace_members(source, replacements, destination, *, allow_default_shrink=False):
    """Copy a seekable TAR and replace existing regular-file data extents only."""
    source.seek(0)
    with tarfile.open(fileobj=source, mode='r:') as archive:
        members = archive.getmembers()
    by = {m.name: m for m in members}
    if len(by) != len(members):
        raise ValueError('Original TAR contains duplicate members')
    ranges = [];growth=[]
    for name, value in replacements.items():
        member = by.get(name)
        path = Path(value)
        if member is None or not member.isfile():
            raise ValueError('Replacement must name an existing regular TAR member: ' + name)
        if member.issparse() or any(key.startswith('GNU.sparse.') for key in member.pax_headers):
            raise ValueError('Replacement requires a contiguous TAR member: ' + name)
        size=path.stat().st_size
        if size != member.size:
            valid_size = size > member.size or (allow_default_shrink and size > 0)
            if not(name.startswith('0110_backup/')and'/PP/'in name and name.endswith('.bin')and valid_size):
                raise ValueError('TAR member growth is limited to extended PP defaults: '+name)
            growth.append(name)
        ranges.append((member.offset_data, member.offset_data + member.size, name, path))
    ranges.sort()
    if any(a[1] > b[0] for a, b in zip(ranges, ranges[1:])):
        raise ValueError('Replacement TAR data extents overlap')
    if growth:return grow_defaults(source,ranges,by,destination)
    destination = Path(destination)
    source.seek(0)
    created = False
    try:
        with destination.open('xb') as target:
            created = True
            shutil.copyfileobj(source, target, CHUNK)
            total = target.tell()
            for start, end, name, path in ranges:
                if end > total:
                    raise ValueError('Original TAR member exceeds archive extent: ' + name)
                target.seek(start)
                with path.open('rb') as payload:
                    shutil.copyfileobj(payload, target, CHUNK)
            target.flush()
            os.fsync(target.fileno())
        # Compare all bytes, including headers, per-member padding, and the trailer.
        cursor = 0
        with destination.open('rb') as result:
            for start, end, name, path in ranges + [(total, total, '', None)]:
                source.seek(cursor)
                result.seek(cursor)
                remaining = start - cursor
                while remaining:
                    block = source.read(min(CHUNK, remaining))
                    if not block or result.read(len(block)) != block:
                        raise ValueError('TAR bytes changed outside replacement data')
                    remaining -= len(block)
                if path is not None:
                    result.seek(start)
                    with path.open('rb') as expected:
                        remaining = end - start
                        while remaining:
                            block = expected.read(min(CHUNK, remaining))
                            if not block or result.read(len(block)) != block:
                                raise ValueError('TAR replacement data differs: ' + name)
                            remaining -= len(block)
                        if expected.read(1):
                            raise ValueError('TAR replacement grew during preparation: ' + name)
                cursor = end
            if result.read(1):
                raise ValueError('TAR output length changed')
    except BaseException:
        if created:
            destination.unlink(missing_ok=True)
        raise
    return dict(method='R5_SAME_LENGTH_MEMBER_OVERLAY', bytes=total,
                original_headers_padding_trailer_preserved=True,
                unchanged_ranges_byte_compared=True,
                changed_members=[row[2] for row in ranges])


def grow_defaults(source,ranges,members,destination):
    """Stream resized PP records and retain every unedited archive extent."""
    source.seek(0,2);total=source.tell();plans=[]
    for start,end,name,path in ranges:
        size=path.stat().st_size;header=None;padding=None
        if size!=end-start:
            source.seek(start-512);old=source.read(512)
            parsed=tarfile.TarInfo.frombuf(old,'utf-8','surrogateescape')
            if parsed.size!=end-start:
                raise ValueError('PP size is not stored in its regular TAR header: '+name)
            header=bytearray(old);header[124:136]=tarfile.itn(size,12,tarfile.GNU_FORMAT)
            header[148:156]=b' '*8
            header[148:156]=('%06o\0 '%sum(header)).encode('ascii')
            if header[:124]!=old[:124]or header[136:148]!=old[136:148]or header[156:]!=old[156:]:
                raise ValueError('PP TAR header changed outside size/checksum')
            old_pad=(-members[name].size)%512;new_pad=(-size)%512
            source.seek(end)
            padding=source.read(old_pad)if old_pad==new_pad else bytes(new_pad)
            if len(padding)!=new_pad:raise ValueError('Original PP padding is truncated')
        plans.append((start,end,name,path,size,header,padding))
    pieces=[];destination=Path(destination);cursor=0;changes=[];created=False
    try:
        with destination.open('xb')as target:
            created=True
            def copied(begin,end):
                if end<begin:raise ValueError('TAR member extents overlap')
                source.seek(begin);position=target.tell();remaining=end-begin
                while remaining:
                    block=source.read(min(CHUNK,remaining))
                    if not block:raise ValueError('Original TAR extent is truncated')
                    target.write(block);remaining-=len(block)
                pieces.append(('source',begin,position,end-begin))
            def literal(raw):
                pieces.append(('literal',bytes(raw),target.tell(),len(raw)));target.write(raw)
            for start,end,name,path,size,header,padding in plans:
                copied(cursor,start-512 if header is not None else start)
                if header is not None:literal(header)
                position=target.tell()
                with path.open('rb')as payload:shutil.copyfileobj(payload,target,CHUNK)
                if target.tell()-position!=size:raise ValueError('TAR replacement size changed: '+name)
                pieces.append(('replacement',path,position,size))
                cursor=end
                if header is not None:
                    literal(padding);cursor+=(-members[name].size)%512
                    changes.append(dict(name=name,before_bytes=members[name].size,after_bytes=size))
            copied(cursor,total);new_total=target.tell();target.flush();os.fsync(target.fileno())
        # Independently compare retained source, replacement and explicit header
        # extents at their new positions; no digest or archive reserialization.
        with destination.open('rb')as result:
            for kind,value,position,size in pieces:
                result.seek(position)
                if kind=='literal':
                    if result.read(size)!=value:raise ValueError('PP TAR header/padding differs')
                    continue
                expected=source if kind=='source'else value.open('rb')
                try:
                    expected.seek(value if kind=='source'else 0);remaining=size
                    while remaining:
                        block=expected.read(min(CHUNK,remaining))
                        if not block or result.read(len(block))!=block:raise ValueError('TAR extent differs: '+kind)
                        remaining-=len(block)
                    if kind=='replacement'and expected.read(1):raise ValueError('TAR replacement grew during verification')
                finally:
                    if kind=='replacement':expected.close()
            result.seek(0,2)
            if result.tell()!=new_total:raise ValueError('TAR output length changed')
    except BaseException:
        if created:destination.unlink(missing_ok=True)
        raise
    return dict(method='SONY_PP_DEFAULT_MEMBER_GROWTH',bytes=new_total,source_bytes=total,
        original_headers_padding_trailer_preserved=False,
        only_resized_member_size_and_checksum_fields_changed=True,
        unchanged_ranges_byte_compared=True,resized_members=changes,
        changed_members=[row[2]for row in ranges])
