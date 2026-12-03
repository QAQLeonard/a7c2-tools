"""Require exact preservation of TAR headers, padding, and trailing bytes."""
import io
import tarfile

import pytest
from desktopapp import firmwarearchive


def archive_bytes(archive_format=tarfile.GNU_FORMAT):
    stream=io.BytesIO()
    with tarfile.open(fileobj=stream,mode='w',format=archive_format)as archive:
        for name,payload in [('wbi',b'WBI2'+bytes(range(256))*2),('untouched',b'keep-this-file')]:
            member=tarfile.TarInfo(name);member.size=len(payload)
            member.uid=123;member.gid=456;member.mode=0o6754;member.mtime=1700000000
            member.uname='original-owner';member.gname='original-group'
            member.pax_headers = {'comment': 'ordinary metadata'}
            archive.addfile(member,io.BytesIO(payload))
    return stream.getvalue()+b'original trailing bytes retained exactly\xff'


@pytest.mark.parametrize('archive_format', [tarfile.GNU_FORMAT, tarfile.PAX_FORMAT])
def test_overlay_preserves_noncanonical_archive_bytes(tmp_path, archive_format):
    original=archive_bytes(archive_format)
    with tarfile.open(fileobj=io.BytesIO(original),mode='r:')as archive:
        member=archive.getmember('wbi');payload=archive.extractfile(member).read()
    revised=b'WBI3'+payload[4:]
    path=tmp_path/'wbi';path.write_bytes(revised);output=tmp_path/'result.tar'
    report=firmwarearchive.replace_members(io.BytesIO(original),{'wbi':path},output)
    expected=bytearray(original);expected[member.offset_data:member.offset_data+member.size]=revised
    assert output.read_bytes()==expected
    assert report['original_headers_padding_trailer_preserved']
    assert report['changed_members']==['wbi']


@pytest.mark.parametrize('name,payload',[('missing',b'none'),('wbi',b'changed-length')])
def test_invalid_overlay_stops_before_creating_output(tmp_path,name,payload):
    path=tmp_path/'replacement';path.write_bytes(payload);output=tmp_path/'output.tar'
    with pytest.raises(ValueError):firmwarearchive.replace_members(io.BytesIO(archive_bytes()),{name:path},output)
    assert not output.exists()


@pytest.mark.parametrize('pax_headers, payload', [
    ({'GNU.sparse.map': '2,3', 'GNU.sparse.size': '5'}, b'\0\0abc'),
    ({'GNU.sparse.realsize': '3'}, b'abc'),
])
def test_sparse_member_rejected_before_creating_output(tmp_path, pax_headers, payload):
    original = io.BytesIO()
    with tarfile.open(fileobj=original, mode='w', format=tarfile.PAX_FORMAT) as archive:
        member = tarfile.TarInfo('sparse')
        member.size = 3
        member.pax_headers = pax_headers
        archive.addfile(member, io.BytesIO(b'abc'))
    original.seek(0)
    with tarfile.open(fileobj=original, mode='r:') as archive:
        member = archive.getmember('sparse')
        assert member.isfile()
        assert archive.extractfile(member).read() == payload

    replacement = tmp_path / 'replacement'
    replacement.write_bytes(payload.upper())
    output = tmp_path / 'output.tar'
    with pytest.raises(ValueError, match='contiguous'):
        firmwarearchive.replace_members(original, {'sparse': replacement}, output)
    assert not output.exists()
