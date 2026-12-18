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


@pytest.mark.parametrize('growth',[4096,123])
def test_extended_PP_records_retain_other_headers_payloads_and_trailer(tmp_path,growth):
    names=['0110_backup/SYSIPSX-DSLR/PP/CX89700_ALLLANG.bin','untouched',
           '0110_backup/SYSIPSX-DSLR/PP/CX89700_E38.bin','wbi']
    raw=io.BytesIO()
    with tarfile.open(fileobj=raw,mode='w',format=tarfile.GNU_FORMAT)as archive:
        for i,name in enumerate(names):
            payload=bytes([65+i])*(713+i*37)
            member=tarfile.TarInfo(name);member.size=len(payload)
            member.uid=23;member.gid=45;member.mode=0o640;member.mtime=1700000001
            member.uname='original';member.gname='camera'
            archive.addfile(member,io.BytesIO(payload))
    trailer=b'original-tail\xff';original=raw.getvalue()+trailer
    with tarfile.open(fileobj=io.BytesIO(original),mode='r:')as archive:
        old=archive.getmembers();payloads={m.name:archive.extractfile(m).read()for m in old}
    replacements={}
    for name in (names[0],names[2]):
        path=tmp_path/str(len(replacements));path.write_bytes(payloads[name]+b'extended'*growth)
        replacements[name]=path
    # Include an ordinary same-size program replacement in the same pass.
    wbi=tmp_path/'wbi';wbi.write_bytes(b'Z'*len(payloads['wbi']));replacements['wbi']=wbi
    output=tmp_path/'expanded.tar'
    report=firmwarearchive.replace_members(io.BytesIO(original),replacements,output)
    updated=output.read_bytes();assert updated.endswith(trailer)
    with tarfile.open(fileobj=io.BytesIO(updated),mode='r:')as archive:
        new=archive.getmembers();assert [m.name for m in new]==names
        for before,after in zip(old,new):
            assert (before.uid,before.gid,before.mode,before.mtime,before.uname,before.gname)==(
                after.uid,after.gid,after.mode,after.mtime,after.uname,after.gname)
            expected=replacements[after.name].read_bytes()if after.name in replacements else payloads[after.name]
            assert archive.extractfile(after).read()==expected
            a=original[before.offset_data-512:before.offset_data]
            b=bytearray(updated[after.offset_data-512:after.offset_data])
            if after.name.startswith('0110_backup/'):
                b[124:136]=a[124:136];b[148:156]=a[148:156]
            assert b==a
    assert len(report['resized_members'])==2 and report['unchanged_ranges_byte_compared']
    # Rebuilding the resulting archive with the same files is byte-identical.
    again=tmp_path/'again.tar'
    firmwarearchive.replace_members(io.BytesIO(updated),replacements,again)
    assert again.read_bytes()==updated


@pytest.mark.parametrize('allow_shrink', [False, True])
def test_PP_shrinking_requires_explicit_variant_selection(tmp_path, allow_shrink):
    name='0110_backup/SYSIPSX-DSLR/PP/CX89700_ALLLANG.bin';raw=io.BytesIO()
    with tarfile.open(fileobj=raw,mode='w')as archive:
        member=tarfile.TarInfo(name);member.size=100;archive.addfile(member,io.BytesIO(bytes(100)))
    replacement=tmp_path/'short';replacement.write_bytes(b'one')
    output=tmp_path/'out.tar'
    if not allow_shrink:
        with pytest.raises(ValueError):
            firmwarearchive.replace_members(io.BytesIO(raw.getvalue()), {name: replacement}, output)
        assert not output.exists()
        return
    report = firmwarearchive.replace_members(io.BytesIO(raw.getvalue()), {name: replacement}, output,
        allow_default_shrink=True)
    with tarfile.open(output, mode='r:') as archive:
        assert archive.extractfile(name).read() == b'one'
    assert report['unchanged_ranges_byte_compared']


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
