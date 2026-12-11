"""Reported cross-volume cleanup failure and preservation of real data errors."""
import errno
from pathlib import Path

import pytest
from desktopapp import firmwarelocal


def test_cross_volume_build_records_preserve_data_and_skip_appledouble(tmp_path,monkeypatch):
    output=tmp_path/'card';stage=output/'.a7c2-build-test';baseline=stage/'baseline';baseline.mkdir(parents=True)
    candidate=stage/'BODYDATA.DAT';candidate.write_bytes(b'signed firmware')
    (baseline/'settings-ram.bin').write_bytes(b'original settings')
    (baseline/'._settings-ram.bin').write_bytes(b'filesystem metadata')
    (baseline/'.DS_Store').write_bytes(b'finder metadata')
    job=tmp_path/'job';job.mkdir()
    rename=Path.rename
    def cross_volume(source,target):
        if source==baseline:raise OSError(errno.EXDEV,'Cross-device link')
        return rename(source,target)
    monkeypatch.setattr(Path,'rename',cross_volume)
    report=dict(signed=True,candidate=str(candidate))
    firmwarelocal.finish_output(stage,report,job,destination=output)
    records=Path(report['baseline']).parent
    assert (records/'baseline/settings-ram.bin').read_bytes()==b'original settings'
    assert not (records/'baseline/._settings-ram.bin').exists()
    assert not (records/'baseline/.DS_Store').exists()
    assert [path.name for path in output.iterdir()]==['BODYDATA.DAT']
    assert (output/'BODYDATA.DAT').read_bytes()==b'signed firmware'
    assert report['intermediate_files_removed']


def test_only_missing_appledouble_is_ignored_during_owned_output_cleanup():
    metadata=FileNotFoundError(errno.ENOENT,'vanished','._settings-ram.bin')
    firmwarelocal._cleanup_output_error(None,metadata.filename,(type(metadata),metadata,None))
    missing=FileNotFoundError(errno.ENOENT,'vanished','settings-ram.bin')
    with pytest.raises(FileNotFoundError):
        firmwarelocal._cleanup_output_error(None,missing.filename,(type(missing),missing,None))
    denied=PermissionError(errno.EACCES,'denied','._settings-ram.bin')
    with pytest.raises(PermissionError):
        firmwarelocal._cleanup_output_error(None,denied.filename,(type(denied),denied,None))
