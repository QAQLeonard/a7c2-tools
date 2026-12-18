"""Issue #95: inert leftovers from other jobs no longer block first trust forever."""
from pathlib import Path
import types

import pytest
from desktopapp import trustinstall
from looktool import devicejob, devicesession, checkpointjob


class Camera:
    def __init__(self, files):
        self.files = dict(files); self.identity = dict(serial='test'); self.removed = []
        self.link = types.SimpleNamespace(read=lambda path, missing=False: self.files.get(path.rsplit('/', 1)[-1]))
    def __call__(self, expected=None): return self
    def __enter__(self): return self
    def __exit__(self, *exc): return False
    def read(self, path, missing=False):
        if path == '/etc/ld.so.preload': return self.files.get('ld.so.preload')
        if path.startswith('/tmp/jiritsu/'): return self.files.get(path.rsplit('/', 1)[-1])
        return b'program:' + path.encode()
    def temp_read(self, name, missing=False):
        if name not in self.files and not missing: raise FileNotFoundError(name)
        return self.files.get(name)
    def temp_remove(self, name): self.files.pop(name); self.removed.append(name)
    def pin_programs(self, *programs): pass
    def confirm_identity(self, runtime): pass
    def mark_unknown(self): pass


class Job:
    def __init__(self, root): self.root = Path(root); self.events = []
    def record(self, event, **values): self.events.append((event, values))


def open_session(tmp_path, monkeypatch, files, restore=False):
    camera = Camera(files); seen = []
    monkeypatch.setattr(checkpointjob, 'CheckpointCamera', camera)
    def invoke(job, camera, kind, mode):
        assert kind == 'runtime'
        # The probe's own strict namespace check must now find nothing to stop at.
        seen.append({name for name in devicesession.TEMP_NAMES if camera.temp_read(name, True) is not None})
        return dict(boot_id='boot')
    monkeypatch.setattr(devicejob.Job, '_invoke', staticmethod(invoke))
    backend = trustinstall.UsbPartition(); job = Job(tmp_path)
    monkeypatch.setattr(backend, 'cleanup_prior', lambda job: seen.append('cleanup_prior'))
    if restore: job.restore_source = tmp_path / 'source'
    with backend.session(job): pass
    return camera, job, seen


@pytest.mark.parametrize('leftovers', [
    {'a7c2.probe.result': b'image_mode=0\n', 'lut-runtime-staged.so': b'old-runtime-worker'},
    {'lut-runtime-staged.so': b'old-runtime-worker'},
    {'lut-names-staged.so': b'w', 'a7c2.names.request': b'r', 'a7c2.names.result': b'partial'},
    {'checkpoint.staged.so': b'w', 'checkpoint.names.result': b'r', 'a7c2.runtime.result': b'x'},
])
def test_leftovers_are_archived_before_runtime_probe(tmp_path, monkeypatch, leftovers):
    camera, job, seen = open_session(tmp_path, monkeypatch, {**leftovers, 'user-file': b'keep'})
    assert seen == [set()]
    assert camera.files == {'user-file': b'keep'}
    folder = tmp_path / 'evidence/superseded-temporary'
    assert {p.name: p.read_bytes() for p in folder.iterdir()} == leftovers
    events = [event for event, _ in job.events]
    assert events == ['factory_temporary_archived', 'factory_temporary_superseded']
    assert job.events[0][1]['old_operation_replayed'] is False


def test_own_trust_files_are_left_for_transaction_checks(tmp_path, monkeypatch):
    trust = {'a7c2.trust.staged.so': b'stage', 'a7c2.trust.result': b'report'}
    camera, job, seen = open_session(tmp_path, monkeypatch, {**trust, 'lut-runtime-staged.so': b'old'}, restore=True)
    assert camera.removed == ['lut-runtime-staged.so']
    assert {k: camera.files[k] for k in trust} == trust
    assert seen == [set(trust), 'cleanup_prior']


@pytest.mark.parametrize('blocking,message', [
    ({'libJit.so': b'active'}, '执行插件仍存在'),
    ({'ld.so.preload': b'/tmp/x.so'}, 'preload'),
])
def test_active_loader_or_preload_still_stops_without_cleanup(tmp_path, monkeypatch, blocking, message):
    files = {'lut-runtime-staged.so': b'old', **blocking}
    camera = Camera(files); monkeypatch.setattr(checkpointjob, 'CheckpointCamera', camera)
    monkeypatch.setattr(devicejob.Job, '_invoke', staticmethod(lambda *a: pytest.fail('probe must not run')))
    with pytest.raises(ValueError, match=message):
        with trustinstall.UsbPartition().session(Job(tmp_path)): pass
    assert camera.files == files and not (tmp_path / 'evidence').exists()
