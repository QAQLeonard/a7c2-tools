"""Application signing identity. Private signing material stays on the host."""
import os
from pathlib import Path
import uuid
from .paths import ROOT,data_root

SSH_USER='root'
SSH_PASSWORD='A7C2Tools'


def _write_new_file(path,data,*,private_mode=False):
    path=Path(path)
    if path.exists():raise FileExistsError(str(path))
    temporary=path.with_name(path.name+'.'+uuid.uuid4().hex[:8]+'.new')
    flags=os.O_WRONLY|os.O_CREAT|os.O_EXCL
    if hasattr(os,'O_BINARY'):flags|=os.O_BINARY
    fd=os.open(str(temporary),flags,0o600 if private_mode else 0o644)
    try:
        with os.fdopen(fd,'wb') as stream:
            stream.write(data);stream.flush();os.fsync(stream.fileno())
        if path.exists():raise FileExistsError(str(path))
        os.replace(temporary,path)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


def ensure_signing(folder):
    from Cryptodome.PublicKey import RSA
    folder=Path(folder);folder.mkdir(parents=True,exist_ok=True)
    private=folder/'firmware.private.pem';public=folder/'firmware.public.pem'
    if not private.exists():
        key=RSA.generate(2048)
        _write_new_file(private,key.export_key(format='PEM',pkcs=8),private_mode=True)
    key=RSA.import_key(private.read_bytes())
    if not key.has_private() or key.size_in_bits()!=2048:raise ValueError('Application signing identity is invalid')
    expected=key.public_key().export_key(format='PEM')
    if public.exists():
        actual=RSA.import_key(public.read_bytes())
        if actual.has_private() or (actual.n,actual.e)!=(key.n,key.e):raise ValueError('Application signing public key differs')
    else:
        _write_new_file(public,expected,private_mode=False)
    return private,public


def signing_paths():
    bundled=ROOT/'desktop-assets/identity'
    if (bundled/'firmware.private.pem').is_file():return ensure_signing(bundled)
    return ensure_signing(os.environ.get('A7C2_DISTRIBUTION_IDENTITY') or data_root()/'identity')
