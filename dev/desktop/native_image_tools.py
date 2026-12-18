"""Build the bundled e2fsprogs source for the native macOS application."""
import argparse
import io
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile

ROOT=Path(__file__).resolve().parents[2]
SOURCE='e2fsprogs-1.44.5'


def build_tools(work,*,env=None):
    """Compile private static libraries and the two file-image programs."""
    work=Path(work).resolve();work.mkdir(parents=True,exist_ok=False)
    archive=ROOT/'src/desktopapp/assets/image-tools/sources'/f'{SOURCE}-1-src.tar.xz'
    with tarfile.open(archive) as outer:
        raw=outer.extractfile(f'{SOURCE}-1.src/{SOURCE}.tar.gz').read()
    with tarfile.open(fileobj=io.BytesIO(raw)) as inner:
        inner.extractall(work,filter='data')
    source=work/SOURCE;build=work/'build';build.mkdir()
    environment=dict(os.environ if env is None else env)
    environment.setdefault('CFLAGS','-O2 -fcommon')
    configure=[str(source/'configure'),'--disable-nls','--disable-elf-shlibs',
               '--disable-bsd-shlibs','--enable-libuuid','--enable-libblkid',
               '--disable-uuidd','--disable-fuse2fs']
    subprocess.run(configure,cwd=build,env=environment,check=True)
    subprocess.run(['make','-j2','libs'],cwd=build,env=environment,check=True)
    for name in ('debugfs','e2fsck'):
        subprocess.run(['make','-j2','-C',name,name],cwd=build,env=environment,check=True)
    return {name:build/name/name for name in ('debugfs','e2fsck')}


def prepare(workpath):
    if sys.platform!='darwin':raise RuntimeError('Prepare native tools on macOS')
    env=dict(os.environ,MACOSX_DEPLOYMENT_TARGET='14.0')
    tools=build_tools(workpath,env=env)
    destination=ROOT/'src/desktopapp/assets/image-tools'
    for name,source in tools.items():
        dependencies=subprocess.check_output(['otool','-L',str(source)],text=True).splitlines()[1:]
        for dependency in dependencies:
            path=dependency.strip().split(' (',1)[0]
            if not path.startswith(('/usr/lib/','/System/Library/')):
                raise RuntimeError('Native image tool has an external library: '+path)
        subprocess.run([str(source),'-V'],check=True)
        shutil.copy2(source,destination/name)
    (destination/'NOTICE.macos.txt').write_text(
        'Native macOS debugfs/e2fsck: e2fsprogs 1.44.5, private static project libraries, NLS disabled.\n'
        'Corresponding upstream source and original licenses: sources/e2fsprogs-1.44.5-1-src.tar.xz.\n'
        'Used only on local firmware image copies; no driver installation.\n',encoding='utf-8')
    print('Native image tools prepared; no driver installation or camera access.')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--workpath',type=Path,default=ROOT/'build/native-image-tools')
    prepare(parser.parse_args().workpath)


if __name__=='__main__':main()
