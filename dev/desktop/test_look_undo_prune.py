"""Issue #102: completed camera undo journals must not accumulate in /setting."""
import os
from pathlib import Path
import shutil
import struct
import subprocess

import pytest

ROOT=Path(__file__).resolve().parents[2]
HARNESS=r'''
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#ifdef __APPLE__
#define st_mtim st_mtimespec
#endif
static const char *root="",*error="io";
static int bad(const char *why){error=why;return -1;}
static void path(char *out,size_t size,const char *suffix){snprintf(out,size,"%s%s",root,suffix);}
static int transfer(int fd,void *data,size_t size,off_t at,int writing){
    unsigned char *p=data;
    while(size){ssize_t n=writing?pwrite(fd,p,size,at):pread(fd,p,size,at);if(n<0&&errno==EINTR)continue;if(n<=0)return bad("io");p+=n;size-=n;at+=n;}return 0;
}
static const unsigned name_count=68;
static const char *name_files[]={"string_english_horizontal.uxc"};
#include "look_undo.h"
int main(int argc,char **argv){if(argc!=2)return 2;root=argv[1];undo_prune();puts(error);return 0;}
'''


@pytest.fixture(scope='module')
def prune(tmp_path_factory):
    compiler=shutil.which('cc') or shutil.which('clang') or shutil.which('gcc')
    if not compiler:pytest.skip('No host C compiler')
    folder=tmp_path_factory.mktemp('undo-prune')
    source=folder/'harness.c';source.write_text(HARNESS,encoding='ascii')
    binary=folder/'harness'
    subprocess.run([compiler,'-std=c11','-Wall','-Wextra','-Werror','-Wno-unused-function','-Wno-unused-parameter',
                    '-I',str(ROOT/'src/camera_api'),str(source),'-o',str(binary)],check=True,capture_output=True,text=True)
    def run(camera):
        done=subprocess.run([str(binary),str(camera)],check=True,capture_output=True,text=True)
        assert done.stdout.strip()=='io'
    return run


def row(file_id,before):
    return struct.pack('<4Q',file_id,0x40,len(before)+16,len(before))+before


def journal(*parts,magic=b'A7IUNDO1'):
    return magic+b''.join(parts)


def camera(tmp_path,files):
    setting=tmp_path/'setting';setting.mkdir(parents=True)
    for index,(name,data) in enumerate(files.items()):
        (setting/name).write_bytes(data)
        os.utime(setting/name,(1_000_000+index*10,1_000_000+index*10))
    return tmp_path


def test_all_completed_legacy_journals_are_removed(prune,tmp_path):
    rows=row(0,b'old cp bytes')+row(3,b'old name bytes')
    files={'a7c2-api.undo.Aa0001':journal(rows,b'COMMIT01'),
           'a7c2-api.undo.Aa0002':journal(rows,b'ROLLBK01'),
           'a7c2-api.undo.Aa0003':journal(rows,b'COMMIT01',magic=b'A7IUNDO2'),
           'a7c2-api.undo.Aa0004':journal(rows,b'COMMIT01')}
    root=camera(tmp_path,files)
    prune(root)
    assert not list((root/'setting').iterdir())


def test_unknown_failed_and_malformed_journals_are_kept(prune,tmp_path):
    rows=row(0,b'old cp bytes')
    kept={'a7c2-api.undo.Kp0001':journal(rows),                                   # outcome unknown
          'a7c2-api.undo.Kp0002':journal(rows,b'RBFAIL01'),                       # rollback failed
          'a7c2-api.undo.Kp0003':journal(rows[:-3],b'COMMIT01'),                  # truncated row
          'a7c2-api.undo.Kp0004':journal(rows,b'COMMIT01',row(0,b'late')),        # rows after the marker
          'a7c2-api.undo.Kp0005':journal(row(999,b'x'),b'COMMIT01'),              # impossible file id
          'a7c2-api.undo.Kp0006':b'NOTUNDO1'+rows+b'COMMIT01',                    # foreign magic
          'a7c2-api.undo.Kp0007':journal(rows,b'COMM'),                           # partial marker
          'a7c2-api.undo.Kp0008':journal(),                                       # header only
          'a7c2-api.undo.TooLong1':journal(rows,b'COMMIT01'),                     # not a mkstemp name
          'a7c2-api.task':b'pending_reload 1 look\n',
          'Sony.setting':journal(rows,b'COMMIT01')}
    removed={'a7c2-api.undo.Rm0001':journal(rows,b'COMMIT01')}
    removed['a7c2-api.undo.Rm0002']=journal(rows,b'ROLLBK01')
    root=camera(tmp_path,{**kept,**removed})
    prune(root)
    assert sorted(p.name for p in (root/'setting').iterdir())==sorted(kept)
    for name,data in kept.items():assert (root/'setting'/name).read_bytes()==data


def test_completed_legacy_journals_with_equal_times_are_all_removed(prune,tmp_path):
    data=journal(row(0,b'x'),b'COMMIT01')
    root=camera(tmp_path,{'a7c2-api.undo.Tie001':data,'a7c2-api.undo.Tie002':data,'a7c2-api.undo.Tie003':data})
    for name in ('Tie002','Tie003'):os.utime(root/'setting'/('a7c2-api.undo.'+name),(2_000_000,2_000_000))
    prune(root)
    assert not list((root/'setting').iterdir())


def test_symlinked_journal_names_are_not_followed(prune,tmp_path):
    outside=tmp_path/'outside.bin';outside.write_bytes(journal(row(0,b'x'),b'COMMIT01'))
    root=camera(tmp_path/'cam',{'a7c2-api.undo.Nw0001':journal(row(0,b'x'),b'COMMIT01')})
    os.symlink(outside,root/'setting/a7c2-api.undo.Ln0001')
    os.utime(root/'setting/a7c2-api.undo.Nw0001',(3_000_000,3_000_000))
    prune(root)
    assert (root/'setting/a7c2-api.undo.Ln0001').is_symlink() and outside.exists()


def test_missing_setting_directory_is_harmless(prune,tmp_path):
    prune(tmp_path)


def test_pruning_runs_after_the_lock_and_readiness_checks_but_before_space_checks():
    source=(ROOT/'src/camera_api/command.c').read_text(encoding='utf-8')
    lock=source.index('a7c2-resource-update.lock')
    ready=source.index('if(!checked)checked=ready(is_look,pending_operation,&previous);')
    remount=source.index('||writable(0)){rmdir(p);goto answer;}')
    pruned=source.index('undo_prune();')
    space=source.index('if(space_for(0,1024,1,1)')
    begin=source.index('undo_started=undo_active=1;')
    assert lock<ready<remount<pruned<space<begin
    # A failed space check after the remount restores read-only mounts first.
    assert '((custom||reset_sound)&&space_for(2,custom?53248:4096,2,2))){if(!restore_mounts())rmdir(p);goto answer;}' in source


def test_undo_create_failure_explains_the_firmware_update():
    from desktopapp.cameraoperations import camera_error
    message=camera_error({'state':'failed','error':'undo-create'})
    assert message.endswith('（undo-create）') and '没有写入' in message and '固件' in message
    assert camera_error({'state':'failed','error':'busy'})=='busy'
    assert camera_error({'state':'failed'})=='相机未确认写入完成；没有重试。'


def test_undo_data_has_no_filesystem_writer():
    source=(ROOT/'src/camera_api/look_undo.h').read_text(encoding='utf-8')
    assert 'mkstemp' not in source and 'undo_fd' not in source and 'undo_path' not in source
    assert 'undo_append' not in source and 'undo_sync(' not in source and 'undo_mark' not in source
    assert 'free(undo_rows[i].before)' in source
