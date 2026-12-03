"""Use e2fsprogs only on an explicit local image copy, then check it read-only."""
import json
import os
from pathlib import Path,PurePosixPath
import re
import subprocess
import sys


def quoted(value):
    if '\n' in value or '\r' in value:raise ValueError('Unexpected newline in image path')
    return '"'+value.replace('\\','\\\\').replace('"','\\"')+'"'


def tool_path(path):
    """Pass host paths to the bundled Windows executable's POSIX file API."""
    path=Path(path).resolve()
    if os.name=='nt':
        value=path.as_posix()
        if path.drive and len(path.drive)==2:return '/cygdrive/'+path.drive[0].lower()+value[2:]
        return value
    return str(path)


def _debugfs_errors(stderr):
    lines=[]
    for line in stderr.splitlines():
        text=line.strip()
        if not text:continue
        if re.match(r'^debugfs\s+\d',text):continue
        lines.append(text)
    return lines


def _parse_stat(info):
    if 'Inode:' not in info:return None
    kind_match=re.search(r'Type:\s+(\S+)',info)
    mode_match=re.search(r'Mode:\s+([0-7]+)',info)
    user_match=re.search(r'User:\s+(\d+)',info)
    group_match=re.search(r'Group:\s+(\d+)',info)
    size_match=re.search(r'Size:\s+(\d+)',info)
    if not all((kind_match,mode_match,user_match,group_match,size_match)):
        raise ValueError('Unable to parse ext2 inode metadata from debugfs output')
    return dict(
        kind=kind_match[1],
        mode=int(mode_match[1],8)&0o7777,
        uid=int(user_match[1]),
        gid=int(group_match[1]),
        size=int(size_match[1]),
    )


def main(plan_path=None,*,debugfs='debugfs',e2fsck='e2fsck'):
    plan=json.loads(Path(plan_path or sys.argv[1]).read_text(encoding='utf-8'))
    image=Path(plan['image']).resolve()
    if not image.is_file() or image.suffix!='.img' or str(image).startswith('/dev/'):
        raise ValueError('Explicit regular .img file required')
    def command(text,write=False,*,allow_errors=False):
        # Windows command-line quoting must not reinterpret debugfs's own quoted paths.
        arguments=([str(debugfs),*(['-w'] if write else []),tool_path(image)] if os.name=='nt'
                   else [str(debugfs),*(['-w'] if write else []),'-R',text,tool_path(image)])
        result=subprocess.run(arguments,input=(text+'\nquit\n').encode('utf-8') if os.name=='nt' else None,
                              capture_output=True,
                              env=dict(os.environ,LANG='C.UTF-8',LC_ALL='C.UTF-8'),
                              creationflags=0x08000000 if os.name=='nt' else 0,timeout=120)
        stdout=result.stdout.decode('utf-8',errors='replace');stderr=result.stderr.decode('utf-8',errors='replace')
        print(stdout+stderr,end='',flush=True)
        errors=_debugfs_errors(stderr)
        if result.returncode or (errors and not allow_errors):
            detail='\n'.join(errors) if errors else stderr
            raise ValueError('镜像工具执行失败：'+detail[-2000:])
        return stdout,errors
    def stat_entry(path):
        target=PurePosixPath(path)
        if os.name=='nt' and str(target.parent)!='/':
            stdout,errors=command('cd '+quoted(str(target.parent))+'\nstat '+quoted(target.name),allow_errors=True)
            if any(line.startswith('cd:') for line in errors):return None
        else:
            name=target.name if os.name=='nt' else str(target)
            stdout,_=command('stat '+quoted(name),allow_errors=True)
        return _parse_stat(stdout)
    def entry_command(operation,path,*,before='',after='',write=False):
        target=PurePosixPath(path)
        # Keep image paths separate from the Windows port's host basename handling.
        name=target.name if os.name=='nt' else str(target)
        request=operation+' '+before+quoted(name)+after
        if os.name=='nt':request='cd '+quoted(str(target.parent))+'\n'+request
        return command(request,write)[0]
    for target,row in plan['files'].items():
        posix=PurePosixPath(target)
        if not target.startswith('/') or '..' in posix.parts or posix.as_posix()!=target:
            raise ValueError('Invalid internal image path: '+target)
        meta=stat_entry(target)
        if row.get('delete'):
            if meta is None or meta['kind']!='regular':raise ValueError('Missing or non-regular resource deletion target')
            entry_command('rm',target,write=True)
            if stat_entry(target) is not None:raise ValueError('Resource deletion failed')
            continue
        source=Path(row['source']).resolve()
        if not source.is_file():raise ValueError('Missing local replacement')
        expected_size=source.stat().st_size
        if meta is not None:
            if meta['kind']!='regular':raise ValueError('Refusing to replace a non-regular image entry')
            mode=meta['mode'];user=meta['uid'];group=meta['gid']
            entry_command('rm',target,write=True)
            if stat_entry(target) is not None:raise ValueError('Failed to remove previous ext2 file before replacement')
        else:
            mode=int(row['mode'])&0o7777;user=group=0
            parts=list(posix.parent.parts[1:]);current=''
            for part in parts:
                current+='/'+part
                parent_meta=stat_entry(current)
                if parent_meta is None:
                    entry_command('mkdir',current,write=True)
                    for field,value in (('mode',0o40755),('uid',0),('gid',0)):
                        entry_command('set_inode_field',current,after=' '+field+' '+str(value),write=True)
                    created_dir=stat_entry(current)
                    if created_dir is None or created_dir['kind']!='directory' or (created_dir['mode'],created_dir['uid'],created_dir['gid'])!=(0o755,0,0):
                        raise ValueError('Created ext2 directory metadata verification failed: '+current)
                elif parent_meta['kind']!='directory':raise ValueError('Image parent is not a directory')
        entry_command('write',target,before=quoted(tool_path(source))+' ',write=True)
        for field,value in (('mode',0o100000|mode),('uid',user),('gid',group)):
            entry_command('set_inode_field',target,after=' '+field+' '+str(value),write=True)
        verified=stat_entry(target)
        if verified is None or verified['kind']!='regular' or (verified['size'],verified['mode'],verified['uid'],verified['gid'])!=(expected_size,mode,user,group):
            raise ValueError('Edited ext2 file metadata verification failed: '+target)
    checked=subprocess.run([str(e2fsck),'-fn',tool_path(image)],capture_output=True,text=True,
                           encoding='utf-8',errors='replace',
                           env=dict(os.environ,LANG='C.UTF-8',LC_ALL='C.UTF-8'),
                           creationflags=0x08000000 if os.name=='nt' else 0,timeout=120)
    print(checked.stdout+checked.stderr,flush=True)
    if checked.returncode:raise ValueError('Edited image failed read-only filesystem check')


if __name__=='__main__':main()
