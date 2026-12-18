"""Use e2fsprogs only on an explicit local image copy, then check it read-only."""
import json
import os
from pathlib import Path,PurePosixPath
import re
import stat
import struct
import subprocess
import sys

_EXT2_INCOMPAT_SUPPORTED = 0x0002  # FILETYPE
_EXT2_RO_COMPAT_SUPPORTED = 0x0001 | 0x0002 | 0x0004  # sparse super, large file, indexed dirs
_EXT2_DIR_UNSUPPORTED_FLAGS = 0x00000004 | 0x00000200 | 0x00080000 | 0x10000000
_EXT2_FILE_UNSUPPORTED_FLAGS = 0x00000004 | 0x00000010 | 0x00000020 | 0x00000200 | 0x00080000 | 0x10000000


def _try_inplace_replace(image,target,source,expected_size,expected_mode):
    """Overwrite an existing same-size ext2 regular file in-place to preserve block layout.

    Returns True only after validating superblock, directory chain, inode (regular,
    single link, non-sparse, no special flags), and writing all bytes with fsync.
    Returns False without modifying the image when any precondition is unmet.
    """
    if expected_size<=0:return False
    parts=PurePosixPath(target).parts[1:]
    if not parts:return False
    with Path(image).open('r+b') as stream:
        image_size=stream.seek(0,os.SEEK_END)
        if image_size<2048:return False
        stream.seek(1024)
        sb=stream.read(1024)
        if len(sb)<1024:return False
        inodes_count,blocks_count,_,_,_,first_data_block,log_block_size,_,blocks_per_group,_,inodes_per_group=struct.unpack_from('<11I',sb,0)
        magic=struct.unpack_from('<H',sb,56)[0]
        rev_level=struct.unpack_from('<I',sb,76)[0]
        inode_size=128 if rev_level==0 else struct.unpack_from('<H',sb,88)[0]
        incompat,ro_compat=struct.unpack_from('<2I',sb,96)
        if magic!=0xEF53 or log_block_size>6:return False
        bsize=1024<<log_block_size
        if first_data_block!=(1 if bsize==1024 else 0):return False
        if inodes_count<2 or blocks_count<=first_data_block+1 or not blocks_per_group or not inodes_per_group:return False
        if blocks_count*bsize>image_size or inode_size<128:return False
        if incompat&~_EXT2_INCOMPAT_SUPPORTED or ro_compat&~_EXT2_RO_COMPAT_SUPPORTED:return False
        gdt_offset=max(bsize,2048)
        num_groups=(blocks_count-first_data_block+blocks_per_group-1)//blocks_per_group
        if num_groups<=0 or gdt_offset+num_groups*32>image_size:return False
        stream.seek(gdt_offset)
        gdt=stream.read(num_groups*32)
        if len(gdt)<num_groups*32:return False
        inode_tables=[struct.unpack_from('<I',gdt,i*32+8)[0] for i in range(num_groups)]
        if any(tbl<=first_data_block or tbl>=blocks_count for tbl in inode_tables):return False

        def read_inode(ino):
            if ino<1 or ino>inodes_count:return None
            group=(ino-1)//inodes_per_group
            idx=(ino-1)%inodes_per_group
            if group>=len(inode_tables):return None
            off=inode_tables[group]*bsize+idx*inode_size
            if off+128>image_size:return None
            stream.seek(off)
            raw=stream.read(128)
            if len(raw)<128:return None
            mode,uid_lo,size_lo=struct.unpack_from('<HHI',raw,0)
            gid_lo,links=struct.unpack_from('<HH',raw,24)
            flags=struct.unpack_from('<I',raw,32)[0]
            blocks=struct.unpack_from('<15I',raw,40)
            size_high=struct.unpack_from('<I',raw,108)[0] if rev_level>=1 else 0
            return dict(mode=mode,uid=uid_lo,gid=gid_lo,size_lo=size_lo,size_high=size_high,
                        links=links,flags=flags,blocks=blocks)

        ptrs_per_block=bsize//4

        def collect_blocks(i_block,needed):
            result=[];seen=set()
            def walk(blk,depth):
                if len(result)>=needed:return True
                if blk<=first_data_block or blk>=blocks_count or blk in seen:return False
                seen.add(blk)
                if depth==0:
                    result.append(blk)
                    return True
                stream.seek(blk*bsize)
                raw_blk=stream.read(bsize)
                if len(raw_blk)!=bsize:return False
                for child in struct.unpack_from(f'<{ptrs_per_block}I',raw_blk,0):
                    if len(result)>=needed:break
                    if not walk(child,depth-1):return False
                return True
            for idx in range(12):
                if len(result)>=needed:break
                if not walk(i_block[idx],0):return None
            for depth,idx in ((1,12),(2,13),(3,14)):
                if len(result)>=needed:break
                if not walk(i_block[idx],depth):return None
            return result if len(result)==needed else None

        def lookup_child(dir_ino,name):
            inode=read_inode(dir_ino)
            if inode is None or not stat.S_ISDIR(inode['mode']):return None
            if inode['flags']&_EXT2_DIR_UNSUPPORTED_FLAGS:return None
            if inode['size_lo']<=0 or inode['size_lo']%bsize:return None
            dir_blocks=collect_blocks(inode['blocks'],inode['size_lo']//bsize)
            if dir_blocks is None:return None
            want=name.encode('utf-8')
            matches=[]
            for blk in dir_blocks:
                stream.seek(blk*bsize)
                raw_blk=stream.read(bsize)
                if len(raw_blk)!=bsize:return None
                pos=0
                while pos<bsize:
                    if pos+8>bsize:return None
                    e_ino,rec_len,name_len,_=struct.unpack_from('<IHBB',raw_blk,pos)
                    if rec_len<8 or (rec_len&3) or pos+rec_len>bsize:return None
                    if e_ino!=0:
                        if 8+name_len>rec_len:return None
                        if raw_blk[pos+8:pos+8+name_len]==want:matches.append(e_ino)
                    pos+=rec_len
            return matches[0] if len(matches)==1 else None

        cur_ino=2
        visited={2}
        for part in parts[:-1]:
            nxt=lookup_child(cur_ino,part)
            if nxt is None or nxt in visited:return False
            visited.add(nxt)
            cur_ino=nxt
        target_ino=lookup_child(cur_ino,parts[-1])
        if target_ino is None:return False
        target_inode=read_inode(target_ino)
        if target_inode is None or not stat.S_ISREG(target_inode['mode']):return False
        if (target_inode['mode']&0o7777)!=expected_mode:return False
        if target_inode['links']!=1:return False
        if target_inode['flags']&_EXT2_FILE_UNSUPPORTED_FLAGS:return False
        if target_inode['size_high']!=0 or target_inode['size_lo']!=expected_size:return False
        needed=(expected_size+bsize-1)//bsize
        data_blocks=collect_blocks(target_inode['blocks'],needed)
        if data_blocks is None:return False
        if Path(source).stat().st_size!=expected_size:return False
        runs=[]
        for blk in data_blocks:
            if runs and runs[-1][0]+runs[-1][1]==blk and runs[-1][1]*bsize<(4<<20):
                runs[-1][1]+=1
            else:
                runs.append([blk,1])
        remaining=expected_size
        with Path(source).open('rb') as src:
            for start_blk,blk_count in runs:
                to_write=min(blk_count*bsize,remaining)
                chunk=src.read(to_write)
                if len(chunk)!=to_write:
                    raise ValueError('Replacement source truncated during in-place ext2 write: '+target)
                stream.seek(start_blk*bsize)
                stream.write(chunk)
                remaining-=to_write
            if remaining!=0 or src.read(1):
                raise ValueError('Replacement source size changed during in-place ext2 write: '+target)
        stream.flush()
        os.fsync(stream.fileno())
    return True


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
    def check_filesystem(label):
        checked=subprocess.run([str(e2fsck),'-fn',tool_path(image)],capture_output=True,text=True,
                               encoding='utf-8',errors='replace',
                               env=dict(os.environ,LANG='C.UTF-8',LC_ALL='C.UTF-8'),
                               creationflags=0x08000000 if os.name=='nt' else 0,timeout=120)
        print(checked.stdout+checked.stderr,flush=True)
        if checked.returncode:
            raise ValueError(label+' image failed read-only filesystem check')

    # A block can pass the local inode checks and still belong to another file.
    # Validate the source allocation before using a writable tool on the copy.
    check_filesystem('Source')
    use_stdin=os.name=='nt' or sys.platform=='darwin'
    def command(text,write=False,*,allow_errors=False):
        # Windows command-line quoting must not reinterpret debugfs's own quoted paths.
        arguments=([str(debugfs),*(['-w'] if write else []),tool_path(image)] if use_stdin
                   else [str(debugfs),*(['-w'] if write else []),'-R',text,tool_path(image)])
        result=subprocess.run(arguments,input=(text+'\nquit\n').encode('utf-8') if use_stdin else None,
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
        if use_stdin and str(target.parent)!='/':
            stdout,errors=command('cd '+quoted(str(target.parent))+'\nstat '+quoted(target.name),allow_errors=True)
            if any(line.startswith('cd:') for line in errors):return None
        else:
            name=target.name if use_stdin else str(target)
            stdout,_=command('stat '+quoted(name),allow_errors=True)
        return _parse_stat(stdout)
    def entry_command(operation,path,*,before='',after='',write=False):
        target=PurePosixPath(path)
        # Keep image paths separate from the Windows port's host basename handling.
        name=target.name if use_stdin else str(target)
        request=operation+' '+before+quoted(name)+after
        if use_stdin:request='cd '+quoted(str(target.parent))+'\n'+request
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
            if expected_size==meta['size'] and _try_inplace_replace(image,target,source,expected_size,mode):
                verified=stat_entry(target)
                if verified is None or verified['kind']!='regular' or (verified['size'],verified['mode'],verified['uid'],verified['gid'])!=(expected_size,mode,user,group):
                    raise ValueError('Edited ext2 file metadata verification failed: '+target)
                continue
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
    check_filesystem('Edited')


if __name__=='__main__':main()
