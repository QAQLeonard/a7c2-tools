"""Fixed two-program transaction builder;no camera I/O or implicit rollback."""
import json,hashlib,re,subprocess
from pathlib import Path
from elftools.elf.elffile import ELFFile
from support.elf import check_integer_isa,codegen_flags

def ordered_windows(ap_layout,cp_layout):
    windows=[]
    for file,layout in ((0,cp_layout),(1,ap_layout)):
        for w in layout['windows']:
            at=w['offset'];before=bytes.fromhex(w['before']);after=bytes.fromhex(w['after'])
            if len(before)!=len(after) or not before:raise ValueError('Fixed equal-size byte windows required')
            if file==1:
                priority=4 if at in (0x2dfdb00,0x357cbec) else 1 if at<4096 else 0
            else:
                priority=2 if at==0x520 else 3 if at in (0x45e6f4,0x45e76c) else 1 if at<0x20200 else 0 if at==0x113e000 or at==0x10c6b84-0x108000 or at==layout['mapper_wrapper']-0x108000 else 4
            for n in range(0,len(before),4096):windows.append((priority,file,at+n,before[n:n+4096],after[n:n+4096]))
    windows.sort(key=lambda x:x[:3])
    for file in (0,1):
        group=sorted((at,len(a)) for _,f,at,a,b in windows if f==file)
        if any(at+length>next_at for (at,length),(next_at,_) in zip(group,group[1:])):raise ValueError('Overlapping program windows')
    return windows

def build(zig,current,windows,out,*,boot_id,nonce,operation,report_path,self_path='/tmp/jiritsu/libJit.so',fixture=False,abort_after=0,latch_new_boot=False,job_mode=False):
    if operation not in (0,1,2) or not nonce or not re.fullmatch('[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}',boot_id):raise ValueError('Fixed boot/nonce/mode required')
    if abort_after and not fixture:raise ValueError('Abort injection is fixture-only')
    for p in (report_path,self_path):
        if not p.startswith('/') or any(x in ('','.','..') for x in p.split('/')[1:]) or any(ord(c)<32 for c in p):raise ValueError('Fixed canonical output path required')
    out.mkdir(exist_ok=False);root=Path(__file__).parent
    lines=[f'#define PC_JOINT_OPERATION {operation}u',f'#define PC_JOINT_NONCE {nonce}ul',
        f'#define PC_JOINT_LATCH_NEW_BOOT {int(latch_new_boot)}',
        f'#define PC_JOINT_WRITE_MASK {sum(1<<f for f in {w[1] for w in windows})}u',
        '#define PC_JOINT_REPORT '+json.dumps(report_path),'#define PC_JOINT_SELF '+json.dumps(self_path),
        '#define PC_JOINT_BOOT_PATH '+json.dumps('/simulation/boot-id' if fixture else '/proc/sys/kernel/random/boot_id'),
        'static const u8 pc_joint_boot_id[]='+json.dumps(boot_id+'\n')+';']
    if job_mode:lines.append('#define PC_JOINT_JOB_API 1')
    paths=('/simulation/cpapp-b.bin','/simulation/appFw.so') if fixture else ('/cp/cpapp-b.bin','/usr/lib/appFw.so')
    lines+=['static const char *const pc_joint_paths[]={'+','.join(map(json.dumps,paths))+'};',
        'static const u64 pc_joint_sizes[]={'+','.join(str(len(current[i]))+'ul' for i in (0,1))+'};']
    rows=[];wanted=[bytearray(b) for b in current]
    for i,(_,file,offset,before,after) in enumerate(windows):
        if file not in (0,1) or not 0<len(before)<=4096 or len(before)!=len(after) or offset<0 or offset+len(before)>len(current[file]):raise ValueError('Invalid bounded program span')
        expected=after if operation==2 else before
        if current[file][offset:offset+len(expected)]!=expected:raise ValueError(f'Edited-byte conflict at program{file}:{offset:x}')
        for tag,data in (('before',before),('after',after)):
            lines.append(f'static const u8 {tag}_{i}[]={{'+','.join(map(str,data))+'};')
        rows.append('{'+f'{file}u,{len(before)}u,0x{offset:x}ul,before_{i},after_{i}'+'}')
        if operation:wanted[file][offset:offset+len(before)]=before if operation==2 else after
    if not rows:raise ValueError('No program edits')
    lines.append('static const struct Window pc_joint_windows[]={'+','.join(rows)+'};')
    (out/'pc_joint_profile.private.h').write_text('\n'.join(lines)+'\n')
    target=out/'joint-program-worker.so'
    cmd=[str(zig),'cc','-target','aarch64-linux-gnu',*codegen_flags('aarch64'),'-Oz','-g','-shared','-fPIC','-ffreestanding',
        '-fno-builtin','-fno-stack-protector','-fno-unwind-tables','-fno-asynchronous-unwind-tables','-nostdlib',
        '-Wl,--no-undefined','-I',str(root),'-I',str(out)]
    if fixture:cmd+=['-DPC_JOINT_FIXTURE=1',f'-DPC_JOINT_ABORT_AFTER={abort_after}u']
    if latch_new_boot:cmd+=['-Wl,-soname,pw-'+format(nonce,'016x')+'-'+str(operation)+'.so']
    cmd += [str(root/'joint_program_worker.c'),'-o',str(target)]
    r=subprocess.run(cmd,capture_output=True,text=True,timeout=120)
    if r.returncode:raise RuntimeError(r.stderr[-4000:])
    with target.open('rb') as f:
        elf=ELFFile(f);check_integer_isa(elf,'aarch64');tags=[t.entry.d_tag for t in elf.get_section_by_name('.dynamic').iter_tags()]
        assert 'DT_NEEDED' not in tags
        if job_mode:assert 'DT_INIT' not in tags and 'DT_INIT_ARRAY' not in tags
        else:assert ('DT_INIT_ARRAY' in tags and 'DT_INIT' not in tags) if latch_new_boot else ('DT_INIT' in tags and 'DT_INIT_ARRAY' not in tags)
    report=dict(schema='FIXED_JOINT_PROGRAM_TRANSACTION/1',camera_IO=False,fixture=fixture,abort_after=abort_after,
        operation=operation,boot_id=boot_id,nonce=nonce,remote_paths=paths,report_path=report_path,report_ABI=3 if latch_new_boot else 2,
        boot_binding='exclude_previous_then_latch_current' if latch_new_boot else 'exact',
        AP_mount='/dev/nflasha15 /usr ext2',preserve_initial_AP_mount_mode=True,
        no_automatic_inverse=True,windows=len(rows),window_bytes=sum(len(w[3]) for w in windows),
        **({} if job_mode else dict(worker_sha256=hashlib.sha256(target.read_bytes()).hexdigest())),job_mode=job_mode,
        source_file_bytes=[len(b) for b in current],target_file_bytes=[len(b) for b in wanted])
    (out/'worker.private.json').write_text(json.dumps(report,indent=2)+'\n')
    return target,[bytes(b) for b in wanted],report
