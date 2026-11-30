"""Explicit pre-capture host transactions. Importing never opens USB.

No CP diagnostic packets,automatic inverse,rescue or replay are provided.
Full programs/settings stay in private body-bound host directories.
"""
import hashlib,io,json,os,re,struct,subprocess,sys,uuid,zlib
from pathlib import Path
from elftools.elf.elffile import ELFFile

ROOT=Path(__file__).resolve().parents[3]
PROGRAMS=('/cp/cpapp-b.bin','/usr/lib/appFw.so')
SDK_BYTES=8344
class ProgramTransactionError(ValueError):
    def __init__(self,report,no_program_write=False):
        super().__init__('Program transaction refused: '+str(report));self.report=report;self.no_program_write=no_program_write
def sha(blob):return hashlib.sha256(blob).hexdigest()
def save(path,data):
    path=Path(path)
    with path.open('xb') as stream:stream.write(data);stream.flush();os.fsync(stream.fileno())
def save_json(path,value):save(path,(json.dumps(value,indent=2)+'\n').encode())
def journal(folder,event,**details):
    with (Path(folder)/'events.private.jsonl').open('ab') as stream:
        stream.write((json.dumps(dict(event=event,**details))+'\n').encode());stream.flush();os.fsync(stream.fileno())
def decode_snapshot(raw,nonce):
    if len(raw)!=96:raise ValueError('Incomplete native snapshot;no replay')
    magic,abi,size,actual,status,pid,euid,boot,n,bound=struct.unpack('<8sIIQqqq40sII',raw)
    if (magic,abi,size,actual,status,n)!=(b'PCSNAP01',1,96,nonce,0,37) or pid<=0 or euid:
        raise ValueError('Native snapshot identity/status refused')
    if boot[36:]!=b'\n\0\0\0':raise ValueError('Invalid boot snapshot extent')
    boot=boot[:36].decode('ascii')
    if str(uuid.UUID(boot))!=boot or bound>3:raise ValueError('Invalid native snapshot')
    return dict(boot_id=boot,AP_pid=pid,binding_loaded=bool(bound),resident_flags=bound)
def decode_program(raw,nonce,operation,windows):
    if len(raw) not in (152,184,224):raise ValueError('Incomplete program receipt;retain unknown outcome')
    values=struct.unpack_from('<8sIIQ6I3q6Q32s',raw)
    magic,abi,size,actual=values[:4]
    op,phase,attempts,completed,closed,unknown=values[4:10]
    status,pid,euid=values[10:13];reserved=values[-1]
    expected=(b'PCPAIR03',3,224,nonce,operation) if len(raw)==224 else (b'PCPAIR02',2,184,nonce,operation) if len(raw)==184 else (b'PCPAIR01',1,152,nonce,operation)
    if (magic,abi,size,actual,op)!=expected or any(reserved):raise ValueError('Program receipt identity mismatch')
    extra={}
    if abi>=2:
        remount,readonly,initial,restore,failed,reserved_ext=struct.unpack_from('<qq4I',raw,152)
        if reserved_ext or initial not in (0,1,0xffffffff) or restore>1 or failed>2:raise ValueError('Invalid mount receipt')
        extra=dict(remount_status=remount,readonly_status=readonly,usr_initial_ro=initial,restore_required=restore,failed_file=failed)
    if abi==3 and any(raw[184:224]):
        boot=raw[184:224]
        if boot[36:]!=b'\n\0\0\0' or str(uuid.UUID(boot[:36].decode('ascii')))!=boot[:36].decode('ascii'):raise ValueError('Invalid latched boot receipt')
        extra['actual_boot']=boot[:36].decode('ascii')
    if status or euid or pid<=0 or phase!=6 or closed!=3 or unknown or completed!=(windows if operation else 0):
        report=dict(operation=op,phase=phase,attempts=attempts,completed=completed,closed=closed,unknown=unknown,status=status,**extra)
        raise ProgramTransactionError(report,not attempts and not completed and closed==3 and not unknown and not extra.get('readonly_status'))
    if abi>=2 and (remount or readonly or initial==0xffffffff or failed):raise ValueError('Mount transition did not qualify')
    if abi==3 and 'actual_boot' not in extra:raise ValueError('Successful writer omitted actual boot')
    return dict(operation=op,phase=phase,attempts=attempts,completed=completed,pid=pid,**extra)
def decode_sdk(raw,nonce,operation):
    if len(raw)!=SDK_BYTES:raise ValueError('Incomplete SDK receipt;no replay')
    magic,abi,op,actual,status,called=struct.unpack_from('<8sIIQiI',raw)
    if (magic,abi,op,actual,called)!=(b'PCBOOT04',4,operation,nonce,1) or status<0:raise ValueError('SDK transaction refused;retain report')
    binding=struct.unpack_from('<4IiIQ4I',raw,32)
    menu=struct.unpack_from('<IIiIQ',raw,80)
    result=dict(status=status,phase=binding[1],binding_status=binding[4],nonce=binding[6],
        menu_phase=menu[1],menu_status=menu[2],menu_nonce=menu[4])
    if operation==5:
        view=struct.unpack_from('<8IQ8I',raw,80)
        if view[0]!=4 or view[8]!=nonce or view[4]>64:raise ValueError('Trace ABI/body nonce mismatch')
        names=('abi','fault','enqueue','dequeue','record_count','finished','unmatched','completed','nonce',
            'cp_total','cp_discarded','cp_end_serial','cp_unresolved','cp_acknowledged','terminal','retired_records','retired_files')
        result['trace']=dict(zip(names,view));result['records']=[]
        for i in range(view[4]):
            row=struct.unpack_from('<32I',raw,152+i*128)
            if row[4]>4:raise ValueError('Invalid trace file-pair count')
            result['records'].append(dict(ticket=row[0],raw_keys=list(row[2:4]),
                files=[dict(media=row[12+2*j],record=row[13+2*j]) for j in range(row[4])],
                file_ack_mask=row[5],error=row[6],cp_serial=list(row[20:22]),cp_sequence=list(row[22:24]),
                cp_frame_count=list(row[24:26]),cp_reference_count=list(row[26:28]),
                cp_final_mask=row[28],complete=row[29],cp_ack_mask=row[30]))
    return result
def compact(zig,source,target):
    """Strip debug only;qualify every allocated section and load descriptor."""
    source,target=Path(source),Path(target)
    if target.exists():raise ValueError('Compact output already exists')
    subprocess.run([str(zig),'objcopy','--strip-debug',str(source),str(target)],check=True,capture_output=True,timeout=120)
    def layout(raw):
        e=ELFFile(io.BytesIO(raw))
        sections={s.name:(s['sh_addr'],s['sh_size'],s['sh_flags'],s['sh_type'],None if s['sh_type']=='SHT_NOBITS' else s.data())
            for s in e.iter_sections() if s['sh_flags']&2}
        loads=[dict(s.header) for s in e.iter_segments() if s['p_type']=='PT_LOAD']
        return sections,loads
    if layout(source.read_bytes())!=layout(target.read_bytes()):raise ValueError('Stripping changed loaded ELF sections/extents')
    if not 0<target.stat().st_size<=65536:raise ValueError('Owned SDK upload exceeds64KiB')
    return target
def rebase(current,windows,inverse=False):
    result=[bytearray(b) for b in current];spans=[[],[]]
    for _,file,offset,before,after in windows:
        old,new=(after,before) if inverse else (before,after)
        if file not in (0,1) or not old or len(old)!=len(new) or offset<0 or offset+len(old)>len(current[file]):raise ValueError('Invalid program window')
        if current[file][offset:offset+len(old)]!=old:raise ValueError('Edited-byte conflict at program%d:%x'%(file,offset))
        spans[file].append((offset,offset+len(old)));result[file][offset:offset+len(new)]=new
    for group in spans:
        group.sort()
        if any(a[1]>b[0] for a,b in zip(group,group[1:])):raise ValueError('Overlapping program windows')
    return [bytes(b) for b in result]
def backups(folder,identity,programs,settings):
    """Two independently reconstructable compressed stores,no shared objects."""
    if identity.get('model')!='ILCE-7CM2' or not identity.get('serial_sha256'):raise ValueError('Verified body identity required')
    body=sha(json.dumps(identity,sort_keys=True).encode());entries={}
    all_data={'cp':programs[0],'ap':programs[1],'persistent':settings[0],'runtime':settings[1]}
    for label in ('backup-a','backup-b'):
        store=Path(folder)/label;store.mkdir(exist_ok=False)
        for name,raw in all_data.items():
            save(store/(name+'.z'),zlib.compress(raw,9))
            if zlib.decompress((store/(name+'.z')).read_bytes())!=raw:raise ValueError('Backup reconstruction failed')
            entries[name]=dict(bytes=len(raw),sha256=sha(raw))
        save_json(store/'manifest.private.json',dict(identity=identity,body=body,files=entries))
    return dict(body=body,files=entries)

class Device:
    """One locked normal-USB session. Never reauthenticate after unknown I/O."""
    def __init__(self,prefix,expected=None):
        if not re.fullmatch('pc-[0-9a-f]{16}',prefix):raise ValueError('Owned transaction namespace required')
        self.prefix=prefix;self.expected=expected
    def __enter__(self):
        sys.path.insert(0,str(ROOT/'src/looks'))
        from looktool.devicesession import Camera
        self.camera=Camera(self.expected,allow_service_resume=False)
        self.camera.__enter__();self.identity=self.camera.identity
        return self
    def __exit__(self,*args):
        self.camera.link.mutating=True # disables inherited automatic rescue
        return self.camera.__exit__(*args)
    def unknown(self):self.camera.mark_unknown()
    def owned(self,path):
        return path.startswith('/tmp/jiritsu/'+self.prefix+'-') and '/' not in path[len('/tmp/jiritsu/'):]
    def read(self,path,missing=False):
        if path not in (*PROGRAMS,'/etc/ld.so.preload','/tmp/jiritsu/libJit.so') and not self.owned(path):raise ValueError('Unowned read path')
        return self.camera.read(path,missing)
    def settings(self):return [self.camera.snapshot(False),self.camera.snapshot(True)]
    def settings_equal(self,before,after):
        from looktool import devicesettings
        # Preserve writable AP02cf and all four protected CP units. Other
        # runtime groups/telemetry remain backed up,not false install gates.
        for old,new in zip(before,after):
            devicesettings.compare(self.camera.records(old),self.camera.records(new),{},self.camera.core)
        return True
    def upload(self,path,blob):
        if not self.owned(path) or not isinstance(blob,bytes) or not 0<len(blob)<=65536:raise ValueError('Unowned auxiliary upload')
        if self.read(path,True) is not None:raise ValueError('Owned auxiliary path occupied;no overwrite')
        self.camera.link.select(path);self.camera.link.jiritsu(16,b'\0\xff\0'+blob)
        if self.read(path)!=blob:self.unknown();raise ValueError('Auxiliary upload readback mismatch')
    def invoke(self,blob,report_path,folder,tag):
        if not self.owned(report_path) or not 0<len(blob)<=65536:raise ValueError('Unowned native invocation')
        if self.read(report_path,True) is not None or self.read('/tmp/jiritsu/libJit.so',True) is not None:
            raise ValueError('Existing SDK staging/report;no replay')
        stage='/tmp/jiritsu/'+self.prefix+'-'+tag+'.so';self.upload(stage,blob)
        journal(folder,'SDK_INTENT',tag=tag,report=report_path,sha256=sha(blob))
        try:
            self.camera.link.select('/tmp/jiritsu/libJit.so')
            self.camera.link.jiritsu(16,b'\0\xff\0'+blob)
            raw=self.read(report_path)
            save(Path(folder)/(tag+'.receipt.bin'),raw)
            return raw
        except BaseException:
            self.unknown();journal(folder,'UNKNOWN_NO_REPLAY',tag=tag);raise

def acquire(device,zig,folder,nonce):
    from build_native_snapshot import build
    folder=Path(folder);folder.mkdir(exist_ok=False)
    output='/tmp/jiritsu/'+device.prefix+'-snapshot.bin'
    worker=build(zig,folder/'snapshot-worker',nonce,output)
    raw=device.invoke(worker.read_bytes(),output,folder,'snapshot')
    proof=decode_snapshot(raw,nonce)
    if proof['binding_loaded']:raise ValueError('A live pre-capture binding exists;do not replace its programs')
    if device.read('/etc/ld.so.preload',True):raise ValueError('Existing preload configuration;retain without modification')
    programs=[device.read(p) for p in PROGRAMS];settings=device.settings()
    store=backups(folder,device.identity,programs,settings)
    for name,data in zip(('cp','ap','persistent','runtime'),[*programs,*settings]):save(folder/(name+'.private.bin'),data)
    result=dict(schema='FRESH_BODY_PRECAPTURE_SNAPSHOT/1',identity=device.identity,nonce=nonce,**proof,backup=store)
    save_json(folder/'snapshot.private.json',result);journal(folder,'ACQUIRED_AND_TWO_BACKUPS_VERIFIED')
    return result
