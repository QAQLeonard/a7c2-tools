"""Original AArch64 MPR/library executor with explicit OS/heap boundaries.

This is independent offline test infrastructure, never firmware or a user VM.
Camera/image/storage services are unresolved until their original ABI and
actual implementation/backend have been connected; no default success hook.
"""
import json,struct,time
from collections import deque
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_INVALID,UC_HOOK_INTR
from unicorn import arm64_const as R

ACTORS,STOP,RAM,STACK,HEAP=0x20000000,0x21000000,0x30000000,0x40000000,0x50000000


class NativeBoundary(RuntimeError):
    def __init__(self,detail):self.detail=detail;super().__init__(json.dumps(detail,ensure_ascii=False))


class ThreadWait(Exception):pass
class ThreadExit(Exception):pass


class MPRRuntime:
    def __init__(self,mpr,library_root,libc,out):
        self.out=out;self.u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);self.modules=[];self.exports={}
        self.trace=deque(maxlen=120);self.operations=[];self.allocations={};self.next_heap=HEAP
        self.actor_entries={};self.actor_by_name={};self.mutexes={};self.conditions={};self.threads={}
        self.attributes={};self.tls_keys={};self.atexit=[];self.boundary=None;self.current_tid=1
        self.pending_threads=[];self.current_stack_top=STACK+0x1f0000;self.log_messages={};self.virtual_clock=0
        self.ipc_registrations={};self.callback_registrations={};self.next_ipc_id=0x10000
        self.ipc_handlers={};self.messages={};self.reply_queues={};self.pending_rpcs=[]
        self.kernel_locks={}
        self.owned_segments={}
        self.instruction_count=0;self.instruction_limit=1000000;self.started=time.monotonic()
        self.kernel_config_source=None
        self.wait_points={}
        for a,n in((ACTORS,0x100000),(STOP,4096),(RAM,0x100000),(STACK,0x200000)):self.u.mem_map(a,n)
        paths=[(mpr,0),(library_root/'original-libstdc++.so.6',0x10000000),(libc,0x12000000),
               (library_root/'original-libm.so.6',0x14000000),(library_root/'original-libgcc_s.so.1',0x16000000),
               (library_root/'original-libpthread.so.0',0x18000000)]
        for j,name in enumerate(('libosal_utm.so','libosal_uipc.so','libosal_udate.so','libosal_ulogio.so','libInfraFsys.so')):
            path=library_root/('original-'+name)
            if path.exists():paths.append((path,0x1a000000+j*0x1000000))
        for path,base in paths:self.load(path,base)
        self.kernel_symbols={}
        kernel=library_root/'original-dmm.ko'
        if kernel.exists():self.load_kernel(kernel)
        for module in self.modules:self.relocate(module)
        self.named={a:name for name,a in self.exports.items()}
        # Original signature/digest code remains intact and is not executed.
        self.digest_boundaries={a:name for name,a in self.exports.items()if any(t in name.lower()
            for t in('hashoncpu','sigandhash','sha256','sha1_init','sha1_update','sha1_final',
                     'execsahash','sndmsgsacalcstart','rcvmsgsacalcstartdone','makesastartparam','makehashreqparam'))}
        self.u.hook_add(UC_HOOK_CODE,self.code);self.u.hook_add(UC_HOOK_MEM_INVALID,self.fault)
        self.u.hook_add(UC_HOOK_INTR,self.interrupt)

    def load(self,path,base):
        with path.open('rb')as f:
            elf=ELFFile(f);symbols=list(elf.get_section_by_name('.dynsym').iter_symbols());rels=[]
            for segment in elf.iter_segments():
                if segment['p_type']!='PT_LOAD':continue
                lo=(base+segment['p_vaddr'])&~4095;hi=(base+segment['p_vaddr']+segment['p_memsz']+4095)&~4095
                for page in range(lo,hi,4096):
                    if not any(a<=page<=b for a,b,_ in self.u.mem_regions()):self.u.mem_map(page,4096)
                self.u.mem_write(base+segment['p_vaddr'],segment.data())
                if segment['p_flags']&1:self.record_wait_points(base+segment['p_vaddr'],segment.data(),str(path))
            for sec in elf.iter_sections():
                if sec['sh_type']=='SHT_RELA':rels.extend(dict(r.entry)for r in sec.iter_relocations())
            init=elf.get_section_by_name('.init_array')
            module=dict(path=str(path),base=base,symbols=symbols,relocations=rels,
                        initializers=[base+v for(v,)in struct.iter_unpack('<Q',init.data())]if init else[])
            for s in symbols:
                if s['st_shndx']!='SHN_UNDEF'and s['st_value']and s.name:
                    self.exports.setdefault(s.name,base+s['st_value'])
            self.modules.append(module)

    def record_wait_points(self,base,data,source):
        for opcode,kind in((bytes.fromhex('5f2003d5'),'WFE'),(bytes.fromhex('7f2003d5'),'WFI')):
            at=0
            while(at:=data.find(opcode,at))>=0:
                if at%4==0:self.wait_points[base+at]=dict(instruction=kind,source=source)
                at+=4

    def load_kernel(self,path):
        """Relocate original A64 dmm.ko; only its two actual relocation kinds.

        Kernel services remain named OS boundaries. No DMM algorithm is
        replaced by this loader, and no module is inserted into a real kernel.
        """
        with path.open('rb')as f:
            e=ELFFile(f);sections=list(e.iter_sections());bases={};next_address=0x22000000
            for index,section in enumerate(sections):
                if not section['sh_flags']&2 or not section['sh_size']:continue
                size=(section['sh_size']+4095)&~4095;bases[index]=next_address
                self.u.mem_map(next_address,size)
                if section['sh_type']!='SHT_NOBITS':
                    self.u.mem_write(next_address,section.data())
                    if section['sh_flags']&4:self.record_wait_points(next_address,section.data(),str(path))
                next_address+=size
            ss=list(e.get_section_by_name('.symtab').iter_symbols());values=[]
            for s in ss:
                if s['st_shndx']=='SHN_UNDEF':value=self.resolve(s.name)
                elif isinstance(s['st_shndx'],int)and s['st_shndx']in bases:value=bases[s['st_shndx']]+s['st_value']
                elif s['st_shndx']=='SHN_ABS':value=s['st_value']
                else:value=0
                values.append(value)
                if value and s.name and s['st_shndx']!='SHN_UNDEF':self.kernel_symbols[s.name]=value
            veneer=(next_address+4095)&~4095;self.u.mem_map(veneer,0x10000);veneers={}
            for section in sections:
                if section['sh_type']!='SHT_RELA' or section['sh_info']not in bases:continue
                for r in section.iter_relocations():
                    at=bases[section['sh_info']]+r['r_offset'];target=values[r['r_info_sym']]+r['r_addend']
                    if r['r_info_type']==257:self.put(at,target,8)
                    elif r['r_info_type']==283:
                        delta=target-at
                        if not -(1<<27)<=delta<(1<<27):
                            if target not in veneers:
                                thunk=veneer+16*len(veneers);veneers[target]=thunk
                                self.u.mem_write(thunk,struct.pack('<IIQ',0x58000050,0xd61f0200,target))
                            target=veneers[target];delta=target-at
                        instruction=self.word(at);self.put(at,(instruction&0xfc000000)|((delta>>2)&0x3ffffff))
                    else:raise ValueError('Unexpected original kernel relocation '+str(r['r_info_type']))
            self.kernel_sections={sections[i].name:a for i,a in bases.items()}

    def is_os_actor(self,name):
        return name in('malloc','calloc','realloc','free','__cxa_atexit','__cxa_finalize',
            '__cxa_guard_acquire','__cxa_guard_release','__cxa_guard_abort','getpagesize',
            '_ZNSt8ios_base4InitC1Ev','_ZNSt8ios_base4InitD1Ev','getpid','syscall','prctl',
            'sched_setscheduler')or name.startswith('pthread_')


    def resolve(self,name):
        log_service=name in('osal_alloc_msg','osal_valloc_msg_wait','osal_snd_msg','osal_send_msg','osal_free_msg',
                           'osal_snd_sync_direct','osal_reg_msg_queue_cb','osal_unreg_msg_queue_cb')
        log_service=log_service or name in('osal_reg_sync_msg_queue_cb','osal_unreg_sync_msg_queue_cb')
        log_service=log_service or name in('osal_dynamic_id','osal_rcv_msg_tmo','osal_set_msg_src','osal_get_msg_src','osal_msg_size')
        if name in self.exports and not self.is_os_actor(name)and not log_service:return self.exports[name]
        if name not in self.actor_by_name:
            a=ACTORS+16*len(self.actor_by_name)
            self.actor_by_name[name]=a;self.actor_entries[a]=name
            self.u.mem_write(a,bytes.fromhex('c0035fd6'))
        return self.actor_by_name[name]

    def relocate(self,module):
        base=module['base'];ss=module['symbols']
        for r in module['relocations']:
            kind=r['r_info_type'];s=ss[r['r_info_sym']];add=r['r_addend'];at=base+r['r_offset']
            if kind==1027:value=base+add
            elif kind in(257,1025,1026):
                value=(base+s['st_value']if s['st_shndx']!='SHN_UNDEF'and s['st_info']['bind']=='STB_LOCAL'
                       else self.resolve(s.name))+add
            elif kind in(1028,1029,1030,1031):
                # TLS is an explicit not-yet-executed boundary in these inputs.
                continue
            else:raise ValueError('Unimplemented native relocation '+str(kind)+' '+str(module['path']))
            self.u.mem_write(at,struct.pack('<Q',value))

    def word(self,a,n=4):return int.from_bytes(self.u.mem_read(a,n),'little')
    def put(self,a,v,n=4):self.u.mem_write(a,(v&((1<<(8*n))-1)).to_bytes(n,'little'))
    def cstring(self,a,limit=512):
        result=bytearray()
        for j in range(limit):
            b=self.u.mem_read(a+j,1)
            if b==b'\0':break
            result.extend(b)
        return result.decode('utf-8','replace')
    def args(self):return [self.u.reg_read(getattr(R,'UC_ARM64_REG_X'+str(i)))for i in range(8)]
    def allocate(self,n,zero=False):
        n=max(n,1);a=(self.next_heap+15)&~15;end=a+n
        if end>HEAP+0x20000000:raise MemoryError('Offline MPR heap exhausted')
        for p in range(a&~4095,(end+4095)&~4095,4096):
            if not any(lo<=p<=hi for lo,hi,_ in self.u.mem_regions()):self.u.mem_map(p,4096)
        self.u.mem_write(a,(b'\0'if zero else b'\xa5')*n)
        self.allocations[a]=n;self.next_heap=end;return a

    def os_actor(self,name,a):
        if name=='_raw_spin_lock':
            value=self.word(a[0]);owner=value&0xffff;next_ticket=value>>16
            if owner!=next_ticket:raise NativeBoundary(dict(kind='kernel_spinlock_wait',address=hex(a[0]),word=hex(value)))
            self.put(a[0],owner|(((next_ticket+1)&0xffff)<<16))
            self.kernel_locks[a[0]]=self.current_tid;return 0
        if name=='_raw_spin_unlock':
            assert self.kernel_locks.pop(a[0])==self.current_tid
            value=self.word(a[0]);self.put(a[0],(value&0xffff0000)|(((value&0xffff)+1)&0xffff));return 0
        if name=='osal_dynamic_id':
            if a[0]==0x2a:
                self.next_ipc_id+=1;self.reply_queues[self.next_ipc_id]=deque()
                self.put(a[2],self.next_ipc_id);return 0
            if a[0]==0x4a:
                assert not self.reply_queues[a[2]];del self.reply_queues[a[2]];return 0
        if name in('osal_alloc_msg','osal_valloc_msg_wait')and(a[0]in(0x61003c,0x930101)or a[0]in self.reply_queues):
            base=self.allocate(a[2]+64,True);p=base+32
            self.messages[p]=dict(base=base,size=a[2],source=0)
            self.put(p-8,a[2]);self.put(a[1],p,8);return 0
        if name=='osal_set_msg_src'and a[0]in self.messages:
            self.messages[a[0]]['source']=a[1];self.put(a[0]-12,a[1]);return 0
        if name=='osal_set_msg_src'and a[0]in self.log_messages:
            self.put(a[0]-12,a[1]);return 0
        if name=='osal_get_msg_src'and a[0]in self.messages:return self.messages[a[0]]['source']
        if name=='osal_msg_size'and a[0]in self.messages:return self.messages[a[0]]['size']
        if name=='osal_snd_msg'and a[1]in self.messages:
            if a[0]==0x930101:
                p=a[1];count=self.word(p+4,2)
                if self.word(p,2)!=0xb850:raise NativeBoundary(dict(kind='unconnected_SA_operation',command=hex(self.word(p,2))))
                assert 0<count<=8
                addresses=[self.word(p+0x10+8*i,8)for i in range(count)]
                if not all(any(lo<=address<lo+size for lo,size in self.owned_segments.items())for address in addresses):
                    raise NativeBoundary(dict(kind='SA_mapping_outside_actual_DMM_allocation',addresses=[hex(v)for v in addresses]))
                # Declared unified CPU/AXI address map for the offline memory
                # backend. Original SA request/consumer execute; no SA digest
                # or image operation is implemented by this address mapping.
                queue=self.word(p+8,8);self.put(p+6,0,1);self.put(p+7,0,1)
                self.messages[p]['source']=a[0];self.reply_queues[queue].append(p)
                self.operations.append(dict(kind='modeled_CPU_AXI_address_mapping',addresses=[hex(v)for v in addresses]))
                return 0
            if a[0]in self.ipc_handlers:
                self.pending_rpcs.append(dict(message=a[1],receiver=self.ipc_handlers[a[0]],
                    reply=self.messages[a[1]]['source'],destination=a[0]));return 0
            if a[0]in self.reply_queues:self.reply_queues[a[0]].append(a[1]);return 0
        if name=='osal_rcv_msg_tmo'and a[0]in self.reply_queues:
            if not self.reply_queues[a[0]]:raise NativeBoundary(dict(kind='original_RPC_wait_without_reply',queue=hex(a[0])))
            self.put(a[1],self.reply_queues[a[0]].popleft(),8);return 0
        if name=='osal_free_msg'and a[1]in self.messages:
            message=self.messages.pop(a[1]);del self.allocations[message['base']];return 0
        if name=='osal_reg_sync_msg_queue_cb':
            if a[0]in self.ipc_handlers:return -1024
            handle=self.allocate(32,True)
            self.ipc_handlers[a[0]]=dict(handle=handle,entry=a[2],context=a[3])
            self.put(a[1],handle,8)
            self.operations.append(dict(kind='virtual_kernel_receiver_registered',id=hex(a[0]),entry=hex(a[2])))
            return 0
        if name=='osal_unreg_sync_msg_queue_cb':
            self.ipc_handlers.pop(a[0]);return 0
        if name=='osal_snd_sync_direct'and a[0]==0x910040 and self.word(a[1])==0x38:
            packet=a[1];operation=self.word(packet+0x10)
            if operation==0:
                self.next_ipc_id+=1;token=self.allocate(8,True)
                self.ipc_registrations[token]=dict(queue=self.next_ipc_id,state='created')
                self.put(packet+0x18,token,8);self.put(packet+0x20,self.next_ipc_id)
            elif operation==1:
                token=self.word(packet+0x18,8);registration=self.ipc_registrations[token]
                registration.update(state='bound',entry=self.word(packet+0x20,8),
                    context=self.word(packet+0x28,8),callback=self.word(packet+0x30,8))
            elif operation==5:
                token=self.word(packet+0x18,8);self.ipc_registrations.pop(token)
            else:raise NativeBoundary(dict(kind='unconnected_queue_registration_operation',operation=operation))
            self.put(packet+0x14,0);return 0
        if name=='osal_reg_msg_queue_cb':
            handle=self.allocate(8,True);self.callback_registrations[handle]=dict(queue=a[0],entry=a[2],context=a[3])
            self.put(a[1],handle,8);return 0
        if name=='osal_unreg_msg_queue_cb':
            self.callback_registrations.pop(a[1]);return 0
        if name=='osal_snd_sync_direct'and a[0]==0x910042 and self.word(a[1])==0x20 and self.word(a[1]+0x10)in(0,1):
            # Original diagnostic timestamp request; deterministic virtual
            # clock, not a latency measurement or image-processing completion.
            self.virtual_clock+=1000;self.put(a[1]+0x14,0);self.put(a[1]+0x18,self.virtual_clock,8);return 0
        if name in('osal_alloc_msg','osal_valloc_msg_wait')and a[0]==0x8f013a:
            base=self.allocate(a[2]+64,True);pointer=base+32
            self.put(a[1],pointer,8);self.log_messages[pointer]=base;return 0
        if name in('osal_snd_msg','osal_send_msg','osal_free_msg'):
            pointer=next((v for v in a[:4]if v in self.log_messages),None)
            if pointer is not None:
                base=self.log_messages.pop(pointer);del self.allocations[base];return 0
        if name=='malloc':return self.allocate(a[0])
        if name=='calloc':return self.allocate(a[0]*a[1],True)
        if name=='free':
            if a[0]:
                if a[0]not in self.allocations:raise AssertionError('Unknown/double free '+hex(a[0]))
                del self.allocations[a[0]]
            return 0
        if name=='realloc':
            b=self.allocate(a[1]);old=self.allocations.get(a[0],0)
            if old:self.u.mem_write(b,bytes(self.u.mem_read(a[0],min(old,a[1]))));del self.allocations[a[0]]
            return b
        if name=='__cxa_atexit':self.atexit.append(a[:3]);return 0
        if name in('__cxa_finalize','_ZNSt8ios_base4InitC1Ev','_ZNSt8ios_base4InitD1Ev'):return 0
        if name=='__cxa_guard_acquire':return int(self.word(a[0],1)==0)
        if name=='__cxa_guard_release':self.put(a[0],1,8);return 0
        if name=='__cxa_guard_abort':return 0
        if name=='getpagesize':return 4096
        if name in('pthread_mutex_init','pthread_rwlock_init'):
            self.put(a[0],0);self.mutexes[a[0]]=0;return 0
        if name in('pthread_mutex_lock','pthread_mutex_trylock','pthread_rwlock_rdlock','pthread_rwlock_wrlock'):
            # Native OSAL reuses a zeroed stack-local handshake mutex. Its
            # guest lock word is authoritative, not a stale host address map.
            held=self.word(a[0]);self.mutexes[a[0]]=held
            if held:
                if name=='pthread_mutex_trylock':return 16
                self.threads.setdefault(self.current_tid,{})['wait_mutex']=a[0]
                raise ThreadWait()
            self.put(a[0],1);self.mutexes[a[0]]=1;return 0
        if name in('pthread_mutex_unlock','pthread_rwlock_unlock'):
            if self.word(a[0])!=1:raise AssertionError('Native unlock without owner '+hex(a[0]))
            self.put(a[0],0);self.mutexes[a[0]]=0
            for tid,t in self.threads.items():
                if t.get('state')=='waiting'and t.get('wait_mutex')==a[0]and not t.get('wait_condition'):
                    t['state']='ready';self.pending_threads.append(tid)
            return 0
        if name in('pthread_mutex_destroy','pthread_rwlock_destroy'):
            assert not self.mutexes.get(a[0],0);self.mutexes.pop(a[0],None);return 0
        if name in('pthread_mutexattr_init','pthread_mutexattr_destroy','pthread_mutexattr_settype'):
            return 0
        if name=='pthread_cond_init':self.conditions[a[0]]=dict(signals=0,waiters=[]);return 0
        if name=='pthread_cond_destroy':self.conditions.pop(a[0],None);return 0
        if name in('pthread_cond_signal','pthread_cond_broadcast'):
            cond=self.conditions.setdefault(a[0],dict(signals=0,waiters=[]));cond['signals']+=1
            count=len(cond['waiters'])if name=='pthread_cond_broadcast'else min(1,len(cond['waiters']))
            for _ in range(count):
                tid=cond['waiters'].pop(0);t=self.threads[tid];t['wait_condition']=0
                t['state']='ready';self.pending_threads.append(tid)
            return 0
        if name in('pthread_cond_wait','pthread_cond_timedwait'):
            assert self.word(a[1])==1
            self.put(a[1],0);self.mutexes[a[1]]=0
            self.conditions.setdefault(a[0],dict(signals=0,waiters=[]))['waiters'].append(self.current_tid)
            self.threads.setdefault(self.current_tid,{}).update(wait_condition=a[0],wait_mutex=a[1])
            raise ThreadWait()
        if name=='pthread_attr_init':self.attributes[a[0]]={};return 0
        if name=='pthread_attr_destroy':self.attributes.pop(a[0],None);return 0
        if name in('pthread_attr_setstacksize','pthread_attr_setguardsize','pthread_attr_setdetachstate',
                    'pthread_attr_setinheritsched','pthread_attr_setschedpolicy','pthread_attr_setschedparam'):
            self.attributes.setdefault(a[0],{})[name]=a[1];return 0
        if name=='pthread_create':
            tid=len(self.threads)+2;self.threads[tid]=dict(entry=a[2],argument=a[3],state='created')
            self.pending_threads.append(tid);self.put(a[0],tid,8);return 0
        if name=='pthread_detach':assert a[0]in self.threads;return 0
        if name=='pthread_self':
            address=self.current_stack_top-0x40000;self.put(address+0x3fff0,1000+self.current_tid)
            return address
        if name=='pthread_exit':raise ThreadExit()
        if name=='pthread_join':
            if self.threads.get(a[0],{}).get('state')!='exited':raise NativeBoundary(dict(kind='pthread_join_pending',tid=a[0]))
            return 0
        if name=='getpid':return 1000
        if name=='syscall'and a[0]==178:return 1000+self.current_tid # original OSAL SYS_gettid
        if name=='prctl'and a[0]==15:
            self.threads.setdefault(self.current_tid,{})['name']=self.cstring(a[1],16);return 0
        if name=='sched_setscheduler':return 0 # Virtual OS policy, no host scheduler mutation.
        if name=='pthread_key_create':
            key=len(self.tls_keys);self.tls_keys[key]=dict(destructor=a[1],value=0);self.put(a[0],key);return 0
        if name=='pthread_getspecific':return self.tls_keys[a[0]]['value']
        if name=='pthread_setspecific':self.tls_keys[a[0]]['value']=a[1];return 0
        raise NativeBoundary(dict(kind='unconnected_service',name=name,args=[hex(v)for v in a],
                                 LR=hex(self.u.reg_read(R.UC_ARM64_REG_LR))))

    def code(self,cpu,at,size,_):
        self.trace.append(hex(at))
        if at==STOP:cpu.emu_stop();return
        if at in self.wait_points:
            self.boundary=NativeBoundary(dict(kind='native_wait_instruction_boundary',PC=hex(at),
                tid=self.current_tid,**self.wait_points[at]))
            cpu.reg_write(R.UC_ARM64_REG_PC,STOP);cpu.emu_stop();return
        self.instruction_count+=1
        if self.instruction_count&0xffff==0:
            progress=dict(PC=hex(at),tid=self.current_tid,instructions=self.instruction_count,
                elapsed_seconds=time.monotonic()-self.started,last_operations=self.operations[-4:])
            if self.kernel_config_source is not None:progress['configuration_offset']=self.word(self.kernel_config_source+8,8)
            (self.out/'live-progress.json').write_text(json.dumps(progress,indent=2),encoding='utf-8')
        if self.instruction_count>self.instruction_limit or self.instruction_count&0xffff==0 and time.monotonic()-self.started>90:
            self.boundary=NativeBoundary(dict(kind='independent_native_execution_limit',PC=hex(at),
                instructions=self.instruction_count,tid=self.current_tid))
            cpu.reg_write(R.UC_ARM64_REG_PC,STOP);cpu.emu_stop();return
        if at not in self.actor_entries and at not in self.digest_boundaries and at not in(0xdf8d4,0xf29f4):return
        a=self.args()
        try:
            if at in self.digest_boundaries:raise NativeBoundary(dict(kind='original_digest_not_executed',name=self.digest_boundaries[at]))
            if at in(0xdf8d4,0xf29f4):
                self.operations.append(dict(kind='diagnostic',entry=hex(at),bytes=a[1]))
                cpu.reg_write(R.UC_ARM64_REG_X0,0);cpu.reg_write(R.UC_ARM64_REG_PC,cpu.reg_read(R.UC_ARM64_REG_LR));return
            if at not in self.actor_entries:return
            name=self.actor_entries[at];self.operations.append(dict(kind='OS_or_unresolved',name=name,args=a[:4]))
            value=self.os_actor(name,a)
            cpu.reg_write(R.UC_ARM64_REG_X0,value&0xffffffffffffffff)
            cpu.reg_write(R.UC_ARM64_REG_PC,cpu.reg_read(R.UC_ARM64_REG_LR))
            if self.pending_threads or self.pending_rpcs:cpu.emu_stop()
        except ThreadWait:
            cpu.reg_write(R.UC_ARM64_REG_X0,0);cpu.reg_write(R.UC_ARM64_REG_PC,cpu.reg_read(R.UC_ARM64_REG_LR))
            self.threads.setdefault(self.current_tid,{}).update(state='waiting',context=cpu.context_save())
            self.boundary=ThreadWait();cpu.emu_stop()
        except ThreadExit:
            self.threads.setdefault(self.current_tid,{})['state']='exited'
            self.boundary=ThreadExit();cpu.emu_stop()
        except Exception as exc:
            self.boundary=exc;cpu.emu_stop()

    def fault(self,cpu,kind,at,size,value,_):
        self.boundary=NativeBoundary(dict(kind='unmapped_native_dependency',address=hex(at),bytes=size,
            PC=hex(cpu.reg_read(R.UC_ARM64_REG_PC)),LR=hex(cpu.reg_read(R.UC_ARM64_REG_LR))))
        return False

    def interrupt(self,cpu,number,_):
        syscall=cpu.reg_read(R.UC_ARM64_REG_X8);a=self.args()
        if syscall in(172,178):
            cpu.reg_write(R.UC_ARM64_REG_X0,1000+(self.current_tid if syscall==178 else 0));return
        if syscall==29 and a[1]&0xffffffff==0x80000008:
            # Original libosal's public-message callback registration packet:
            # id,pointer-to-handle,context,receive callback. Registration does
            # not deliver a message or fabricate a DMM allocation result.
            p=a[2];message_id=self.word(p);handle=self.allocate(32,True)
            self.ipc_handlers[message_id]=dict(handle=handle,context=self.word(p+16,8),entry=self.word(p+24,8))
            self.put(self.word(p+8,8),handle,8)
            self.operations.append(dict(kind='virtual_public_receiver_registered',id=hex(message_id),
                entry=hex(self.ipc_handlers[message_id]['entry'])))
            cpu.reg_write(R.UC_ARM64_REG_X0,0);return
        detail=dict(kind='unconnected_native_Linux_syscall',syscall=syscall,args=[hex(v)for v in a],
                    PC=hex(cpu.reg_read(R.UC_ARM64_REG_PC)),tid=self.current_tid)
        if syscall==29:
            n=(a[1]>>16)&0x3fff
            try:detail['ioctl_input']=bytes(cpu.mem_read(a[2],min(n or 128,2048))).hex()
            except Exception:pass
        self.boundary=NativeBoundary(detail);cpu.emu_stop()

    def call(self,entry,*args,budget=1000000):
        if isinstance(entry,str):entry=self.exports[entry]
        self.boundary=None;self.trace.clear()
        self.instruction_count=0;self.instruction_limit=budget;self.started=time.monotonic()
        for i,v in enumerate(args):self.u.reg_write(getattr(R,'UC_ARM64_REG_X'+str(i)),v)
        self.u.reg_write(R.UC_ARM64_REG_SP,STACK+0x1f0000);self.u.reg_write(R.UC_ARM64_REG_LR,STOP)
        self.current_tid=1;self.current_stack_top=STACK+0x1f0000
        return self.continue_execution(entry,budget)

    def run_ready(self):
        pending=self.pending_threads;self.pending_threads=[]
        for tid in dict.fromkeys(pending):
            t=self.threads[tid]
            if tid==self.current_tid or t.get('state')in('waiting','exited'):continue
            mutex=t.get('wait_mutex',0)
            if mutex and self.word(mutex):
                self.pending_threads.append(tid);continue
            parent=self.u.context_save();parent_tid=self.current_tid;parent_top=self.current_stack_top
            top=STACK+0x1000000+tid*0x100000
            if t['state']=='created':
                self.u.mem_map(top-0x100000,0x100000)
                self.u.reg_write(R.UC_ARM64_REG_X0,t['argument']);self.u.reg_write(R.UC_ARM64_REG_SP,top)
                self.u.reg_write(R.UC_ARM64_REG_LR,STOP);entry=t['entry']
            else:
                self.u.context_restore(t['context']);entry=self.u.reg_read(R.UC_ARM64_REG_PC)
                if mutex:self.put(mutex,1);self.mutexes[mutex]=1;t['wait_mutex']=0
            self.current_tid=tid;self.current_stack_top=top;t['state']='running'
            try:self.continue_execution(entry,1000000)
            except (ThreadWait,ThreadExit):pass
            else:t['state']='exited'
            finally:
                self.u.context_restore(parent);self.current_tid=parent_tid;self.current_stack_top=parent_top

    def run_rpcs(self):
        pending=self.pending_rpcs;self.pending_rpcs=[]
        for rpc in pending:
            parent=self.u.context_save();parent_tid=self.current_tid;parent_top=self.current_stack_top
            top=0x40800000
            if not any(a<=top-0x100000 and top-1<=b for a,b,_ in self.u.mem_regions()):self.u.mem_map(top-0x100000,0x100000)
            self.u.reg_write(R.UC_ARM64_REG_X0,rpc['message'])
            self.u.reg_write(R.UC_ARM64_REG_SP,top);self.u.reg_write(R.UC_ARM64_REG_LR,STOP)
            self.current_tid=0;self.current_stack_top=top
            self.operations.append(dict(kind='original_kernel_receiver_entered',destination=hex(rpc['destination']),
                entry=hex(rpc['receiver']['entry']),request=bytes(self.u.mem_read(rpc['message'],self.messages[rpc['message']]['size'])).hex()))
            try:self.continue_execution(rpc['receiver']['entry'],1000000)
            finally:
                self.u.context_restore(parent);self.current_tid=parent_tid;self.current_stack_top=parent_top
            self.reply_queues[rpc['reply']].append(rpc['message'])
            p=rpc['message'];size=self.messages[p]['size']
            if self.word(p,2)in(0x8020,0x8021)and self.word(p+2,2)==0:
                count=self.word(p+8,2)
                for i in range(count):
                    if 0x28+16*i>size:break
                    address=self.word(p+0x18+16*i,8);length=self.word(p+0x20+16*i,8)
                    if length:
                        self.owned_segments[address]=length
                        for page in range(address&~4095,(address+length+4095)&~4095,4096):
                            if not any(lo<=page<=hi for lo,hi,_ in self.u.mem_regions()):self.u.mem_map(page,4096)
            self.operations.append(dict(kind='original_kernel_receiver_returned',reply=bytes(self.u.mem_read(p,size)).hex()))

    def continue_execution(self,entry,budget):
        for _ in range(10000):
            self.boundary=None
            try:self.u.emu_start(entry,STOP,timeout=20000000,count=budget)
            except Exception as exc:
                if self.boundary is None:self.boundary=exc
            if self.boundary is not None:raise self.boundary
            if self.u.reg_read(R.UC_ARM64_REG_PC)==STOP:return self.u.reg_read(R.UC_ARM64_REG_X0)
            if not self.pending_threads and not self.pending_rpcs:raise NativeBoundary(dict(kind='native_instruction_budget',entry=hex(entry),PC=hex(self.u.reg_read(R.UC_ARM64_REG_PC))))
            if self.pending_rpcs:self.run_rpcs()
            if self.pending_threads:self.run_ready()
            entry=self.u.reg_read(R.UC_ARM64_REG_PC)
        raise NativeBoundary(dict(kind='OS_backend_step_budget'))

    def save_boundary(self,error,context):
        report=dict(context=context,error=error.detail if isinstance(error,NativeBoundary)else str(error),
            PC=hex(self.u.reg_read(R.UC_ARM64_REG_PC)),args=[hex(v)for v in self.args()],
            trace=list(self.trace),operations=self.operations[-60:],
            complete_native_precapture=False)
        (self.out/'frontier.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
        return report
