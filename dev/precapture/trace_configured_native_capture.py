"""One persistent, configured stock capture replay; never a user VM.

Normal shooting-format requests enter the original CP message consumer.
Current fixed14 adapters and original parameter/processing paths execute.
OS metadata memory/locks are interfaces; unbound image services stop.
Keep the process alive with python -i so newly reached paths can continue
without rerunning successful preparation or old test matrices.
"""
import json,struct,traceback,argparse
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_INVALID
from unicorn import arm_const as R
from verify_original_imager_flag_source import Original,TASK,FRAME,OBJECT,STACK,STOP

REGS=[getattr(R,'UC_ARM_REG_R'+str(i))for i in range(13)]

class Replay(Original):
    def __init__(self,out):
        super().__init__('a7c2-2.01',TASK/'native-parameter-source-01/producer-watch-03/parameter-replay-seed')
        self.out=out;out.mkdir(exist_ok=False);self.steps=[];self.logs=[];self.heap={};self.next_heap=0x3e000000
        self.map(self.next_heap,0x100000);self.lock_depth=0;self.label='setup';self.boundary=None;self.tail=[]
        self.messages={};self.notifications=[];self.next_message=0x3e080020
        self.backing_ranges=[];self.backing_RAM_attributes=None
        self.special_RAM_attributes=[]
        self.checkpoints={};self.checkpoint_addresses={0x49ac98,0x49aca0,0x4a6178,0x4a63e2,0x48d738,0x52e73c}
        self.atexit=[]
        self.pending_DMM=None;self.resource_replies=[];self.resource_transactions=[]
        self.property_transport_reads=[]
        self.bind_stock_backup()
        bundle=TASK/'fixed-resident-14';raw=(bundle/'cp-fixed-precapture.bin').read_bytes()
        self.meta=json.loads((bundle/'report.private.json').read_text())
        self.map(0x2700000,0x400000);self.u.mem_write(0x2700000,(bundle/'fixed-code.bin').read_bytes())
        for w in json.loads((bundle/'gateways/gateways.private.json').read_text())['windows']:
            # Link-time forwarders are finalized after the intermediate
            # gateway manifest is written. Replay actual packaged CP bytes.
            off=w['address']-0x108000;size=len(bytes.fromhex(w['after']))
            self.u.mem_write(w['address'],raw[off:off+size])
        for w in self.meta['display_forwarding']:
            off=w['address']-0x108000
            self.u.mem_write(w['address'],raw[off:off+w['bytes']])
        for dst,src,size in self.meta['initialized_state_copies']:self.u.mem_write(dst,raw[src:src+size])
        self.bind_finalized_forwarders(raw)
        with (bundle/'controller/precapture-control.elf').open('rb')as f:
            e=ELFFile(f);origin=e.get_section_by_name('.text')['sh_addr']
            self.symbols={s.name:0x2700400+s['st_value']-origin for s in e.get_section_by_name('.symtab').iter_symbols()if s['st_value']}
        self.u.hook_add(UC_HOOK_CODE,self.actor);self.u.hook_add(UC_HOOK_MEM_INVALID,self.invalid)
    def bind_finalized_forwarders(self,raw=None):
        # The gateway manifest precedes controller linking. Its callers are
        # final, but BOOT stubs inherited from a seed can still name an older
        # controller. Load every finalized stub from this same packaged CP.
        if raw is None:
            raw=(TASK/'fixed-resident-14/cp-fixed-precapture.bin').read_bytes()
        ingress=self.meta['S1_forwarder']
        addresses={ingress,ingress+0x10,ingress+0x20,ingress+0x30,
                   self.meta['classification_gate']['forwarding'],
                   self.meta['sensor_profile_gate']['forwarding']}
        addresses.update(w['address'] for w in self.meta['display_forwarding'])
        for at in sorted(addresses):
            self.u.mem_write(at,raw[at-0x108000:at-0x108000+12])
    def bind_stock_backup(self):
        data=Path('P:/a7c2-fl23/firmware/a7c2-2.01/components/CX89700_ALLLANG.bin').read_bytes()
        self.backup_bytes=data
        assert data[12:16]==b'BK4\0'
        count,properties=struct.unpack_from('<2I',data,16);base=0x41000000
        self.map(base,len(data));self.u.mem_write(base,data)
        self.put(0x1a7e85c,base);self.put(0x1a7e860,base+0x100);self.put(0x1a7e864,base+0x100+count*6)
        (self.out/'stock-backup-binding.json').write_text(json.dumps(dict(source='original_CX89700_ALLLANG.bin',
            subsystem_count=count,property_count=properties,native_lookup_and_size_copy_code_retained=True,
            backup_blob_backing_is_interface=True),indent=2)+'\n')
    def emit(self):
        (self.out/'steps.json').write_text(json.dumps(self.steps,indent=2)+'\n',encoding='utf-8')
        (self.out/'diagnostics.json').write_text(json.dumps(self.logs,indent=2)+'\n',encoding='utf-8')
    def actor(self,u,at,size,_):
        self.tail.append(hex(at));self.tail=self.tail[-24:]
        if at in self.checkpoint_addresses:self.checkpoints[at]=u.context_save()
        args=[u.reg_read(reg)for reg in REGS[:4]]
        if at==0x5653a8:
            matches=[p for p in self.resource_replies if p['destination']==args[0]]
            if not matches:
                self.boundary=dict(service='receive_without_source',route=hex(args[0]),LR=hex(u.reg_read(R.UC_ARM_REG_LR)))
                u.emu_stop();return
            reply=matches[0];self.resource_replies.remove(reply)
            self.put(args[1],reply['message']);result=0
        elif at==0x510790:
            from support.stock_properties import property_bytes
            payload,provenance=property_bytes(self.backup_bytes,args[0])
            assert len(payload)==args[2]
            u.mem_write(args[1],payload)
            self.property_transport_reads.append(dict(key=hex(args[0]),bytes=len(payload),
                data=payload.hex(),source=provenance))
            result=0 # This public wrapper returns status, not byte count.
        elif at==0x611ddc and any(lo<=args[0]<hi for lo,hi,attributes in self.special_RAM_attributes):
            attributes=next(v for lo,hi,v in self.special_RAM_attributes if lo<=args[0]<hi)
            self.put(args[1],attributes);result=0
        elif at==0x611ddc and any(lo<=args[0]<hi for lo,hi in self.backing_ranges):
            # Only host backing of actual native DMM views. Original alias
            # conversion and metadata consumers execute; no pixel output.
            assert self.backing_RAM_attributes is not None
            self.put(args[1],self.backing_RAM_attributes);result=0
        elif at==0x61dbe0:
            self.atexit.append(args[:3]);result=0
        elif at in(0xb4457a,0xb445ea,0xb4361c,0x6031b4):
            msg=''
            if at!=0xb4361c:
                try:msg=bytes(u.mem_read(args[0],180)).split(b'\0')[0].decode('ascii','replace')
                except Exception:pass
            self.logs.append(dict(step=self.label,PC=hex(at),LR=hex(u.reg_read(R.UC_ARM_REG_LR)),text=msg,args=list(map(hex,args))))
            result=0
        elif at in(0x618aec,0x5644f0):
            length=64 if at==0x5644f0 else args[0]
            result=self.next_heap;self.next_heap+=(length+7)&~7
            assert self.next_heap<0x3e080000
            self.heap[result]=length;u.mem_write(result,bytes(length))
        elif at==0x618b8c:
            if args[0]:del self.heap[args[0]]
            result=0
        elif at in(0x5ee5a0,0x5ee450):
            assert not self.lock_depth;self.lock_depth=1;result=0
        elif at in(0x5ee988,0x5ee8a8):
            assert self.lock_depth;self.lock_depth=0;result=0
        elif at==0x565204:
            route,dst,length=args[:3];result=0
            message=self.next_message;self.next_message+=(length+31)&~15
            self.put(message-12,route,length,0);self.put(dst,message)
            self.messages[message]=(route,length)
        elif at==0x565300 and args[1]in self.messages:
            del self.messages[args[1]];result=0
        elif at in(0x5f503c,0x5f5384,0xbeb7dc,0xbeb838,0x5e6d8c,0x5e7814):
            # Single-threaded OS registry lock, not an image completion.
            result=0
        elif at==0x564b38 and args[1]in self.messages:
            message=args[1];length=self.messages[message][1]
            command=int.from_bytes(u.mem_read(message+2,2),'little')
            self.notifications.append(dict(destination=hex(args[0]),command=hex(command),
                message=hex(message),payload=bytes(u.mem_read(message,length)).hex(),receiver_executed=False))
            (self.out/'queued-control-notifications.json').write_text(json.dumps(self.notifications,indent=2)+'\n')
            if args[0]==0x61003c:
                self.pending_DMM=dict(context=u.context_save(),message=message,
                    destination=self.word(message-12),request=bytes(u.mem_read(message,length)).hex())
                u.emu_stop();return
            result=0 # Enqueued only; no reply, flag or image completion.
        elif at in(0xbec01c,0x564b38):
            self.boundary=dict(service='unbound_IPC_transport',PC=hex(at),LR=hex(u.reg_read(R.UC_ARM_REG_LR)),args=list(map(hex,args)))
            u.emu_stop();return
        else:return
        u.reg_write(R.UC_ARM_REG_R0,result);u.reg_write(R.UC_ARM_REG_PC,u.reg_read(R.UC_ARM_REG_LR))
    def invalid(self,u,kind,at,size,value,_):
        self.boundary=dict(kind='unmapped_native_input',address=hex(at),bytes=size,PC=hex(u.reg_read(R.UC_ARM_REG_PC)))
        return False
    def run(self,label,at,*args,end=STOP,thumb=True,regs=(),sp=STACK+0x8000,budget=1500000):
        self.label=label;self.boundary=None;self.stops={end}
        for reg,value in zip(REGS,args):self.u.reg_write(reg,value)
        for reg,value in regs:self.u.reg_write(reg,value)
        self.u.reg_write(R.UC_ARM_REG_SP,sp);self.u.reg_write(R.UC_ARM_REG_LR,STOP|1)
        try:
            self.u.emu_start(at|int(thumb),0xffffffff,count=budget)
            if self.pending_DMM:
                self.steps.append(dict(step=label,paused_for_original_DMM=True));return None
            assert self.u.reg_read(R.UC_ARM_REG_PC)==end,(self.boundary,hex(self.u.reg_read(R.UC_ARM_REG_PC)))
            result=self.u.reg_read(R.UC_ARM_REG_R0)
            self.steps.append(dict(step=label,entry=hex(at),arguments=[hex(v)for v in args],end=hex(end),result=hex(result)))
            return result
        except Exception:
            self.steps.append(dict(step=label,entry=hex(at),error=traceback.format_exc(),boundary=self.boundary,
                PC=hex(self.u.reg_read(R.UC_ARM_REG_PC)),SP=hex(self.u.reg_read(R.UC_ARM_REG_SP)),
                LR=hex(self.u.reg_read(R.UC_ARM_REG_LR)),registers=[hex(self.u.reg_read(reg))for reg in REGS],tail=self.tail))
            raise
        finally:self.emit()
    def invoke(self,name,*args):return self.run(name,self.symbols[name],*args,thumb=False)
    def resume(self,label,at=None,end=STOP,budget=1500000):
        self.label=label;self.boundary=None;self.stops={end}
        if at is None:at=self.u.reg_read(R.UC_ARM_REG_PC)|int(bool(self.u.reg_read(R.UC_ARM_REG_CPSR)&32))
        try:
            self.u.emu_start(at,0xffffffff,count=budget)
            if self.pending_DMM:
                self.steps.append(dict(step=label,paused_for_original_DMM=True));return None
            assert self.u.reg_read(R.UC_ARM_REG_PC)==end,(self.boundary,hex(self.u.reg_read(R.UC_ARM_REG_PC)))
            self.steps.append(dict(step=label,entry=hex(at),end=hex(end),resumed_without_repeating_completed_preparation=True))
        except Exception:
            self.steps.append(dict(step=label,error=traceback.format_exc(),boundary=self.boundary,
                PC=hex(self.u.reg_read(R.UC_ARM_REG_PC)),LR=hex(self.u.reg_read(R.UC_ARM_REG_LR)),
                registers=[hex(self.u.reg_read(reg))for reg in REGS],tail=self.tail));raise
        finally:self.emit()
    def drive_resource_entry(self,label,entry,*args):
        self.run(label,entry,*args)
        while self.pending_DMM:
            pending=self.pending_DMM;self.pending_DMM=None
            message=pending['message'];self.u.reg_write(R.UC_ARM_REG_CPSR,0x13)
            self.run('original_DMM_resource_request_receiver',0xc1e20a,message,sp=STACK+0x5000)
            response=bytes(self.u.mem_read(message,self.messages[message][1]))
            if len(response)>=40 and int.from_bytes(response[:2],'little')in(0x8020,0x8021)and not int.from_bytes(response[2:4],'little'):
                count=int.from_bytes(response[8:10],'little')
                for segment in range(count):
                    at=24+segment*16
                    physical,length=struct.unpack_from('<QI',response,at)
                    for index in range(4):
                        table=0xcee7b0+index*32
                        lo=int.from_bytes(self.u.mem_read(table,8),'little')
                        virtual=int.from_bytes(self.u.mem_read(table+8,8),'little')
                        extent=int.from_bytes(self.u.mem_read(table+24,8),'little')
                        if lo<=physical and physical+length<=lo+extent:
                            backing=physical-lo+virtual;self.map(backing,length)
                            self.backing_ranges.append((backing,backing+length));break
            self.resource_transactions.append(dict(destination=hex(pending['destination']),
                request=pending['request'],reply=response.hex(),receiver='C1E20A / C1BDF6',
                image_or_encoder_completion=False))
            (self.out/'native-resource-transactions.json').write_text(json.dumps(self.resource_transactions,indent=2)+'\n')
            # Deliver the actual native reply. Allocation errors stay in
            # the payload for the original caller to handle.
            self.resource_replies.append(dict(destination=pending['destination'],message=message))
            self.u.context_restore(pending['context'])
            self.u.reg_write(R.UC_ARM_REG_R0,0) # Message accepted, not image success.
            self.resume(label+'_after_native_DMM',at=self.u.reg_read(R.UC_ARM_REG_LR))
        return self.u.reg_read(R.UC_ARM_REG_R0)
    def prepare_formats(self):
        master=self.run('original_live_settings_getter',0x8dad4a)
        msg=OBJECT
        self.u.mem_write(msg,b'\0'*32)
        # A normal RAW-only shooting-format request, not a Frame type or
        # capability result. Preserve all other existing native settings.
        self.u.mem_write(msg+8,bytes((self.word(master+0x138)&255,self.word(master+0x128)&255,self.word(master+0x13c)&255)))
        self.put(msg+12,self.word(master+0x120))
        self.u.mem_write(msg+16,bytes((2,0)))
        self.u.mem_write(msg+18,bytes(self.u.mem_read(master+0x12c,4)))
        self.run('original_command4014_format_consumer',0x355650,msg,end=0x3557ac)
        return self.finish_formats(master)
    def finish_formats(self,master=0x165a720):
        self.run('original_settings_snapshot_copy',0xb2e140,0,0,0,end=0xb2e168)
        self.run('original_capture_cache_copy',0xb0e074,self.word(0x171f4d8),0x172fe50,0,0,end=0xb0e0ba)
        # Private copies of initialized native objects, no mutation/free of
        # the sensor-waiting original Frame or its parent.
        self.u.mem_write(FRAME,bytes(self.u.mem_read(0x38000000,0x67b8)))
        old_parent=self.word(FRAME+0x5aa0);self.parent=FRAME+0x10000
        self.u.mem_write(self.parent,bytes(self.u.mem_read(old_parent,0x67b8)))
        self.put(FRAME+0x5aa0,self.parent)
        self.run('original_Frame_output_format_copy',0xb0c536,end=0xb0c57a,regs=((R.UC_ARM_REG_R4,FRAME),(R.UC_ARM_REG_R6,0x171f4e0)))
        result=dict(master=[self.word(master+o)for o in(0x100,0x110)],snapshot=[self.word(0x172fe50+o)for o in(0x100,0x110)],
            cache=[self.word(0x171f4e0+o)for o in(0x120,0x130)],Frame=[self.word(FRAME+o)for o in(0x5a88,0x5a90)])
        (self.out/'format-source.json').write_text(json.dumps(result,indent=2)+'\n')
        assert all(v==[2,0]for v in result.values()),result
        return result
    def prepare_parameters(self):
        self.put(self.meta['state']+16,1) # Explicit feature-control input.
        self.invoke('pc_native_frame_parameter',self.word(FRAME+0x210),0x171f4d8,0xb0e12f)
        self.invoke('pc_native_header_parameter',FRAME+0x20,0x171f500)
        self.run('original_imager_setup_latch_tail',0x4e14de,end=0x4e14e2)
        self.run('original_first_setup_flag',0x4759ea,end=0x4759f8,regs=((R.UC_ARM_REG_R4,FRAME),))
        self.run('current_constructor_sync_publication',0xb0c506,end=0xb0c536,regs=((R.UC_ARM_REG_R4,FRAME),(R.UC_ARM_REG_R11,0x173efe8)))
        self.run('original_imaging_configuration_binding',0xa7ad82)
        self.run('whole_original_first_parameter_phase',0x4a9ae0,FRAME,1)
        return self.frame_summary()
    def configure_continuous_request(self):
        # A normal AP mode1 request emits count0, unlike the old seed's
        # one-shot count1. Execute that original prefix rather than editing
        # the native maximum, final Frame class or imager capability.
        from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE
        from unicorn import arm64_const as A
        from inspect_native_elf_source import Image
        ap=Image(Path('P:/a7c2-fl23/firmware/a7c2-2.01/components/appFw.so'))
        cpu=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
        for at,n in ((0x3546000,0x2000),(0x4c7d000,4096),(0x3519000,4096),
                     (OBJECT,4096),(STACK,0x10000)):
            cpu.mem_map(at,n)
            if at<OBJECT:cpu.mem_write(at,ap.data(at,n))
        cpu.mem_write(OBJECT,struct.pack('<15I',0,1,1,*([0]*12)))
        cpu.reg_write(A.UC_ARM64_REG_X0,OBJECT);cpu.reg_write(A.UC_ARM64_REG_X1,OBJECT+0x200)
        cpu.reg_write(A.UC_ARM64_REG_SP,STACK+0x8000)
        cpu.hook_add(UC_HOOK_CODE,lambda u,at,n,_:u.emu_stop()if at==0x3519048 else None)
        cpu.emu_start(0x35463d8,0xffffffff,count=200)
        assert cpu.reg_read(A.UC_ARM64_REG_PC)==0x3519048
        packet=bytes(cpu.mem_read(cpu.reg_read(A.UC_ARM64_REG_SP)+0x68,24))
        assert packet[8]==1 and struct.unpack_from('<I',packet,12)[0]==0
        (self.out/'native-AP-continuous-prefix.json').write_text(json.dumps(dict(
            original_entry='035463D8',stopped_before_conversion='03519048',
            AP_request_mode=1,AP_rate_option=1,packet=packet.hex(),
            CP_mode=packet[8],CP_exposure_count=struct.unpack_from('<I',packet,12)[0],
            full_AP_format_conversion_and_transport_executed=False),indent=2)+'\n')
        master=0x165a720;msg=OBJECT
        self.u.mem_write(msg,b'\0'*32)
        self.u.mem_write(msg,packet)
        self.u.mem_write(msg+9,bytes((self.word(master+0x128)&255,self.word(master+0x13c)&255)))
        self.u.mem_write(msg+16,bytes((2,0)))
        self.u.mem_write(msg+18,bytes(self.u.mem_read(master+0x12c,4)))
        self.run('original_continuous_RAW_format_request',0x355650,msg,end=0x3557ac)
        self.run('continuous_settings_snapshot',0xb2e140,0,0,0,end=0xb2e168)
        self.run('continuous_capture_cache',0xb0e074,self.word(0x171f4d8),0x172fe50,0,0,end=0xb0e0ba)
        self.run('original_sequence_mode_publication',0xb0d976,0x171f500,end=0xb0d9d2)
        self.run('original_Frame_sequence_mode_copy',0x475890,end=0x47589e,regs=((R.UC_ARM_REG_R4,FRAME),))
        self.run('original_Frame_output_formats_for_continuous',0xb0c536,end=0xb0c57a,
            regs=((R.UC_ARM_REG_R4,FRAME),(R.UC_ARM_REG_R6,0x171f4e0)))
        row=dict(command4014_continuous_mode_input=1,master_mode=self.word(master+0x138),
            published_sequence_mode=self.word(0x1a3ab38),Frame_mode=self.word(FRAME+0x210),
            output_formats=[self.word(FRAME+off)for off in(0x5a88,0x5a90)])
        (self.out/'continuous-mode-source.json').write_text(json.dumps(row,indent=2)+'\n')
        return row
    def frame_summary(self):
        row=dict(Frame=hex(FRAME),header_dimensions=struct.unpack('<6H',self.u.mem_read(FRAME+0x28,12)),
            RAW_buffer_geometry_21C=struct.unpack('<10H',self.u.mem_read(FRAME+0x21c,20)),
            fields={hex(off):hex(self.word(FRAME+off))for off in(0x694,0x938,0x1698,0xbb4,0x5a48,0x5a88,0x5a90,0x5adc,0x66e8)})
        (self.out/'current.Frame.bin').write_bytes(self.u.mem_read(FRAME,0x67b8))
        (self.out/'frame-summary.json').write_text(json.dumps(row,indent=2)+'\n')
        return row
    def bind_native_memory_translation(self):
        original=Path('P:/a7c2-fl23/firmware/a7c2-2.01/components/cpapp-b.bin').read_bytes()
        saved_boot=bytes(self.u.mem_read(0x108000,0x1000))
        saved_FPU_access=self.u.cpr_read(15,0,1,0,2,0,False)
        saved_FPEXC=self.u.reg_read(R.UC_ARM_REG_FPEXC)
        self.u.mem_write(0x108000,original[:0x1000]);self.map(0x3e42000,4096)
        try:
            for start,end in((0x108398,0x108974),(0x1083a4,0x108768),
                              (0x108768,0x1084bc),(0x1084bc,0x108520),
                              (0x108520,0x108728)):
                self.u.reg_write(R.UC_ARM_REG_SP,0x109f20)
                self.u.reg_write(R.UC_ARM_REG_CPSR,0x13)
                self.resume('original_boot_mapping_'+hex(start),at=start,
                            end=end,budget=4000000)
            self.run('original_runtime_MMU_constructor',0x619f54,0x1a93d44,
                     thumb=False,budget=4000000)
        finally:
            self.u.mem_write(0x108000,saved_boot)
            self.u.cpr_write(15,0,1,0,2,0,False,saved_FPU_access)
            self.u.reg_write(R.UC_ARM_REG_FPEXC,saved_FPEXC)
    def save_replay(self,directory):
        import pickle
        directory.mkdir(exist_ok=False);rows=[]
        for index,(lo,hi,permissions)in enumerate(self.u.mem_regions()):
            name=f'region-{index:03d}.bin'
            (directory/name).write_bytes(self.u.mem_read(lo,hi-lo+1))
            rows.append(dict(address=lo,bytes=hi-lo+1,permissions=permissions,file=name))
        (directory/'regions.json').write_text(json.dumps(rows,indent=2)+'\n')
        state={k:v for k,v in self.__dict__.items()if k not in('u','checkpoints')}
        # Older CPU-only checkpoints lack paired stack snapshots. Preserve
        # the current machine; never resume an older overwritten call stack.
        with (directory/'replay.private.pickle').open('wb')as f:
            pickle.dump(dict(attributes=state,current_context=self.u.context_save()),f)
    @classmethod
    def restore_replay(cls,directory,*,finalize_forwarders=False):
        import pickle
        with (directory/'replay.private.pickle').open('rb')as f:state=pickle.load(f)
        result=cls.__new__(cls)
        Original.__init__(result,'a7c2-2.01',directory)
        result.__dict__.update(state['attributes']);result.checkpoints={}
        if finalize_forwarders:result.bind_finalized_forwarders()
        result.u.context_restore(state['current_context'])
        result.u.hook_add(UC_HOOK_CODE,result.actor)
        result.u.hook_add(UC_HOOK_MEM_INVALID,result.invalid)
        return result

if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--output',type=Path,required=True);a=parser.parse_args()
    r=Replay(a.output)
    print(json.dumps(r.prepare_formats(),indent=2))
    print(json.dumps(r.prepare_parameters(),indent=2))
