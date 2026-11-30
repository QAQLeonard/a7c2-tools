"""Decode persisted diagnostic prefixes without inventing a missing completion."""
import struct,uuid
EVENTS={1:'S1_before_original',2:'S1_after_original',3:'send_intent',4:'send_return',
    5:'private_queue_phase',6:'retention_begin',7:'retention_return',8:'arbitration',
    9:'reference_decision',10:'control_begin',11:'control_completion',12:'native_CAP_receive',13:'native_config_source',
    14:'capture_parameter_sample',15:'native_Frame_route',16:'native_Frame_classification',
    17:'native_RAW_keys_A',18:'native_RAW_keys_B',19:'native_resource_request',20:'native_resource_return',
    21:'native_Frame_drop_before',22:'native_Frame_drop_return',23:'S1_context_sample',24:'native_Frame_stage_enter',25:'native_Frame_stage_return',
    26:'native_parameter_header_binding',27:'native_queue_configuration',28:'native_queue_configuration_begin',
    29:'native_pre_capture_notify_begin',30:'native_pre_capture_notify_return',
    31:'native_main_capture_notify_begin',32:'native_main_capture_notify_return',
    33:'native_cont_count_notify_begin',34:'native_cont_count_notify_return',
    35:'native_auxiliary_constructor',36:'native_auxiliary_store',37:'native_timeshift_sequence_selection'}

def decode_flight(raw,*,nonce,boot):
    if len(raw)<72:raise ValueError('Flight header incomplete')
    magic,abi,size,actual,pid,bootraw=struct.unpack_from('<8sIIQq40s',raw)
    if magic not in (b'PCMENU01',b'PCLOG002',b'PCLOG003') or (abi,size,actual)!=(1,256,nonce) or pid<=0:raise ValueError('Flight header identity differs')
    if bootraw!=boot.encode()+b'\n\0\0\0' or str(uuid.UUID(boot))!=boot:raise ValueError('Flight boot identity differs')
    events=[];records=[]
    last_sequence=0
    def event(words,ns):
        nonlocal last_sequence
        sequence,event_id,a,b,c,d,buttons,count,limit,state=words[:10]
        if sequence!=last_sequence+1 or event_id not in EVENTS:raise ValueError('CP event sequence differs')
        last_sequence=sequence
        row=dict(sequence=sequence,event=EVENTS[event_id],arguments=[a,b,c,d],
            buttons=buttons,queue_count=count,queue_limit=limit,queue_state=state&65535,queue_policy=state>>16,
            AP_observed_monotonic_ns=ns)
        if event_id==35:
            row['auxiliary_constructor']=dict(Frame=a,counter=b,branch_predicate=c,status=d if d<0x80000000 else d-(1<<32))
        elif event_id==36:
            row['auxiliary_store']=dict(Frame=a,calculated=b,stored_or_inherited=c,status=d if d<0x80000000 else d-(1<<32))
        elif event_id==37:
            row['timeshift_sequence']=dict(Frame=a,profile=b,route=c,native_base_descriptor=d,
                route_name=('none','first_single','next_single','first_multi','next_multi','special')[c])
        events.append(row)
    position=72
    while position+16<=len(raw):
        kind,bytes_,ns=struct.unpack_from('<IIQ',raw,position)
        if bytes_<16 or bytes_>4112 or bytes_%4 or kind not in (1,2,3,4,5,6,7,8,9,10):raise ValueError('Flight record layout differs')
        if magic!=b'PCLOG003' and bytes_!=80:raise ValueError('Legacy flight record layout differs')
        if position+bytes_>len(raw):break
        words=list(struct.unpack_from('<'+str((bytes_-16)//4)+'I',raw,position+16))
        if (kind<=7 or kind==10) and len(words)!=16:raise ValueError('Fixed flight record layout differs')
        position+=bytes_
        row=dict(kind=kind,AP_observed_monotonic_ns=ns,words=words);records.append(row)
        if kind==3:
            event(words,ns)
        elif kind==10:
            row['AP_timeshift_receiver']=dict(installed=words[0],notification_counts=dict(zip(
                ('start_pre_capture','end_pre_capture','start_main_capture','end_main_capture'),words[1:5])),
                observed_snapshots_not_atomic=True,counts_are_not_card_or_pixel_reference_completions=True)
        elif kind==8:
            if len(words)<16 or words[0]!=0x41720001 or words[2]!=0x314c4350 or words[3] not in (1,2) or words[7]!=4*len(words):raise ValueError('Bulk native reply differs')
            row['bulk_header']=dict(context=words[1],status=words[4] if words[4]<0x80000000 else words[4]-(1<<32),
                owner=words[5],nonce=words[6],cursor_before=words[8],reserved=words[9],capacity=words[10],
                copied=words[12],cursor_after=words[13],coverage_mask=words[14])
            if not words[4]:
                snapshot_words=words[11];event_start=16+snapshot_words
                event_end=event_start+10*words[12]
                if words[10] not in (256,512) or snapshot_words not in (64,96,368,400) or words[12]>(4096-event_start*4)//40 or words[13]!=words[8]+words[12]:raise ValueError('Bulk flight layout differs')
                if words[3]==1 and len(words)!=event_end:raise ValueError('Bulk legacy extent differs')
                if words[3]==2 and (len(words)!=1024 or words[15]!=4*event_end):raise ValueError('Bulk padded extent differs')
                v=words[16:event_start]
                names=('abi','enabled','requested','generation','cancel_sent','fault','stage','duration_ms','trigger',
                    'queue_count','queue_policy','queue_limit','queue_state','config_source','buttons','capture_started',
                    'parameter_id','parameter_state','parameter_context','parameter_mode','parameter_subtype','parameter_gate',
                    'class_mask','Frame_callbacks','Frame_lock_skipped','Frame_callbacks_attached')
                row['bulk_snapshot']=dict(zip(names,v[:26]))
                fields=('frame','counter','route','marker','class','kind','error','input_54','input_98',
                    'input_1698','input_5c08','input_6078','input_ba8','input_c68_byte','input_c6a_byte')
                row['bulk_snapshot']['first_Frame']=dict(zip(fields,v[26:41]))
                row['bulk_snapshot']['class4_candidate']=dict(zip(fields,v[41:56]))
                row['bulk_snapshot']['not_atomic']=True
                if snapshot_words>=96:
                    row['bulk_snapshot']['RAW_path_metadata_sample']=dict(frame=v[56],counter=v[57],area_keys=v[58:64])
                    resource_names=('entered','returned','request_header','handle','request_echo_subtype','reply_header','reply_handle','reply_words4',
                        'before_kind','before_sequence','before_owners_pins','before_type','before_valid',
                        'after_kind','after_sequence','after_owners_pins','after_type','after_valid')
                    row['bulk_snapshot']['resource_callback']=dict(zip(resource_names,v[64:82]))
                    row['bulk_snapshot']['Frame_drop']=dict(zip(('frame','counter','references_before','raw_return','entered','returned'),v[82:88]))
                    row['bulk_snapshot']['RAW_callbacks']=v[88];row['bulk_snapshot']['END_markers_seen']=v[89]
                    row['bulk_snapshot']['native_binding_mask']=v[91]
                if snapshot_words>=368:
                    row['bulk_snapshot']['Frame_ledger_count']=v[96]
                    row['bulk_snapshot']['Frame_ledger_overflow_observations']=v[97]
                    if v[96]>16 or v[99]!=16:raise ValueError('Frame ledger layout differs')
                    fields=('frame','counter','marker','class','kind','error','handle','pool_kind','pool_sequence','observed_controller_generation',
                        'drop_entered','drop_returned','references_before','raw_drop_return','stage_mask','observed_flags')
                    row['bulk_snapshot']['Frame_ledger']=[dict(zip(fields,v[112+16*i:128+16*i])) for i in range(v[96])]
                    source_fields=('cache_byte_340','factory_F0','factory_F1','factory_6A','queue_head','queue_tail','queue_storage','queue_vtable',
                        'previous_config_source','applied_config_source','configured_duration','configuration_generation')
                    row['bulk_snapshot']['native_inputs']=dict(zip(source_fields,v[100:112]))
                    if v[98]&4:
                        inputs=row['bulk_snapshot']['native_inputs']
                        inputs['previous_queue_policy']=inputs.pop('previous_config_source')
                        inputs['previous_queue_limit']=inputs.pop('applied_config_source')
                        row['bulk_snapshot']['queue_configuration_uses_native_duration']=True
                if snapshot_words==400:
                    fields=('mode_210','input_5764','input_a0d_byte','predicate_bb8_byte','predicate_38','predicate_3c','input_54','input_98')
                    row['bulk_snapshot']['first_Frame']['producer_inputs']=dict(zip(fields,v[368:376]))
                    row['bulk_snapshot']['class4_candidate']['producer_inputs']=dict(zip(fields,v[376:384]))
                    fields=('master_128','master_138','cache_150','cache_160','global_Frame_mode','model_byte_8a','factory_6F','context_14')
                    row['bulk_snapshot']['query_time_producer_inputs']=dict(zip(fields,v[384:392]))
                    fields=('entered','returned','last_enter_Frame','last_enter_counter','last_enter_route','last_return_Frame','last_return_route','last_return_value')
                    row['bulk_snapshot']['Frame_stage_return_coverage']=bool(v[98]&1)
                    row['bulk_snapshot']['first_Frame_Drop_hook_published']=bool(v[98]&2)
                    if v[98]&1:row['bulk_snapshot']['Frame_stage_calls']=dict(zip(fields,v[392:400]))
                row['events_beyond_capacity']=max(0,words[9]-words[10])
                for at in range(event_start,event_end,10):event(words[at:at+10],ns)
        elif kind==9:
            from .passive_receipt import decode_passive
            row['AP_capture']=decode_passive(struct.pack('<'+str(len(words))+'I',*words),nonce=nonce)
            if row['AP_capture']['AP_boot_id']!=boot:raise ValueError('AP capture and flight boot differ')
        elif kind==6:
            names=('phase','error','IPC_calls','CP_owner','CP_nonce','generation','enabled','CP_stage',
                'completed_context','completed_status','queued','dequeued','queue_fault','ready','menu_hook')
            row['state']=dict(zip(names,words[:15]))
            if row['state']['error']>=0x80000000:row['state']['error']-=1<<32
        elif kind==5:
            row['events_reserved']=words[0];row['capacity']=words[1]&65535 if words[2] in (3,4) else words[1]
            row['events_beyond_capacity']=max(0,words[0]-row['capacity'])
            # Older files carried only the three counter words. Their zero
            # padding is not an observed OFF/empty queue sample.
            if words[2] in (3,4):
                row['observed_native_classes']=[i for i in range(16) if (words[1]>>16)&(1<<i)]
                row['capture_Frame_sample']=dict(zip(('frame','marker','class','kind','error','input_54','input_98'),words[3:10]))
                row['capture_Frame_selection']='first native class4 candidate if seen, otherwise first observed Frame'
                row['capture_Frame_sample_is_not_atomic']=True
            elif words[2]==2:
                row['first_Frame_sample']=dict(zip(('frame','counter','route','marker','class','kind','error'),words[3:10]))
                row['first_Frame_sample_is_not_atomic']=True
            elif any(words[3:10]):
                row['control_queue_sample']=dict(stage=words[3],enabled=words[4],requested=words[5],
                    generation=words[6],queue_count=words[7],queue_limit=words[8],
                    queue_state=words[9]&65535,queue_policy=words[9]>>16)
    return dict(boot=boot,AP_pid=pid,records=records,CP_events=events,incomplete_tail_bytes=len(raw)-position,
        poll_returns_recorded=magic in (b'PCLOG002',b'PCLOG003'),
        last_record_kind=records[-1]['kind'] if records else None,
        CP_events_are_observed_snapshots_not_atomic_whole_queue=True,
        CP_event_sequence_is_reservation_order_not_sensor_time=True,
        AP_timestamps_are_not_sensor_timestamps=True,root_cause_confirmed=False)
