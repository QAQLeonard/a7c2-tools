"""Compose the established pre-capture backend as an independently loaded module."""
import argparse,json
from pathlib import Path
from elftools.elf.elffile import ELFFile
from support.build import compile_shared
from support.elf import check_integer_isa
from build_cp_s1_passive_feature import profile as s1_profile
import struct
from support.stock_properties import property_bytes

EXPORTS=('cp_precapture_initialize','cp_precapture_request','cp_precapture_queue',
    'cp_precapture_replay','cp_precapture_button','cp_precapture_reference','cp_precapture_reference_native',
    'cp_precapture_arbitration_native','cp_precapture_release_native',
    'cp_precapture_mr_reply','cp_precapture_mr_clear','cp_precapture_mr_parameter_wait',
    'cp_precapture_mr_parameter_applied','cp_precapture_mr_parameter_latch',
    'cp_precapture_mr_publish','cp_precapture_mr_copy','cp_precapture_mr_images_clear',
    'cp_precapture_retention_prune')
SOURCES=('cp_precapture_feature.c','cp_runtime.c','cp_runtime_entries.c','cp_backend.c',
    'cp_control_state.c','cp_owner_binding.c','cp_task_adapter.c','cp_entry_adapters.c',
    'cp_frame_gate_adapter.c','capture_gate.c','s1_trigger.c','cp_retention_lease.c',
    'cp_retention_callback.c','cp_native_retention_config.c','cp_release_observer.c','cp_precapture_native_bridge.c','cp_precapture_reference_native.S',
    'cp_release_binding.c','cp_arbitration_policy.c','cp_arbitration_runtime.c',
    'cp_precapture_release_native.S','cp_precapture_arbitration_native.S',
    'cp_parameter_bindings.c','cp_native_parameter_sync.c','cp_native_parameter_bridge.c',
    'cp_precapture_parameter_native.S','cp_type_policy.c','cp_native_type_policy.c','cp_queue_configuration_policy.c',
    'cp_native_timeshift_sequence.c','cp_native_timeshift_recording.c','cp_native_timeshift_mode_end.c',
    'cp_native_timeshift_auxiliary.c','cp_timeshift_sequence_policy.c','cp_native_timeshift_selection.c',
    'cp_native_mr_runtime.c','cp_native_mr_wait.c','cp_native_mr_buffers.c',
    'cp_native_mr_parameters.c','cp_native_mr_mode.c','cp_native_mr_gateways.c',
    'cp_retention_pressure.c','cp_native_retention_pressure.c')

def build(zig,cp,out,gateways=None,*,flight_recorder=False,donor_settings=None,fixed_resident=False):
    out.mkdir(exist_ok=False);root=Path(__file__).parent
    donor_settings=donor_settings or Path('P:/a7c2-fl23/firmware/a1ii-4.00/components/CX89900_ALLLANG.bin')
    settings,origin=property_bytes(donor_settings.read_bytes(),0x300af)
    if len(settings)!=256:raise ValueError('Original pressure parameter bank must be256 bytes')
    cap_min,raw_min=settings[0xf0:0xf2]
    (out/'retention_native_profile.h').write_text(
        '#define PC_RETENTION_CAP_MIN '+str(cap_min)+'u\n#define PC_RETENTION_RAW_MIN '+str(raw_min)+'u\n')
    (out/'retention-native-source.json').write_text(json.dumps(dict(settings_source=str(donor_settings),
        property=origin,threshold_offsets=[240,241],cap_min=cap_min,raw_min=raw_min,
        C2_native_bank_untouched=True),indent=2)+'\n')
    s1_profile(cp,out)
    if flight_recorder:
        from build_cp_frame_watch import profile as frame_profile
        frame_profile(cp,out,stage_phase=5)
        primary=(out/'frame_watch_profile.h').read_text()
        arrays,addresses=frame_profile(cp,out,stage_phase=17)
        (out/'raw_watch_profile.h').write_text('#define PC_RAW_STAGE_TABLE '+hex(addresses['STAGE_TABLE'])+'u\n'+
            'static const unsigned raw_stage_table[]={'+','.join(hex(v)+'u' for v in struct.unpack('<40I',arrays['stage_table']))+'};\n')
        (out/'frame_watch_profile.h').write_text(primary)
    raw=cp.read_bytes()
    methods=struct.unpack_from('<15I',raw,0xe77b38-0x108000)
    assert methods[2+5]==0xb2015d and methods[2+7]==0x4b57b1
    (out/'precapture_native_profile.h').write_text('#include "s1_native_profile.h"\n'+
        'static const unsigned controller_methods[]={'+','.join(hex(v)+'u' for v in methods)+'};\n')
    native=Path(__file__).resolve().parents[2]/'src/camera_runtime/native'
    config=raw[0xb11d32-0x108000:0xb11d78-0x108000]
    gateway_names=set()
    if gateways:
        config=bytes.fromhex(next(w for w in json.loads(gateways.read_text())['windows']
            if w['name']=='native_queue_configuration_fallback')['after'])
    with (out/'precapture_native_profile.h').open('a') as stream:
        stream.write('static const unsigned char native_configure_code[]={'+','.join(map(str,config))+'};\n')
    expected=[];payload=bytearray()
    if gateways:
        windows=json.loads(gateways.read_text())['windows']
        gateway_names={w['name']for w in windows}
        if 'native_queue_reconfigure_callback' not in {w['name'] for w in windows}:
            raise ValueError('Duration controller requires its native reconfiguration gateway')
        if 'native_mode_end_late_dispatch' not in {w['name'] for w in windows}:
            raise ValueError('V4 controller requires its native early/late mode-completion gateway')
        if not {'native_owned_module_dispatch_platform','native_timeshift_constructor',
                'native_timeshift_auxiliary_store','native_timeshift_selector'}<={w['name'] for w in windows}:
            raise ValueError('V4 controller requires its owned platform and native sequence gateways')
        for window in windows:
            data=bytes.fromhex(window['after'])
            offset=window['address']-0x108000
            source=raw[offset:offset+len(data)]
            if source not in (bytes.fromhex(window['before']),data):
                raise ValueError('Gateway does not match supplied CP source: '+window['name'])
            expected.extend((window['address'],len(payload),len(data)));payload.extend(data)
    (out/'precapture_gateway_profile.h').write_text('#define PC_GATEWAY_COUNT '+str(len(expected)//3)+'u\n'+
        ('static const unsigned pc_gateway_windows[]={'+','.join(str(v)+'u' for v in expected)+'};\n'+
         'static const unsigned char pc_gateway_bytes[]={'+','.join(map(str,payload))+'};\n' if expected else ''))
    script=out/'feature.ld'
    script.write_text('PHDRS { code PT_LOAD FLAGS(5); meta PT_LOAD FLAGS(4); dynamic PT_DYNAMIC; } '+
        'SECTIONS { . = 0x10000; .text : { *(.text*) } :code .rodata : { *(.rodata*) } :code '+
        '.dynsym : { *(.dynsym) } :meta .gnu.hash : { *(.gnu.hash) } :meta .hash : { *(.hash) } :meta '+
        '.dynstr : { *(.dynstr) } :meta .ARM.exidx : { *(.ARM.exidx*) } :meta .dynamic : { *(.dynamic) } :meta :dynamic }')
    elf=out/'precapture-control.elf'
    sources=SOURCES+(('cp_lifetime_trace.c','cp_resident_lifetime.S',
        'cp_native_display_completion.c','cp_resident_display.S',
        'cp_resident_classification.S','cp_native_s2_release.c',
        'cp_resident_s2_release.S','cp_resident_delegate_copy.S',
        'cp_resident_primary_parameter.S')if fixed_resident else ())
    flags=['-I'+str(out),'-I'+str(native),'-fvisibility=hidden','-DPRECAPTURE_DYNAMIC_RUNTIME=1',
            '-DPRECAPTURE_FLIGHT_RECORDER='+str(int(flight_recorder)),
            *(['-DPRECAPTURE_FIXED_RESIDENT=1']if fixed_resident else []),
            '-ffunction-sections','-fdata-sections','-Wl,--gc-sections','-Wl,-T,'+str(script),
            '-DPRECAPTURE_RELEASE_OBSERVER=1','-DPRECAPTURE_RUNTIME_SOURCE_TAG=0x58389855u',
            '-Wl,-z,max-page-size=4096']
    if fixed_resident and not flight_recorder:
        from build_cp_fixed_sections import compile_fixed
        compile_fixed(zig,elf,[root/name for name in sources],flags)
    else:
        compile_shared(zig,'arm',elf,[root/name for name in sources],optimization='-O2',extra_flags=flags)
    with elf.open('rb') as stream:
        e=ELFFile(stream)
        check_integer_isa(e,'arm',thumb_functions=(
            'cp_resident_delegate_copy_A','cp_resident_delegate_copy_B',
            'cp_resident_primary_parameter') if fixed_resident else ())
        for section in e.iter_sections():
            if section['sh_flags']&2 and section['sh_type'] in ('SHT_REL','SHT_RELA') and section.num_relocations():
                raise ValueError('Runtime relocation in composed controller')
            metadata=section.name=='.dynamic' or section.name=='.relro_padding' and section['sh_type']=='SHT_NOBITS'
            if section['sh_flags']&3==3 and section['sh_size'] and not metadata:
                raise ValueError('Implicit mutable state: '+section.name)
        sections=[s for s in e.iter_sections() if s.name.startswith(('.text','.rodata')) and s['sh_size']]
        begin=min(s['sh_addr'] for s in sections);end=max(s['sh_addr']+s['sh_size'] for s in sections)
        if fixed_resident and not flight_recorder:
            from looktool.fixedregion import SOURCE_CODE_START
            # Gaps are reserved addresses, not new zero-filled writes to the
            # source file. Retain the existing source bytes between sections.
            source=SOURCE_CODE_START+0x400
            code=bytearray(raw[source:source+end-begin])
        else:code=bytearray(end-begin)
        for section in sections:code[section['sh_addr']-begin:section['sh_addr']-begin+section['sh_size']]=section.data()
        symbols={s.name:s['st_value']-begin for s in e.get_section_by_name('.symtab').iter_symbols()}
        export_names=EXPORTS+(('cp_precapture_fixed_initialize','cp_precapture_fixed_ingress',
            'cp_resident_capture_lifetime','cp_resident_saved_lifetime','cp_resident_drop_lifetime',
            'cp_resident_display_acquire','cp_resident_display_complete',
            'cp_resident_display_cleanup_view','cp_resident_display_cleanup_processed',
            'cp_resident_display_cleanup_error','cp_resident_classification_gate',
            'cp_resident_sensor_profile','cp_resident_sensor_gate',
            'cp_resident_s2_release_initialize','cp_resident_s2_release_early',
            'cp_resident_s2_release_late')if fixed_resident else ())
        exports={name:symbols[name] for name in export_names}
        binding=symbols['precapture_feature_state_word']
        assert code[binding:binding+4]==bytes(4) and not binding&3
        assert all(0<=value<len(code) and not value&3 for value in exports.values())
    (out/'precapture-control.code.bin').write_bytes(code)
    state_bytes=32768 if flight_recorder else 4096
    report=dict(camera_IO=False,code_file='precapture-control.code.bin',code_bytes=len(code),state_bytes=state_bytes,
        exports=exports,initialize_export=EXPORTS[0],request_export=EXPORTS[1],ELF_code_origin=begin,
        state_binding=dict(offset=binding,bytes=4,before=0,source='feature-owned independent state allocation'),
        reused_sources=list(sources[1:]),dynamic_relocations=0,implicit_mutable_state_bytes=0,
        requires_native_bridge_installation=True,default_enabled=False,
        fixed_resident=fixed_resident,
        capture_enabled=False,installed=False,changed_byte_publication_admission=bool(gateways),
        completion_source='existing backend matched native phases; local asynchronous receipt',
        flight_recorder=flight_recorder,flight_capacity=512 if flight_recorder else 0,
        flight_bulk=flight_recorder,flight_bulk_reply_bytes=4096 if flight_recorder else 0,
        flight_bulk_ABI=2 if flight_recorder else None,flight_snapshot_words=400 if flight_recorder else 0,
        flight_Frame_ledger_capacity=16 if flight_recorder else 0,
        trace_capacity_is_not_RAW_buffer_capacity=True,
        flight_start='first accepted enable; pre-enable noise ignored' if flight_recorder else None,
        retention_configuration='native duration decision; original C2 debug override; no debug-source writes',
        duration_granularity_ms=1,requires_controller_callback_ABI=0x34504350,
        complete_precapture=False,native_maincap_callbacks=True,native_mode_end_early_late=bool(gateways),
        native_precap_sequence_hook=bool(gateways),native_descriptor_stride=20,
        native_C2_auxiliary_category_count=16,
        native_MR_runtime_linked=True,native_MR_queue_and_reply_exports=True,
        native_MR_parameter_loop_hooked='mr_parameter_cycle' in gateway_names,
        native_MR_latch_hooked='mr_parameter_latch' in gateway_names,
        native_MR_request_reply_hooked='mr_request_reply' in gateway_names,
        native_MR_producer_and_copy_sites_hooked={'mr_first_result','mr_first_complete',
            'mr_second_complete','mr_work_commit','mr_control_commit','mr_work_reader','mr_control_reader'}<=gateway_names,
        native_MR_parameter_application_hooked='mr_parameter_applied' in gateway_names,
        native_MR_mode_clear_hooked='mr_mode_clear' in gateway_names,
        retention_pressure_port_linked=True,
        retention_CapID_producer_hooked='retention_cap_snapshot' in gateway_names,
        retention_first_RAW_accounting_hooked='retention_raw_snapshot' in gateway_names,
        retention_second_RAW_reserve_bound={'retention_raw_extra','retention_dmm_reply',
            'retention_allocate_count','retention_prepared_publish','retention_take_prepared'}<=gateway_names,
        retention_pressure_prune_hooked='retention_prune' in gateway_names,
        retention_pressure_threshold_defaults_bound=True,retention_pressure_thresholds=[cap_min,raw_min],
        retention_preexisting_unobserved_prepared_count_is_unknown=True,
        native_40_byte_descriptors_and_unwind_layout_unchanged=True)
    (out/'feature.private.json').write_text(json.dumps(report,indent=2))
    return report

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--zig',type=Path,required=True);parser.add_argument('--cp',type=Path,required=True);parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--gateways',type=Path)
    parser.add_argument('--flight-recorder',action='store_true')
    parser.add_argument('--donor-settings',type=Path)
    parser.add_argument('--fixed-resident',action='store_true')
    args=parser.parse_args();print(json.dumps(build(args.zig,args.cp,args.output,args.gateways,
        flight_recorder=args.flight_recorder,donor_settings=args.donor_settings,
        fixed_resident=args.fixed_resident),indent=2))
