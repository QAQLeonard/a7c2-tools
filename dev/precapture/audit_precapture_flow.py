"""Inventory the complete pre-capture route against real sources/build symbols.

This is an integration review, not an execution test or a camera qualification.
In particular, recording a file completion does not invent a pixel-release ACK.
"""
import argparse
import ast
import io
import json
import re
import subprocess
from pathlib import Path

from elftools.elf.elffile import ELFFile


STAGES = (
    ('menu_admission', 'Menu restriction production', 'audit_native_menu_cache.py', 'audit',
     'Upstream exclusion relations/conditions remain unqualified.'),
    ('menu_snapshot', 'Setting snapshot and ordered event', 'native_menu_callback.c', 'precapture_native_menu_callback', ''),
    ('control_apply', 'Configure, enable and OFF control', 'native_precapture_menu_worker.c', 'shooting',
     'RPC7/F000 qualifies a control transaction, not a saved image or final pixel return.'),
    ('s1', 'S1/AF state and deferred replay', 'cp_precapture_feature.c', 'cp_precapture_button',
     'Original RTOS scheduling is an explicit boundary in existing execution tests.'),
    ('arbitration', 'Native request arbitration', 'cp_precapture_feature.c', 'cp_precapture_select_native', ''),
    ('parameters', 'Parameter-owned enable and type decisions', 'cp_native_parameter_bridge.c', 'pc_native_frame_parameter', ''),
    ('virtual_cmos', 'Virtual CMOS pixel production', '@upstream/runtime/analysis/device-models/cmos-source.c', 'cmos_source_fill',
     'Host test-pattern lease; not a native Sony RAW format, sensor IRQ or CP Frame binding.'),
    ('construct', 'First Frame and parent auxiliary inheritance', 'cp_native_timeshift_selection.c', 'pc_native_timeshift_construct', ''),
    ('sequence', 'First/next/special native sequence', 'cp_native_timeshift_selection.c', 'pc_native_timeshift_select',
     'DSP and physical frame production are not covered by descriptor/invoke tests.'),
    ('queue', 'Rolling retention in the native owner task', 'cp_retention_callback.c', 'precapture_runtime_retention',
     'Queue/descriptor execution is distinct from a live retained pixel lease.'),
    ('s2', 'S2 recording callback and MainCap', 'cp_native_timeshift_recording.c', 'precapture_native_record_request_start', ''),
    ('precap_notice', 'PreCap start/end notices', 'cp_native_timeshift_sequence.c', 'precapture_native_pre_cap_stage', ''),
    ('ap_receive', 'Native AP notification receive', 'native_ap_timeshift_receive.c', 'precapture_ap_timeshift_install',
     'Actual native dispatch/PLT is tested offline; current hook is not physically loaded.'),
    ('file_submit', 'Original RecordStill and RAW identity', 'native_capture_ingress.c', 'pc_capture_ingress_record',
     'Normal RAW evidence does not establish retained pre-trigger RAW identity.'),
    ('file_finish', 'Original MPR WriteFinished', 'native_capture_ingress.c', 'pc_capture_ingress_finished',
     'Finished is a file event, not a final CP pixel-reference event.'),
    ('resource_reply', 'Native resource acknowledgement observation', 'cp_precapture_feature.c', 'flight_resource_release',
     'Observed resource replies are not by themselves proof of a retained RAW final-reference return.'),
    ('legacy_observation', 'Legacy observation join, not a native feature step', 'native_trace.c', 'pc_trace_lifetime',
     'Legacy observer only. No donor counterpart or requirement to reconnect it has been established.'),
    ('mode_end', 'Count/PreCap end after native cleanup', 'cp_native_timeshift_mode_end.c', 'pc_native_mode_end_notifications',
     '1007 is count metadata, not SD completion.'),
    ('off_rearm', 'Cancel, OFF and subsequent pre-capture', 'cp_backend.c', 'precapture_backend_event',
     'Control readiness, native END, file completion and final pixel return must remain distinct.'),
)


def symbols(path):
    elf = ELFFile(io.BytesIO(path.read_bytes()))
    return {s.name for section in elf.iter_sections()
            if section['sh_type'] in ('SHT_SYMTAB', 'SHT_DYNSYM')
            for s in section.iter_symbols() if s['st_shndx'] != 'SHN_UNDEF'}


def audit(repo, upstream, cp_elf, ap_elf, output):
    source_root = repo / 'dev/precapture'
    cp_names, ap_names = symbols(cp_elf), symbols(ap_elf)
    stages = []
    for stage, title, name, function, gap in STAGES:
        source = upstream / name[len('@upstream/'):] if name.startswith('@upstream/') else source_root / name
        text = source.read_text(encoding='utf-8')
        declaration = re.search(r'(?m)^.*\b' + re.escape(function) + r'\([^;{}]*\)\s*(?:\{|:)', text)
        if not declaration:
            raise ValueError('Missing actual source entry: ' + name + ':' + function)
        stages.append(dict(stage=stage, title=title, source=str(source),
                           line=text.count('\n', 0, declaration.start()) + 1,
                           function=function, CP_ELF_symbol=function in cp_names,
                           AP_ELF_symbol=function in ap_names, open_boundary=gap,
                           role='legacy_observation' if stage == 'legacy_observation' else
                                'test_infrastructure' if stage == 'virtual_cmos' else 'native_path_review'))
    upstream_commit = subprocess.check_output(['git', '-C', str(upstream), 'rev-parse', 'HEAD'], text=True).strip()
    required_cp = ('pc_native_timeshift_select', 'precapture_native_first_single_sequence',
                   'precapture_native_special_sequence')
    required_ap = ('precapture_ap_timeshift_install', 'pc_capture_ingress_record', 'pc_trace_pump')
    assert all(n in cp_names for n in required_cp)
    assert all(n in ap_names for n in required_ap)
    joins = {n: n in ap_names for n in ('pc_trace_lifetime', 'pc_trace_acknowledge')}
    # The inspected build enables both native notifications and embedded
    # capture. Read its current builder source lists rather than inferring
    # reachability from standalone ELF symbols (which may be inlined).
    tree = ast.parse((source_root / 'build_native_precapture_menu_worker.py').read_text())
    source_files = []
    for node in ast.walk(tree):
        value = None
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == 'sources' for t in node.targets):
            value = node.value
        elif isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name) and node.target.id == 'sources':
            value = node.value
        if isinstance(value, ast.List):
            source_files.extend(n.value for n in value.elts if isinstance(n, ast.Constant) and isinstance(n.value, str))
    join_calls = {}
    for function in joins:
        calls = []
        for name in dict.fromkeys(source_files):
            text = (source_root / name).read_text(encoding='utf-8')
            definitions = list(re.finditer(r'(?m)^\s*(?:static\s+)?(?:int|void|u32)\s+' + function + r'\([^;{}]*\)\s*\{', text))
            for hit in re.finditer(r'\b' + function + r'\s*\(', text):
                if not any(m.start() <= hit.start() < m.end() for m in definitions):
                    calls.append(dict(source=name, line=text.count('\n', 0, hit.start()) + 1))
        join_calls[function] = calls
    result = dict(camera_IO=False, analysis='source and inspected-build inventory, not a runtime callgraph proof',
                  upstream_url='https://github.com/chocotan/a7c2-qemu', upstream_commit=upstream_commit,
                  CP_ELF=str(cp_elf), AP_ELF=str(ap_elf), stages=stages,
                  legacy_final_reference_join_symbols=joins,
                  legacy_observer_join_required_for_native_alignment=False,
                  observer_absence_proves_missing_native_release=False,
                  standalone_symbol_absence_is_not_reachability_proof=True,
                  current_merged_AP_source_files=source_files,
                  legacy_join_invocation_sites_in_current_merged_AP_sources=join_calls,
                  current_menu_control_completion_is_not_file_or_pixel_completion=True,
                  upstream_functional_pixel_source='runtime/analysis/device-models/cmos-source.c',
                  upstream_functional_CP_is_not_original_CP_RTOS=True,
                  additional_open_branches=['PUSH_MR_STATUS/reason2 scope'],
                  donor_kind10_source='flicker-scan run -> CP3033/event20 -> command3049 -> state88',
                  kind10_precapture_requirement_proven=False,
                  kind10_source_audits=['audit_native_end_preclean.py', 'audit_native_scan_request.py'],
                  original_sensor_lease_to_RAW_to_file_continuous_test=False,
                  system_VM_executed=False, physical_precapture_complete=False)
    output.mkdir(exist_ok=False)
    (output / 'flow.private.json').write_text(json.dumps(result, indent=2), encoding='utf-8')
    lines = ['# Pre-capture source/build route review', '',
             'This inventory is not a successful runtime or device capture.',
             'Legacy observation tools and test infrastructure are not Sony feature requirements.', '',
             'ELF columns show standalone symbols only. Inlining can remove a symbol without removing its logic.', '',
             '| Stage | Actual entry | CP standalone symbol | AP standalone symbol | Open boundary |',
             '| --- | --- | --- | --- | --- |']
    for row in stages:
        lines.append('| ' + ' | '.join((row['title'], row['source'] + ':' + str(row['line']),
                                        str(row['CP_ELF_symbol']), str(row['AP_ELF_symbol']),
                                        row['open_boundary'] or 'See original execution reports; no new runtime claim.')) + ' |')
    lines.extend(['', 'Pixel source, original CP execution and original MPR/Fsys card completion remain separate boundaries.',
                  'Legacy final-reference join symbols in this AP build: ' + json.dumps(joins), ''])
    lines.append('Legacy join invocation sites in current merged AP sources: ' + json.dumps(join_calls))
    lines.append('These observer facts do not require reconnecting the old join or prove a missing native release. Align native behavior against alpha1 II/C2 original code instead.')
    (output / 'FLOW.md').write_text('\n'.join(lines), encoding='utf-8')
    print(json.dumps({k: v for k, v in result.items() if k != 'stages'}, indent=2))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('repo', 'upstream', 'cp-elf', 'ap-elf', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    audit(args.repo, args.upstream, args.cp_elf, args.ap_elf, args.output)
