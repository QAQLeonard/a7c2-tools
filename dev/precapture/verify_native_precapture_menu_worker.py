"""Host loader and actual ordered menu worker; CP replies are explicit fixtures."""
import argparse,json,re,subprocess,struct
from pathlib import Path

def linux(path):
    p=path.resolve().as_posix();return '/mnt/'+p[0].lower()+p[2:]

def verify(profile,out,*,flight_recorder=False,bulk_flight=False,passive_profile=None,wire=None,scenario=None):
    out.mkdir(exist_ok=False);root=Path(__file__).parent.resolve()
    def run(args):
        result=subprocess.run(['wsl','-d','Ubuntu-22.04','--',*args],capture_output=True,text=True,encoding='utf-8',errors='replace',timeout=90)
        if result.returncode:raise RuntimeError(result.stdout+result.stderr)
        return result.stdout
    boot=run(['cat','/proc/sys/kernel/random/boot_id']).strip();cases=[]
    native_rx='#define MENU_NATIVE_TIMESHIFT_RECEIVE 1' in profile.read_text()
    passive_header=None
    if bulk_flight:
        if not flight_recorder or passive_profile is None or wire is None:raise ValueError('Unified fixtures require passive profile and compiled CP replies')
        import io
        from elftools.elf.elffile import ELFFile
        from build_native_passive_capture import image_bytes
        mpr=out/'libmpr.so'
        run(['gcc','-O2','-shared','-fPIC',linux(root/'vm/passive_binding_mpr_fixture.c'),'-Wl,-soname,libmpr.so','-o',linux(mpr)])
        me=ELFFile(io.BytesIO(mpr.read_bytes()));sy={s.name:s for s in me.get_section_by_name('.dynsym').iter_symbols()}
        prefix=image_bytes(me,sy['_ZN3mpr14SendIssueEventENS_5EVTIDEm']['st_value'],64)
        passive_header=re.sub(r'static const unsigned char passive_mpr_dispatch\[\]=\{[^}]+\};',
            'static const unsigned char passive_mpr_dispatch[]={'+','.join(map(str,prefix))+'};',passive_profile.read_text())
    selected=(scenario,) if scenario is not None else ((8,9) if bulk_flight else range(8 if flight_recorder else 5))
    for scenario in selected:
        case=out/str(scenario);case.mkdir();worker=case/'worker.so';query=case/'query.so';host=case/'host'
        header=re.sub(r'#define MENU_EXPECT_BOOT .*','#define MENU_EXPECT_BOOT '+json.dumps(boot),profile.read_text())
        if flight_recorder:
            header+='\n#undef MENU_FLIGHT_RECORDER\n#define MENU_FLIGHT_RECORDER 1\n#undef MENU_FLIGHT_LOG_PATH\n#define MENU_FLIGHT_LOG_PATH '+json.dumps(linux(case/'flight.bin'))+'\n'
        if bulk_flight:
            header+='\n#undef MENU_FLIGHT_BULK\n#define MENU_FLIGHT_BULK 1\n#undef MENU_PASSIVE_EMBEDDED\n#define MENU_PASSIVE_EMBEDDED 1\n'
            nonce=int(re.search(r'#define MENU_WORKER_NONCE (\d+)',header)[1])
            embedded=re.sub(r'#define PASSIVE_NONCE .*','#define PASSIVE_NONCE '+str(nonce)+'ull',passive_header)
            embedded+='\n#ifndef PASSIVE_EMBEDDED\n#define PASSIVE_EMBEDDED 1\n#endif\n'
            (case/'passive_capture_profile.h').write_text(embedded)
            fixtures=''
            for name,leaf in [('empty','empty-reply.private.bin'),('Frame','Frame-reply.private.bin')]:
                data=(wire/leaf).read_bytes();values=struct.unpack('<'+str(len(data)//4)+'I',data)
                fixtures+='static const unsigned wire_'+name+'[]={'+','.join(str(v)+'u' for v in values)+'};\n'
            (case/'flight_wire_fixture.h').write_text(fixtures)
        else:header+='\n#undef MENU_FLIGHT_BULK\n#define MENU_FLIGHT_BULK 0\n#undef MENU_PASSIVE_EMBEDDED\n#define MENU_PASSIVE_EMBEDDED 0\n'
        (case/'precapture_menu_worker_profile.h').write_text(header)
        if native_rx:(case/'ap_timeshift_receive_profile.h').write_text((profile.parent/'ap_timeshift_receive_profile.h').read_text())
        (case/'passive_query_profile.h').write_text('#define PASSIVE_QUERY_AUX_PATH '+json.dumps(linux(worker))+'\n#define CAMERA_SNAPSHOT_BYTES 256\n#define CAMERA_SNAPSHOT_SYMBOL "camera_feature_snapshot_v1"\n')
        flags=['gcc','-O2','-fPIC','-I',linux(case),'-I',linux(root)]
        sources=['native_precapture_menu_worker.c','native_menu_callback.c','menu_event_queue.c']
        if native_rx:sources+=['native_ap_timeshift_receive.c','ap_timeshift_forward.c']
        if bulk_flight:sources+=['native_passive_capture_binding.c','native_capture_ingress.c','native_trace.c','writer_receipt.c']
        run(flags+['-shared','-fvisibility=hidden','-DPRECAPTURE_ASYNC_ONLY=1','-Wl,-z,nodelete',
            *[linux(root/name) for name in sources],'-pthread','-ldl','-o',linux(worker)])
        run(flags+['-shared','-fvisibility=hidden',linux(root/'native_passive_capture_query.c'),'-ldl','-o',linux(query)])
        run(flags+['-rdynamic',linux(root/'vm/precapture_menu_worker_host_fixture.c'),'-pthread','-ldl','-o',linux(host)])
        command=[linux(host),linux(worker),linux(query),str(scenario)]
        if bulk_flight:command=['env','LD_LIBRARY_PATH='+linux(out),*command]
        cases.append(run(command).strip())
        if bulk_flight:
            from support.flight_receipt import decode_flight
            raw=(case/'flight.bin').read_bytes();decoded=decode_flight(raw,nonce=nonce,boot=boot)
            assert decoded['poll_returns_recorded'] and raw[:8]==b'PCLOG003'
            ap=[row['AP_capture'] for row in decoded['records'] if 'AP_capture' in row]
            assert any(row['records_forwarded']==1 and row['finished_forwarded']==1 and row['records'][0]['all_file_keys_acknowledged'] for row in ap)
            assert any(row['area_identities'] and row['area_identities'][0]['area_keys'][0][1]==0x4321 for row in ap)
            if scenario==9:
                last_intent=max(i for i,row in enumerate(decoded['records']) if row['kind']==4)
                assert any('AP_capture' in row and row['AP_capture']['finished_forwarded']==1 for row in decoded['records'][last_intent+1:])
                assert not any(row['kind']==8 for row in decoded['records'][last_intent+1:])
            else:
                assert len(decoded['CP_events'])>0 and any('Frame_ledger' in row.get('bulk_snapshot',{}) for row in decoded['records'])
            (case/'flight-decoded.private.json').write_text(json.dumps(decoded,indent=2))
            if native_rx:
                received=[r['AP_timeshift_receiver'] for r in decoded['records'] if 'AP_timeshift_receiver' in r]
                assert any(x['installed']==1 and all(v>=1 for v in x['notification_counts'].values()) for x in received)
            continue
        if flight_recorder and scenario!=4:
            raw=(case/'flight.bin').read_bytes()
            assert raw[:8]==b'PCLOG002' and (len(raw)-72)%80==0
            rows=[struct.unpack_from('<IIQ16I',raw,at) for at in range(72,len(raw),80)]
            assert all(row[1]==80 for row in rows)
            if scenario==5:assert rows[-1][0]==4
            elif scenario!=2:
                events=[row[3] for row in rows if row[0]==3]
                assert events==[1,2,3],events
                intents={row[4] for row in rows if row[0]==4}
                returns={row[4] for row in rows if row[0]==7}
                assert intents==returns
            if scenario==6:
                from support.flight_receipt import decode_flight
                decoded=decode_flight(raw,nonce=struct.unpack_from('<Q',raw,16)[0],boot=boot)
                first=next(i for i,row in enumerate(decoded['records']) if row.get('first_Frame_sample',{}).get('frame'))
                first_event=next(i for i,row in enumerate(decoded['records']) if row['kind']==3)
                assert first<first_event
                assert decoded['records'][first]['first_Frame_sample']==dict(frame=0x12340000,counter=91,route=9|(7<<8),marker=2,**{'class':4},kind=0,error=0)
            if scenario==7:
                from support.flight_receipt import decode_flight
                decoded=decode_flight(raw,nonce=struct.unpack_from('<Q',raw,16)[0],boot=boot)
                first=next(i for i,row in enumerate(decoded['records']) if row.get('capture_Frame_sample',{}).get('frame'))
                first_event=next(i for i,row in enumerate(decoded['records']) if row['kind']==3)
                assert first<first_event
                sample=decoded['records'][first]
                assert sample['capacity']==80 and sample['observed_native_classes']==[3,4]
                assert sample['capture_Frame_sample']==dict(frame=0x12350000,marker=2,**{'class':4},kind=0,error=0,input_54=3,input_98=0x12345678)
            (case/'flight-decoded.private.json').write_text(json.dumps(rows,indent=2))
    report=dict(camera_IO=False,real_host_loader_threads_permissions=True,CP_wire_is_explicit_fixture=True,cases=cases,
        physical_precapture_or_card_write=False,flight_recorder=flight_recorder,
        abrupt_process_exit_is_not_physical_power_loss=True,unified_bulk_and_AP_capture=bulk_flight,
        native_timeshift_import_hook=native_rx)
    (out/'report.private.json').write_text(json.dumps(report,indent=2));return report

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--profile',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    p.add_argument('--flight-recorder',action='store_true')
    p.add_argument('--bulk-flight',action='store_true');p.add_argument('--passive-profile',type=Path);p.add_argument('--wire',type=Path)
    p.add_argument('--scenario',type=int,choices=range(11))
    a=p.parse_args();print(json.dumps(verify(a.profile,a.output,flight_recorder=a.flight_recorder,bulk_flight=a.bulk_flight,passive_profile=a.passive_profile,wire=a.wire,scenario=a.scenario),indent=2))
