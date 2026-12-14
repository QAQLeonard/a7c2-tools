"""Build generic original bytes for project-owned regions, never body backups."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'src'), str(ROOT / 'src/looks'), str(ROOT / 'src/shutter_sound')]
from desktopapp.worker import setup_runtime
setup_runtime()
from looktool import checkpointworker, device_layout, histlevel, photoio, photofull, photobuild, six, thirdpartylens, uploadpending,voicelock,whitebalance
from looktool.devicesession import modules


def merged(spans):
    result = []
    for start, size in sorted(spans):
        end = start + size
        if result and start <= result[-1][1]:
            result[-1][1] = max(end, result[-1][1])
        else:
            result.append([start, end])
    return [(start, end - start) for start, end in result]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--components', type=Path, required=True)
    parser.add_argument('--legacy-fixtures', type=Path)
    parser.add_argument('--preserve-existing', action='store_true',
                        help='Keep existing declared regions from --output when legacy fixtures are unavailable')
    parser.add_argument('--output', type=Path, default=ROOT / 'src/looks/assets/factory-layout-2.01.json')
    args = parser.parse_args()
    programs = {name: (args.components / name).read_bytes() for name in ('appFw.so', 'cpapp-b.bin')}
    regions = {name: [] for name in programs}
    if args.preserve_existing and args.output.is_file():
        existing = json.loads(args.output.read_text(encoding='utf-8'))
        for name in programs:
            for row in existing.get('programs', {}).get(name, {}).get('regions', ()):
                regions[name].append((row['offset'], row['bytes']))
    patches = json.loads((ROOT / 'src/camera_runtime/assets/patches.json').read_text(encoding='utf-8'))
    for name, spec in zip(programs, patches):
        regions[name].extend((int(w['file_offset'], 16), len(bytes.fromhex(w['before_hex']))) for w in spec['writes'])
    runtime = device_layout.runtime()
    for spec in runtime['ap_sources']:
        regions['appFw.so'].extend((w['offset'], len(bytes.fromhex(w['hex']))) for w in spec['restore'])
    regions['appFw.so'].extend((0x59896f0 + slot * 0xb8, 4) for slot in range(6))
    for at,old,new in voicelock.WINDOWS+voicelock.WB_PRESET_WINDOWS:
        if programs['appFw.so'][at:at+len(old)]!=old:raise ValueError('Original voice disable region differs')
        regions['appFw.so'].append((at,len(old)))
    if histlevel.active(programs['appFw.so']):raise ValueError('Original DISP histogram region differs')
    regions['appFw.so'].extend((at,len(old)) for at,old,_ in histlevel.WINDOWS+histlevel.MENU_WINDOWS)
    for spec in runtime['cp_sources']:
        regions['cpapp-b.bin'].extend((w['offset'], len(bytes.fromhex(w['before']))) for w in spec['windows'])
    regions['cpapp-b.bin'] += [(six.TABLE_FILE, 32 + 6 * six.TABLE_BYTES),
        (photofull.PREFIX_FILE, photofull.PREFIX_END - photofull.PREFIX_FILE),
        (photobuild.TABLE_FILE, 0xb27f0e - photobuild.TABLE_FILE), (photobuild.DATA_FILE, 1216)]
    import candidate
    regions['cpapp-b.bin'].extend((at, len(old)) for at, old, _ in candidate.WINDOWS)
    regions['cpapp-b.bin'].extend((at, len(old)) for at, old, _ in whitebalance.WINDOWS)
    if thirdpartylens.active(programs['cpapp-b.bin']):raise ValueError('Original third-party lens AF-C region differs')
    regions['cpapp-b.bin'].extend((at, len(old)) for at, old, _ in thirdpartylens.WINDOWS)
    regions['cpapp-b.bin'].extend(thirdpartylens.RETIRED_FACTORY_WINDOWS)
    regions['cpapp-b.bin'].extend((w['offset'], len(bytes.fromhex(w['before']))) for w in photoio.template()['hooks'])
    regions['cpapp-b.bin'].extend((w['offset'], len(bytes.fromhex(w['before']))) for w in photofull.template()['hooks'])
    for at, raw in uploadpending.factory_windows():
        if programs['cpapp-b.bin'][at:at + len(raw)] != raw:
            raise ValueError('Original Sony preview region differs at ' + hex(at))
        regions['cpapp-b.bin'].append((at, len(raw)))
    # Derive every reader/path/call/share edit from the actual sound implementation.
    import targeted_sound
    regions['appFw.so'].extend((at, len(old)) for at, old, new in targeted_sound.windows(programs['appFw.so']))
    sys.path.insert(0,str(ROOT/'src/vertical'))
    from verticaltool import portraitlayout
    regions['appFw.so'].extend((portrait+delta,4) for portrait,_,delta,_ in portraitlayout.PAIRS)
    from verticaltool import portraitgauge
    regions['appFw.so'].append((portraitgauge.OFFSET,len(portraitgauge.BEFORE)))
    regions['appFw.so'].append((portraitgauge.VERTICAL_OFFSET,len(portraitgauge.VERTICAL_BEFORE)))
    if args.legacy_fixtures:
        index = json.loads(args.legacy_fixtures.read_text(encoding='utf-8'))
        for key, name in (('three_ap', 'appFw.so'), ('six_ap', 'appFw.so'),
                          ('three_cp', 'cpapp-b.bin'), ('v4_cp', 'cpapp-b.bin')):
            candidate = Path(index[key]).read_bytes()
            regions[name].extend((at, len(old)) for at, old, new in checkpointworker.differences(programs[name], candidate))
    output = {'schema': 'a7c2-factory-layout/1', 'model': 'ILCE-7CM2', 'version': '2.01',
              'source': 'Sony ILCE-7CM2 2.01 official FDAT, model 0x20030014',
              'scope': 'Only supported project program regions and FL23 color-unit subranges; not full firmware or body calibration',
              'programs': {}, 'color_units': {}}
    for name, spans in regions.items():
        rows = []
        for at, size in merged(spans):
            raw = programs[name][at:at + size]
            if len(raw) != size:
                raise ValueError('Reference region outside original file')
            rows.append({'offset': at, 'bytes': size, 'sha256': sha256(raw).hexdigest()})
        output['programs'][name] = {'bytes': len(programs[name]), 'regions': rows}
    from looktool.direct import color_regions
    records = modules()[1].backup_records((args.components / 'CX89700_ALLLANG.bin').read_bytes())
    for key, spans in color_regions().items():
        output['color_units'][str(key)] = [{'offset': at, 'bytes': size,
            'sha256': sha256(records[1][key].data[at:at + size]).hexdigest()} for at, size in spans]
    args.output.write_text(json.dumps(output, indent=2) + '\n', encoding='utf-8')
    print({'file': str(args.output), 'bytes': args.output.stat().st_size,
           'regions': {n: len(v['regions']) for n, v in output['programs'].items()}, 'camera_io': False})


if __name__ == '__main__':
    main()
