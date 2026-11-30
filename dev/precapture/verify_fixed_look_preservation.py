"""Existing fixed-bank writer must preserve resident code/root/state seeds."""
import argparse,json,sys
from pathlib import Path


def check(bundle,look_source,out):
    out.mkdir(exist_ok=False);sys.path.insert(0,str(look_source/'src/looks'))
    from looktool import fixedbank
    from looktool.fixedregion import SOURCE_DATA_START
    cp=(bundle/'cp-fixed-precapture.bin').read_bytes()
    original=fixedbank.extract_cp(cp);parsed=fixedbank.parse(original)
    end=SOURCE_DATA_START+len(original);rows=[]
    for slot,(grid,record,kind)in enumerate(parsed['entries'],1):
        grid=bytes([grid[0]^1])+grid[1:]
        image=fixedbank.replace(original,{slot:(grid,record,kind)})
        modified=fixedbank.replace_cp(cp,image)
        assert modified[:SOURCE_DATA_START]==cp[:SOURCE_DATA_START]
        assert modified[end:]==cp[end:]
        selected=fixedbank.parse(fixedbank.extract_cp(modified))['entries']
        for index,entry in enumerate(selected):
            assert entry==((grid,record,kind)if index==slot-1 else parsed['entries'][index])
        rows.append(dict(slot=slot,only_selected_grid_changed=True,
            code_root_other_slots_and_state_seed_bytes_preserved=True))
    result=dict(camera_IO=False,installed=False,existing_writer_source=str(look_source/'src/looks/looktool/fixedbank.py'),
        actual_replace_CP_and_slot_writer_executed=True,source_image_bytes=len(original),cases=rows,
        firmware_source_write_only=True,no_live_RAM_refresh_or_capture_claimed=True)
    (out/'report.json').write_text(json.dumps(result,indent=2)+'\n');return result


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in('bundle','look-source','output'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();print(json.dumps(check(a.bundle,a.look_source,a.output),indent=2))
