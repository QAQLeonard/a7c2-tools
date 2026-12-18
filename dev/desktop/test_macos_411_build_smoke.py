"""Existing4.11 acceptance selects slot18 and preserves its header/pre-capture."""
from copy import deepcopy
from pathlib import Path
import pytest
import macos_firmware_build_smoke as smoke


def test_existing411_exercises_first_and_last_slot_with_distinct_input_looks(tmp_path):
    args=smoke.build_arguments(tmp_path/'411.DAT',tmp_path/'output',look_dir=tmp_path/'looks',expected_slots=18)
    assert args['update_version']=='4.11'and args['precapture']
    assert args['preset_pack']is None
    assert [row['slot']for row in args['looks']]==[1,18]
    assert [Path(row['path']).name for row in args['looks']]==['slot1.a7look','slot2.a7look']
    assert args['automatic_identity']and args['ssh']and args['vertical']


def test_official_legacy_smoke_keeps_the_original_six_default_request(tmp_path):
    args=smoke.build_arguments(tmp_path/'201.DAT',tmp_path/'output')
    assert args['update_version']=='3.11'and not args['precapture']
    assert args['preset_pack']=='default-six-v1'and args['looks']==[]


def test_existing411_does_not_silently_use_a_six_look_preset_pack(tmp_path):
    with pytest.raises(ValueError,match='look-dir'):
        smoke.build_arguments(tmp_path/'411.DAT',tmp_path/'output',expected_slots=18)


@pytest.mark.parametrize('changed',['capacity','selected','icons','precapture','source_header','output_header'])
def test_existing411_rejects_incomplete_results(changed):
    result=dict(filter_slots=[1,18],menu_icon_slots=[1,18],fixed_look_storage={'slots':18},
        features={'precapture':True},source_header_version='4.11',update_header_version='4.11')
    assert smoke.check_look_result(result,18)==[1,18]
    bad=deepcopy(result)
    if changed=='capacity':bad['fixed_look_storage']['slots']=6
    elif changed=='selected':bad['filter_slots']=[1,6]
    elif changed=='icons':bad['menu_icon_slots']=[1]
    elif changed=='precapture':bad['features']['precapture']=False
    elif changed=='source_header':bad['source_header_version']='2.01'
    else:bad['update_header_version']='3.11'
    with pytest.raises(AssertionError):smoke.check_look_result(bad,18)
