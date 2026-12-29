"""Check the initial six-slot plan in memory, stopping before composition."""
import base64
import copy
import struct
from pathlib import Path

import pytest

from desktopapp import firmwarefeatures, lookidentity
from looktool import bundle, device_layout, fixedbank, fixedbankcode, lookfile, photobasis, photoformat, photoio


@pytest.fixture
def bank():
    def curve(scale):
        record=bytearray(576)
        record[0x204:0x210]=bytes((0,0,1,2,3,4,5,4,3,4,4,3))
        values=[x*scale for x in photoformat.gamma_coordinates(record)]
        struct.pack_into('<129I',record,0,*values)
        struct.pack_into('<I',record,0x220,values[-1])
        return bytes(record)
    return photoformat.PhotoBank(curve(1),curve(2),bytes(576),bytes(64))


@pytest.fixture
def capture(monkeypatch,bank):
    """Use the real document validator and neutral basis with synthetic tables."""
    from types import SimpleNamespace
    class PlanCaptured(Exception):
        pass
    monkeypatch.setattr(lookidentity,'resident',lambda _:False)
    monkeypatch.setattr(device_layout,'replace',lambda *a,**kw:(None,None,{'cpapp-b.bin':b'test'}))
    monkeypatch.setattr(photoformat,'extract_bank',lambda *a,**kw:(bank,{}))
    monkeypatch.setattr(fixedbank,'extract_cp',lambda cp:cp)
    original=bundle.documents

    def run(slots,requested,*,staged=(),fixed=True,existing=0,fresh=True,prior_photo=False,custom=True,**flags):
        monkeypatch.setattr(fixedbankcode,'present',lambda cp:bool(existing))
        monkeypatch.setattr(fixedbank,'parse',lambda cp:dict(count=existing))
        monkeypatch.setattr(device_layout,'structural_ap',lambda ap:dict(first_install=fresh))
        monkeypatch.setattr(photoio,'present',lambda cp:prior_photo)
        docs={}
        rows=[]
        for slot in requested:
            name=f'look-{slot}'
            doc=dict(schema=lookfile.SCHEMA,target=lookfile.TARGET,base='ST',name=name,id=f'L{slot}',
                     table_format=lookfile.FORMAT,table_base64=base64.b64encode(bytes([slot])*1215).decode())
            if slot in staged:doc['native_photo']=photobasis.pack(bank,tone=[1,0,0])[1]
            docs[name]=doc
            rows.append(dict(slot=slot,name='title-'+name,path=name))
        args=dict(custom_looks=custom,custom_slots=slots,fixed_looks=fixed,looks=rows,**flags)
        before=copy.deepcopy((docs,args))
        monkeypatch.setattr(lookfile,'read',lambda path:docs[Path(path).name])
        captured={}
        def documents(*a,**kw):
            options,selected=original(*a,**kw)
            captured['explicit']=copy.deepcopy(selected)
            captured['selected']=selected
            return options,selected
        def plan(current,records,options,initial):
            captured['initial']=initial
            assert [r['slot'] for r in options['looks']]==list(requested)
            raise PlanCaptured
        monkeypatch.setattr(bundle,'documents',documents)
        monkeypatch.setattr(bundle,'plan',plan)
        records=[{},{k:SimpleNamespace(data=b'test') for k in (0x02a40001,0x02a4000d)}]
        with pytest.raises(PlanCaptured):
            firmwarefeatures.compose({'appFw.so':b'test','cpapp-b.bin':b'test'},records,args)
        assert (docs,args)==before
        assert captured['selected']==captured['explicit']
        return captured['initial'],captured['selected']
    return run


@pytest.mark.parametrize('slots,requested',[(6,[4]),(12,[7]),(12,[12]),(18,[18]),(18,[18,4,2])])
@pytest.mark.parametrize('fl23,ssh,vertical,sound',[(False,False,False,False),(True,True,True,True)])
def test_sparse_new_fixed_profile_has_six_ready_base_slots(capture,bank,slots,requested,fl23,ssh,vertical,sound):
    initial,selected=capture(slots,requested,staged=requested,fl23=fl23,ssh=ssh,vertical=vertical,sound=sound)
    assert sorted(r['slot'] for r in initial)==list(range(1,7))
    explicit={r['slot']:r for r in selected}
    for row in initial:
        if row['slot'] in explicit:
            assert row==explicit[row['slot']]
        else:
            assert row['name']=='ST'
            assert lookfile.writer_document(row['document'])==bytes(1215)
            assert photoformat.apply_delta(bank,row['document']['native_photo'])==bank


@pytest.mark.parametrize('slots',[6,12,18])
def test_all_grid_inputs_keep_selection_and_only_seed_a_neutral_photo_stage(capture,bank,slots):
    initial,selected=capture(slots,[4,3,5,1,6,2])
    assert len(initial)==6
    stages=[]
    for actual,original in zip(initial,selected):
        assert actual['slot']==original['slot'] and actual['name']==original['name']
        doc=dict(actual['document'])
        stage=doc.pop('native_photo',None)
        assert doc==original['document']
        if stage is not None:stages.append(stage)
    assert len(stages)==1
    assert photobasis.compile_delta(bank,stages[0])==bytes(108)
    assert photoformat.apply_delta(bank,stages[0])==bank


@pytest.mark.parametrize('flags',[
    dict(fixed=False),dict(existing=6),dict(existing=12),dict(fresh=False),dict(prior_photo=True)])
@pytest.mark.parametrize('requested',[[4],[1,2,3,4,5,6]])
def test_existing_or_nonfixed_profile_is_never_filled(capture,flags,requested):
    initial,selected=capture(flags.get('existing',6),requested,fl23=False,**flags)
    assert initial==([] if flags.get('existing',0)>6 else selected)


@pytest.mark.parametrize('incompatibility',['changed','unsupported'])
def test_incompatible_photo_grid_combination_keeps_the_original_rows(capture,monkeypatch,incompatibility):
    original=lookfile.writer_document
    def writer(doc):
        grid=original(doc)
        if doc.get('native_photo') and doc.get('id'):
            if incompatibility=='unsupported':raise ValueError('Unsupported photo stage')
            return bytes(1215)
        return grid
    monkeypatch.setattr(lookfile,'writer_document',writer)
    initial,selected=capture(18,[6,5,4,3,2,1])
    assert initial==selected


def test_no_custom_looks_and_complete_presets_keep_prior_behavior(capture):
    assert capture(6,[],fixed=False,custom=False)==([],[])
    initial,selected=capture(12,[])
    assert not selected and [r['slot'] for r in initial]==list(range(1,7))
    initial,selected=capture(18,[4,3,5,1,6,2],staged=[3])
    assert initial==selected
