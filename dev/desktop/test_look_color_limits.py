"""Desktop color export must reject the same overflows as full_look.h."""
from types import SimpleNamespace
import struct

import pytest
from looktool import photofull, photobuild, photoformat
from test_editrecipe import recipe
from test_photoformat import curve


def compile_color(a,b,cc=0):
    stage=recipe()
    record=curve()
    nodes=photoformat.gamma_coordinates(record)
    stage['gamma_7805_x']=[v*32 for v in (*nodes[:127],nodes[-1])]
    # Isolate authored deltas at the first segment of the first matrix.
    stage['fitted']['matrix_780f_hex']=bytes(276).hex()
    stage['fitted']['cc1_direct_raw'][1]=cc
    bank=SimpleNamespace(matrices=struct.pack('<2h',-a,-b)+bytes(572),
                         chroma=struct.pack('<h',-1 if cc>0 else 1)+bytes(62))
    table=0x1209480-photobuild.BASE
    raw=bytearray(table+11*28)
    raw[:576]=record
    struct.pack_into('<I',raw,table+24,photobuild.BASE)
    return photofull.entry(raw,bank,stage)


@pytest.mark.parametrize('a,b',[(16491,16491),(-16492,-16492),(1,32767),(-2,-32767)])
def test_matrix_overflow_rejected_before_signed_conversion(a,b):
    with pytest.raises(ValueError,match='matrix delta'):
        compile_color(a,b)


@pytest.mark.parametrize('a,b',[(16384,16383),(-16384,-16384),(27,-42)])
def test_matrix_endpoints_and_channel_order(a,b):
    kind,entry=compile_color(a,b)
    assert kind==2
    assert struct.unpack_from('<9h',entry)==(a+b,-a,-b,0,0,0,0,0,0)
    assert not any(entry[18:photofull.MATRIX])


@pytest.mark.parametrize('cc',[-32768,32767])
def test_chroma_overflow_returns_a_validation_error(cc):
    with pytest.raises(ValueError,match='chroma delta'):
        compile_color(0,0,cc)
