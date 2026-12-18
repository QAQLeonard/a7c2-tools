"""Fixed native presets, preserving unselected slots and existing image IDs."""
from functools import lru_cache
import json
from pathlib import Path
import struct

@lru_cache(maxsize=1)
def asset():
    data=json.loads((Path(__file__).resolve().parents[1]/'assets/fixed-looks-v1.json').read_text(encoding='ascii'))
    if data['schema']!='a7c2-fixed-looks/1' or len(data['templates'])!=64:
        raise ValueError('Unknown fixed-look recipe')
    return data

def windows(mask,*,enabled=True):
    if type(mask) is not int or mask not in range(64):raise ValueError('Expected six-slot bitmap')
    data=asset()
    result={int(k):bytes.fromhex(v) for k,v in (data['templates'][mask] if enabled else data['before']).items()}
    for slot,row in enumerate(data['menu_image_fields']):
        result[row['offset']]=(struct.pack('<II',row['normal'],row['selected']) if mask>>slot&1 else bytes.fromhex(row['before']))
    return result

def transport(ap,*,model=None):
    """The fixed converter owns76 bytes; its following label hook is separate."""
    from . import extraap
    if model is None and ap[0x35287f0:0x35287f4]!=bytes.fromhex('1f400071'):
        model=extraap.inspect(ap)
    value=extraap.window(ap,0x35287f0,76,model).hex();data=asset()
    old=data.get('legacy_transport_templates',())
    for mask,raw in enumerate(data.get('fixed_converter_templates',())):
        if value==raw[:152]:return dict(kind='fixed',mask=mask)
    for mask,raw in enumerate(old):
        if ap[0x35287f0:0x3528874].hex()==raw:return dict(kind='legacy',mask=mask)
    return dict(kind='other',mask=None)

def inspect(ap):
    """Reject mixed/partial generations rather than silently treating as stock."""
    from . import extraap
    model=extraap.inspect(ap)
    equal=lambda at,raw:extraap.window(ap,at,len(raw),model)==raw
    data=asset();before={int(k):bytes.fromhex(v) for k,v in data['before'].items()}
    for key,value in data['read_only'].items():
        at=int(key);expected=bytes.fromhex(value)
        if ap[at:at+len(expected)]!=expected:raise ValueError('Fixed-look native resource table conflicts')
    marker=0x21ab9e8;current=ap[marker:marker+len(before[marker])]
    candidates=[(False,0)] if current==before[marker] else [(True,m) for m in range(64)
        if current==bytes.fromhex(data['templates'][m][str(marker)])]
    for enabled,mask in candidates:
        expected=windows(mask,enabled=enabled)
        status_offsets=set(data.get('status_icon_offsets',()))
        status_current=all(equal(at,expected[at]) for at in status_offsets)
        status_original=all(equal(at,before[at]) for at in status_offsets)
        # Earlier helpers queried Auto Creative Look (0x5E4). Admit that exact
        # installed instruction so patch() can replace it with Current Look.
        previous_status=dict(expected)
        if 0x23e3210 in status_offsets:
            raw=bytearray(expected[0x23e3210])
            raw[4:8]=bytes.fromhex('80bc8052')
            previous_status[0x23e3210]=bytes(raw)
        status_previous=enabled and all(equal(at,previous_status[at]) for at in status_offsets)
        if (all(equal(at,raw) for at,raw in expected.items() if at not in status_offsets)
                and (status_current or status_original or status_previous)):
            route=transport(ap,model=model)
            if enabled and route['kind']=='fixed' and route['mask']!=mask:
                raise ValueError('Fixed-look snapshot converter and menu masks differ')
            count=model['count'] if model else 6
            full_mask=mask|(model['extra_mask'] if model else 0)
            return dict(mask=mask,slots=[i+1 for i in range(count) if full_mask>>i&1],
                enabled=enabled,
                base_picker_locked=bool(mask),parameters_editable=True,
                snapshot_base_normalized=enabled and route['kind']=='fixed' and route['mask']==mask,
                live_status_slot_icons=enabled and bool(status_offsets) and status_current,
                custom_slots=count,
                extra_mask=model['extra_mask'] if model else 0,
                code_extent_growth=0,registered_image_ids_added=0)
    raise ValueError('Fixed-look native bytes conflict or contain mixed generations')

def patch(ap,mask):
    from . import extraap
    model=extraap.inspect(ap)
    if model and type(mask)is int and 0<=mask<(1<<model['count']):mask&=63
    before=inspect(ap);route=transport(ap);target=bytearray(ap)
    for at,raw in windows(mask).items():target[at:at+len(raw)]=raw
    # A UI-only research patch on stock must not install a color transport.
    # Real composition has already prepared a matching selected-slot converter.
    if route['kind'] in ('fixed','legacy') and route['mask']==mask:
        target[0x35287f0:0x352883c]=bytes.fromhex(asset()['fixed_converter_templates'][mask])[:76]
    if model:
        for at in model['words']:target[at:at+4]=ap[at:at+4]
    target=bytes(target)
    if len(target)!=len(ap) or inspect(target)['mask']!=mask:
        raise ValueError('Fixed-look target readback differs')
    return target

def restore(ap):
    from . import extraap
    if extraap.inspect(ap):return patch(ap,0)
    state=inspect(ap);target=bytearray(ap)
    for at,raw in windows(0,enabled=False).items():target[at:at+len(raw)]=raw
    if state['snapshot_base_normalized']:
        target[0x35287f0:0x3528840]=bytes.fromhex(asset()['legacy_transport_templates'][state['mask']][:160])
    result=bytes(target)
    if inspect(result)['enabled']:raise ValueError('Fixed-look restoration differs')
    return result

def active(ap):return bool(inspect(ap)['mask'])

def present(ap):
    # Two independent entry markers ensure a partially installed generation is
    # validated and rejected, rather than being misclassified as an old runtime.
    return (ap[0x1b5cd14:0x1b5cd18]==bytes.fromhex('f37bbea9') or
            ap[0x21ab9e8:0x21ab9ec]==bytes.fromhex('f37bbea9'))
