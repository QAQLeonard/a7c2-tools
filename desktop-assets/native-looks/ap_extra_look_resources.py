"""Append custom-look resources using the native UXC indexes and F0 codec."""
from pathlib import Path
import sys

LABEL_ID=0x0200ab32
NORMAL_ICON=0x02001ea4
SELECTED_ICON=0x02001ea5
COMPACT_SELECTED_ICON=0x02001ea6
COMPACT_NORMAL_ICON=0x02003ec8


def numbered(source,parsed,template,selected,compact,raw,slot=7):
    """Replace only the native slot-number box, located from slots1..6."""
    from collections import Counter
    import struct
    from PIL import Image
    from looktool import iconfile
    from desktopapp import menuicons
    stride=64 if compact else 80
    size=3840 if compact else 5600
    height=30 if compact else 35
    stop=22 if compact else 27
    rows=[]
    for template_slot in range(6):
        index=template+template_slot*(13 if selected else 1)
        record=parsed['records'][index]
        decoded=menuicons.decode(source[record['start']:record['start']+record['size']],size)
        rows.append(struct.unpack('<'+str(size//2)+'H',decoded))
    points=[(x,y)for y in range(height)for x in range(stop)
            if any(row[y*stride+x]!=rows[0][y*stride+x]for row in rows[1:])]
    if not points:raise ValueError('Native slot-number region not found')
    left=min(x for x,y in points);right=max(x for x,y in points)+1
    top=min(y for x,y in points);bottom=max(y for x,y in points)+1
    pixels=[rows[0][y*stride+x]for y in range(top,bottom)for x in range(left,right)]
    background=Counter(pixels).most_common(1)[0][0]
    foreground=min((word for word in pixels if word&15==background&15),
                   key=lambda word:sum((word>>shift)&15 for shift in [12,8,4]))
    text=str(slot);extension=(right-left)*(len(text)-1)
    left-=extension
    mask=Image.frombytes('L',iconfile.SIZE,iconfile.mask(iconfile.from_text(text)))
    mask=mask.crop(mask.getbbox()).resize((right-left,bottom-top),Image.Resampling.LANCZOS)
    result=bytearray(raw)
    if extension:
        # Shift the native left border with the wider number; retain the
        # right artwork and extend its horizontal borders, rather than
        # painting a number-shaped rectangle outside the original frame.
        for y in range(height):
            for x in range(right):
                old_x=min(x+extension,right-1)
                at=2*(y*stride+x);old_at=2*(y*stride+old_x)
                result[at:at+2]=raw[old_at:old_at+2]
    for y in range(bottom-top):
        for x in range(right-left):
            alpha=mask.getpixel((x,y))
            word=sum(((((foreground>>shift)&15)*alpha+((background>>shift)&15)*(255-alpha)+127)//255)<<shift
                     for shift in [12,8,4,0])
            struct.pack_into('<H',result,2*((y+top)*stride+x+left),word)
    return bytes(result),[left,top,right,bottom]


def build(sources,tools,name,icon,slots=7,documents=None):
    from ap_extra_look_layout import LookLayout
    config=LookLayout(slots)
    tools=Path(tools)
    sys.path[:0]=[str(tools/'src'),str(tools/'src/looks'),str(tools/'src/vertical')]
    from looktool import resources,nameworker,iconfile
    from desktopapp import menuicons
    from verticaltool import imagebank,portraitlines
    names=nameworker.filenames()
    documents={7:dict(name=name,menu_icon=icon)}if documents is None else documents
    new_names={config.label(extra):documents.get(7+extra,{}).get('name','ST')for extra in range(config.extras)}
    result={}
    for filename in names:
        source=sources[filename];parsed=resources.decode(source)
        result[filename]=resources.append_names(source,{rid:text for rid,text in new_names.items()if rid not in parsed['entries']})
        selected={slot:doc['name']for slot,doc in documents.items()if slot>=7 and config.label(slot-7)in parsed['entries'] and 'name'in doc}
        if selected:result[filename]=resources.rename(result[filename],selected,list(range(0x0200ab2c,0x0200ab2c+slots)))[0]
    plans=[]
    for orientation in ['32','23']:
        for group in [0,1]:
            filename=f'image_{group:02d}_{orientation}_IPSX.uxc'
            source=sources[filename];parsed=imagebank.inspect(source,group)
            definitions=[]
            for extra in range(config.extras):
                slot=7+extra
                definitions += ([(0x1ea4+3*extra,0x6c5,False,False,slot),
                    (0x1ea5+3*extra,0x8ef,True,False,slot),
                    (0x1ea6+3*extra,0x181a,True,True,slot)]if group==0 else
                    [(0x1ec8+extra,0x13a3,False,True,slot)])
            first=7844 if group==0 else 7880;step=3 if group==0 else 1
            if parsed['count']not in range(first,first+step*config.extras+1,step):raise ValueError('Custom icon source index differs')
            images=[];number_boxes=[]
            for index,template,selected,compact,slot in definitions:
                if index in parsed['records']:continue
                row=parsed['records'][template]
                width,height=(58,30)if compact else(70,35)
                if (row['width'],row['height'],row['flags'],row['field'])!=(width,height,0xc0000000,12):
                    raise ValueError('Seventh icon source geometry differs')
                encoded=source[row['start']:row['start']+row['size']]
                size=3840 if compact else 5600
                selected_icon=iconfile.for_document(documents.get(slot,{}))
                raw=menuicons.paint(menuicons.decode(encoded,size),selected_icon,selected,compact=compact)
                raw,box=numbered(source,parsed,template,selected,compact,raw,slot)
                number_boxes.append(box)
                payload=portraitlines.compress(raw)
                if menuicons.decode(payload,size)!=raw:raise ValueError('Seventh icon F0 readback differs')
                images.append(dict(index=index,width=width,height=height,payload=payload))
            extended=imagebank.extend_indices(source,group,max(row[0]for row in definitions)+1)
            target,plan=imagebank.add(extended,group,images)if images else(extended,dict(new_indices=[]))
            after=imagebank.inspect(target,group)
            for index,row in parsed['records'].items():
                now=after['records'][index]
                if source[row['start']:row['start']+row['size']]!=target[now['start']:now['start']+now['size']]:
                    raise ValueError('Original image payload changed')
            if images and imagebank.apply(target,plan,reverse=True)!=extended:raise ValueError('Custom icon inverse differs')
            selected={slot:iconfile.for_document(doc)for slot,doc in documents.items()if slot>=7 and (0x1ea4+3*(slot-7)if group==0 else 0x1ec8+slot-7)in parsed['records']}
            if selected:target=menuicons.replace(target,selected,group=group,all_views=True,custom_slots=slots)[0]
            result[filename]=target
            plans.append(dict(name=filename,original_count=parsed['count'],count=after['count'],
                              new_indices=plan['new_indices'],old_payloads_preserved=True,
                              seventh_number_boxes=number_boxes,
                              original_records=len(parsed['records']),extra_bytes=len(target)-len(source)))
    return result,dict(status='BUILT',slots=slots,native_name_files=68,image_files=4,label_id=LABEL_ID,
                       label_ids=list(new_names),
                       normal_icon=NORMAL_ICON,selected_icon=SELECTED_ICON,
                       compact_selected_icon=COMPACT_SELECTED_ICON,compact_normal_icon=COMPACT_NORMAL_ICON,
                       old_resources_preserved=True,images=plans,camera_io=False)
