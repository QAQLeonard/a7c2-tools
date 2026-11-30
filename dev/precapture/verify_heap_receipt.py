"""Host receipt controls using original-allocator gateway outputs as fixtures."""
import argparse,json,struct
from pathlib import Path
from support.heap_receipt import decode_held_region

def verify(gateway,output):
    rows={c['name']:c for c in json.loads(gateway.read_text())['cases']}
    names=('empty_query_no_alloc','reserve_64KiB_original_heap','query_held_region','release_original_heap_once','reserve_again_keep_held','final_held_query')
    nonce=0x691001;owner=7;old='11111111-1111-4111-8111-111111111111';boot=b'22222222-2222-4222-8222-222222222222\n\0\0\0'
    report=bytearray(struct.pack('<8sIIQq40sIIiI',b'CPHEAP01',1,760,nonce,519,boot,3,5,0,1))
    for i,(name,op) in enumerate(zip(names,(0,1,0,2,1,0))):
        context=owner+i+16
        request=[0x41720005,context,0x314d454d,op,owner+(i>=4),65536 if op==1 else 0,4096 if op==1 else 0,0]
        reply=rows[name]['reply_words'].copy();reply[1]=context
        report+=struct.pack('<28I',*request,*reply,op,1,1,1)
    closed=struct.pack('<8sQqII',b'HPDONE01',nonce,0,760,0)
    def decode(raw=report,done=closed):return decode_held_region(raw,done,nonce=nonce,owner=owner,installation_boot=old)
    held=decode();cases=['valid_native_allocator_fixture']
    def reject(name,raw,done=closed):
        try:decode(raw,done)
        except (ValueError,UnicodeError):cases.append(name);return
        raise AssertionError(name+' unexpectedly admitted')
    reject('truncated',report[:-1]);reject('no_close',report,b'')
    for name,at,value in (
        ('wrong_nonce',16,1),('unfinished',84,0),('unknown_phase',72,4),
        ('not_returned',88+112+104,0),('foreign_owner',88+5*112+32+6*4,9),
        ('changed_root',88+5*112+32+15*4,0),('bad_guard_error',88+2*112+32+14*4,117),
        ('bad_extent',88+4*112+32+10*4,1),('changed_final_pointer',88+5*112+32+8*4,4096)):
        changed=bytearray(report);struct.pack_into('<I',changed,at,value);reject(name,changed)
    rejected_boot=bytearray(report);rejected_boot[32:68]=old.encode();reject('installation_boot',rejected_boot)
    output.write_text(json.dumps(dict(camera_IO=False,fixture_contexts_rebound=True,physical_allocation_proved=False,cases=cases,decoded_fixture=held),indent=2))
    return cases

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--gateway-report',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();r=verify(a.gateway_report,a.output);print(len(r),'heap receipt controls passed; fixture data only')
