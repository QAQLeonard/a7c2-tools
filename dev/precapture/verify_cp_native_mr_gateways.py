"""Execute new MR windows through original C2 callers, not direct companions.

Queue delivery, events and terminal transport remain explicit service actors.
Controller publication is an explicit fixture: the isolated dispatch image has
no firmware loader. No sensor, pixel allocation, card save or hash is used.
"""
import argparse
import itertools
import json
import struct
from pathlib import Path
from unicorn import arm_const as R
from verify_cp_native_mr_runtime import World, STATE, CODE, STACK, PACKET, RESPONSE, REGS

ROOT, DIRECTORY = 0x1209fdc, STATE+0x12000


class NativeWindows(World):
    def __init__(self, cp, controller, gateways, output, code=CODE):
        super().__init__(cp,controller,output,code=code)
        # The full C2 handler (unlike the old export fixture) reads its
        # original debug switches before constructing the response.
        self.map(0x1a53000,4096)
        self.u.mem_write(0x1a533a4,bytes(0x100))
        self.gateway_manifest=json.loads((gateways/'gateways.private.json').read_text())
        for window in self.gateway_manifest['windows']:
            self.u.mem_write(window['address'],bytes.fromhex(window['after']))

    def prepare(self, mode=1, active=1, forced=0, *, loaded=True, enabled=1, blocked=0):
        # New independent state per test. Do not reinitialize a live controller.
        self.u.mem_write(STATE,bytes(4096))
        self.reset(mode,0,active,forced,blocked)
        # runtime header16 + backend.control.enabled0; +52 is the inherited
        # transaction counter, not the feature enable setting.
        self.put(STATE+16,enabled)
        self.put(DIRECTORY,1,56,STATE,0,0,0)
        self.put(ROOT,DIRECTORY if loaded else 0)

    def native_request(self, packet=PACKET):
        return self.call(0x359bf8,(packet,))

    def inline(self, site, end, args=(), extra=()):
        # The replaced STRB instructions neither clobber registers nor APSR.
        self.u.reg_write(R.UC_ARM_REG_CPSR,0xa8000013)
        self.call(site,args,extra,end=end)
        expected=[0xabc00000+i for i in range(13)]
        for i,value in enumerate(args):expected[i]=value
        for i,value in extra:expected[i]=value
        assert [self.u.reg_read(reg)for reg in REGS]==expected,(hex(site),'registers')
        assert self.u.reg_read(R.UC_ARM_REG_CPSR)&0xf8000000==0xa8000000,(hex(site),'APSR')

    def native_apply(self):
        context=STATE+0x13000
        self.put(context,self.master)
        return self.call(0x329f40,(context,self.owner),end=0x329f44)

    def first_result(self, image, result):
        self.inline(0x898244,0x898248,extra=((4,image),(6,result),(8,self.owner)))
        assert self.byte(self.owner+0x7a8)==result

    def complete_images(self, control, work):
        self.inline(0x898774,0x898778,(1,),((4,control),(5,self.owner)))
        self.inline(0x324834,0x324838,(self.owner,0x5a),((8,work),(11,self.owner)))
        assert self.byte(control+0x7e6)==1
        assert self.byte(self.owner+0xb69)==0x5a


def verify(cp, controller, gateways, output):
    output.mkdir(exist_ok=False)
    requests=stores=copies=partial=clear_cases=legacy=0
    for code in (CODE,0x37000000):
        w=NativeWindows(cp,controller,gateways,output,code)
        for loaded,enabled,mode,active,forced in itertools.product(
                (False,True),(0,1),(0,1,0x1a),(0,1),(0,1,255)):
            w.prepare(mode,active,forced,loaded=loaded,enabled=enabled)
            assert w.native_request()==1
            deferred=loaded and enabled and mode in (1,0x1a)
            assert len(w.queue)==int(deferred),(loaded,enabled,mode,active,forced,w.snapshot())
            assert any(e[0]=='reply'for e in w.events)==(not deferred)
            assert w.byte(w.master+0x3cc)==2
            assert w.byte(w.master+0x3cd)==1
            if deferred:
                w.invoke_next()
                assert w.word(w.mask)&2
                if active:
                    assert not w.events[1:] and w.word(w.wait+4)
                else:
                    assert len(w.queue)==1
                    w.invoke_next()
                    assert any(e[0]=='reply'for e in w.events) and not w.word(w.mask)
            requests+=1
        for loaded,enabled in itertools.product((False,True),(0,1)):
            w.prepare(0,0,0,loaded=loaded,enabled=enabled)
            short=0x45000ff0
            w.map(short-12,28)
            w.put(short-12,0x80020002,16,0)
            w.u.mem_write(short,struct.pack('<II4BHH',0x40df0005,7,2,1,0,0,123,456))
            assert w.native_request(short)==1
            assert w.events[-1][0]=='reply'
            legacy+=1
        for loaded,slot,committed,result,blocked in itertools.product(
                (False,True),range(3),(0,1),(0,1,255),(0,1)):
            w.prepare(1,1,0,loaded=loaded,blocked=blocked)
            w.buffer_setup(slot,committed)
            if loaded:
                w.native_request();w.invoke_next();w.native_apply()
                assert w.word(w.latched_enabled)==1
            control=0x200b5a0+slot*0x7e8
            work=0x1869ab4+slot*0x3d4
            w.first_result(control,result)
            # The first producer's diagnostic object may be reused before
            # completion. The result must come from its own captured input.
            w.setbyte(w.owner+0x7a8,result^0xff)
            w.complete_images(control,work)
            expected_first=result if loaded and not blocked else 0
            expected_second=1 if loaded and not blocked else 0
            assert w.byte(w.first-5+slot)==expected_first
            assert w.byte(w.second-5+slot)==expected_second
            for function,args in ((0x8776be,(control,)),(0x87761a,(work,)),
                                  (0x8777b6,()),(0x877784,())):
                w.call(function,args)
                copies+=1
            assert w.byte(w.first)==expected_first
            assert w.byte(w.second)==expected_second
            assert bytes(w.u.mem_read(w.control,0x7e8))==bytes(w.u.mem_read(control,0x7e8))
            assert bytes(w.u.mem_read(w.work,0x3d4))==bytes(w.u.mem_read(work,0x3d4))
            # Mask1 copies only native completion7E6. No added flag moves.
            w.setbyte(0x1868ae0+0xfd2,1)
            if loaded:w.setbyte(w.first,0x7b)
            w.call(0x8777b6)
            assert w.byte(w.first)==(0x7b if loaded else 0)
            partial+=1;stores+=3
        for loaded,pending,reason,mask in itertools.product((False,True),(0,1),(1,4),(0,2,6)):
            w.prepare(1,1,0,loaded=loaded)
            w.setbyte(w.pending,pending);w.put(w.mask,mask)
            w.call(0xb0da58,(reason,))
            expected=2 if loaded and pending else 0
            assert w.word(w.mask)==expected
            clear_cases+=1
    report=dict(camera_IO=False,installed=False,complete_precapture=False,
                native_C2_request_handler_cases=requests,
                native_legacy_packet_boundary_cases=legacy,
                inline_native_store_checks=stores,
                original_commit_and_reader_calls=copies,
                partial_control_reads_preserve_added_metadata=partial,
                native_mode_clear_interleavings=clear_cases,
                independent_controller_RX_bases=2,
                controller_publication_is_fixture=True,
                firmware_module_loader_included=False,
                native_request_apply_producer_copy_clear_windows_executed=True,
                native_parameter_loop_and_latch_hooked=bool(w.gateway_manifest.get('native_MR_parameter_loop_hooked')
                    and w.gateway_manifest.get('native_MR_latch_hooked')),
                OS_queue_delivery_events_and_terminal_transport_are_actors=True,
                actual_sensor_RAW_or_card_write=False)
    (output/'report.private.json').write_text(json.dumps(report,indent=2)+'\n')
    return report


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('cp','controller','gateways','output'):
        p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();print(json.dumps(verify(a.cp,a.controller,a.gateways,a.output),indent=2))
