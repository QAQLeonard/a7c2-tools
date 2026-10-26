"""Combined switch/half-press/save/cancel/rearm tests of the new controller.

Uses explicit virtual exposure/pixel/terminal/storage actors. Test files are
fsynced synthetic PGM pixels,not camera RAWs. No original firmware service is
loaded,stubbed as successful,or admitted by these results.
"""
import argparse
import hashlib
import json
import struct
from pathlib import Path

from support.build import compile_shared
from support.memory import MEM
from support.workflow_model import WorkflowVM,STATE

BUTTONS,VIEW=MEM+0x900,MEM+0xa00
VIEW_FIELDS='status requested_on active generation result saved held duration_ms trigger'.split()


class SessionVM(WorkflowVM):
    def __init__(self,*args,**kw):
        super().__init__(*args,**kw,component_prefix='precapture_session_',
            component_entries=('begin','next','complete','frame','switch','buttons','view','menu','native_buttons','native_menu_packet'))
    def view(self):
        assert self.call('view',STATE,VIEW)==1
        return dict(zip(VIEW_FIELDS,struct.unpack('<9I',self.cpu.mem_read(VIEW,36))))
    def switch(self,on):return self.call('switch',STATE,int(on))
    def native_menu_packet(self,ms,trigger):
        self.cpu.mem_write(BUTTONS,struct.pack('<HBB4B',ms,trigger,2,6,5,0,0))
        return self.call('native_menu_packet',STATE,BUTTONS,8)
    def native_buttons(self,half,af_on,full,tick=0):
        before=self.view()
        self.cpu.mem_write(BUTTONS,struct.pack('<4IQ',half,af_on,full,0,tick))
        result=self.call('native_buttons',STATE,BUTTONS)
        after=self.view()
        if after['active'] and not before['active']:
            self.generation=self.state()['generation'];self.epoch=self.state()['parameter_epoch']
            self.serial=0;self.saved={};self.offers=[]
        return result
    def buttons(self,half,full,tick=0):
        before=self.view()
        self.cpu.mem_write(BUTTONS,struct.pack('<IIQ',half,full,tick))
        result=self.call('buttons',STATE,BUTTONS)
        after=self.view()
        if after['active'] and not before['active']:
            self.generation=self.state()['generation'];self.epoch=self.state()['parameter_epoch']
            self.serial=0;self.saved={};self.offers=[]
        return result
    def arm(self):
        assert self.switch(True)==1 and self.next()==0
        assert self.buttons(1,0)==1 and self.drive()==0
        assert self.view()['status']==2 and self.state()['phase']==4
        return self
    def trigger(self,tick):return self.buttons(1,1,tick)
    def cancel(self):return self.buttons(0,0)


def exercise(elf,arch,root):
    reports=[];number=0
    def new(name,**kw):
        nonlocal number
        number+=1
        return SessionVM(elf,arch,root/f'{number:02d}-{name}',**kw)
    def record(name,v,*,result=None,saved=()):
        view=v.view()
        if result is not None:
            assert not view['active'] and not view['held'] and view['result']==result
            assert not v.ledger and not v.pending_frames and v.stopped
            assert v.policy==v.baseline and v.parameters==(v.epoch+2,v.original_flag)
            assert sorted(v.saved)==list(saved)
            for lease,path in v.saved.items():
                expected=next(f['pixel_sha256'] for f in v.offers if f['lease']==lease)
                assert hashlib.sha256(path.read_bytes()).hexdigest()==expected
        reports.append(dict(case=name,view=view,events=v.journal,offers=v.offers))

    v=new('default-off',duration=0)
    assert v.view()==dict(status=0,requested_on=0,active=0,generation=7,
        result=0,saved=0,held=0,duration_ms=500,trigger=3)
    assert v.buttons(1,0)==0 and v.buttons(1,1,10_000_000)==0 and v.cancel()==0
    assert v.next()==0 and not v.journal and not v.active
    record('default-off-never-starts-from-shutter',v)

    v=new('enable-half-held')
    assert v.buttons(1,0)==0 and v.switch(True)==1
    assert v.buttons(1,0)==0 and v.next()==0
    assert v.cancel()==0 and v.buttons(1,0)==1 and v.drive()==0
    assert v.cancel()==1 and v.drive()==0
    record('enable-needs-new-half-press-edge',v,result=2)

    v=new('rolling-save').arm()
    for lease,end in enumerate((8_800_000,9_100_000,9_500_000,9_999_999),1):
        assert v.offer(lease,end)==1 and v.drive()==0
    assert v.trigger(10_000_000)==1
    assert v.offer(5,10_000_000)==1
    v.pending_frames.append((6,10_100_000))
    assert v.cancel()==0 and v.drive()==0
    record('rolling-half-second-save-excludes-end-at-S2',v,result=1,saved=(2,3,4))

    v=new('half-release').arm()
    assert v.offer(1,9_900_000)==1 and v.cancel()==1 and v.drive()==0
    record('half-release-cancels-and-restores',v,result=2)

    v=new('off-cancel').arm()
    assert v.offer(1,9_900_000)==1 and v.switch(False)==1
    assert v.view()['status']==3 and v.switch(True)==-16
    assert v.drive()==0 and v.view()['status']==0
    record('off-waits-for-cancel-release-and-restore',v,result=2)

    for consumes in (False,True,'mixed'):
        v=new('off-after-S2-'+str(consumes),save_consumes=consumes).arm()
        for lease in (1,2,3):assert v.offer(lease,9_500_000+lease*100_000)==1
        assert v.trigger(10_000_000)==1 and v.switch(False)==1
        assert v.view()['status']==3 and v.drive()==0 and v.view()['status']==0
        record('off-after-S2-completes-save-'+str(consumes),v,result=1,saved=(1,2,3))
        releases=[e['lease'] for e in v.journal if e['event']=='request' and e['kind']==7]
        assert releases==([1,2,3] if consumes is False else [] if consumes is True else [1,3])

    v=new('early-full')
    assert v.switch(True)==1 and v.buttons(1,0)==1
    configure=v.next();assert configure['kind']==1
    assert v.trigger(10_000_000)==1
    assert v.finish(configure)==1 and v.drive()==0
    assert not any(e['event']=='request' and e['kind']==3 for e in v.journal)
    record('full-before-start-keeps-ordinary-shot-and-stops-preparation',v,result=3)

    v=new('full-direct')
    assert v.switch(True)==1 and v.buttons(1,1,10_000_000)==0
    assert v.next()==0 and not v.journal
    record('direct-full-press-never-starts-a-late-prebuffer',v)

    v=new('repeat-full').arm()
    assert v.offer(1,9_900_000)==1 and v.trigger(10_000_000)==1
    assert v.buttons(1,0)==1 and v.trigger(10_100_000)==1
    assert v.state()['trigger']==10_000_000 and v.drive()==0
    record('second-full-edge-cannot-replace-first-S2',v,result=1,saved=(1,))

    v=new('cancel-before-full').arm()
    assert v.offer(1,9_900_000)==1 and v.cancel()==1
    assert v.trigger(10_000_000)==1 and v.drive()==0
    record('full-during-cancel-cannot-save-cancelled-session',v,result=2)

    v=new('save-cancel-save').arm()
    summaries=[]
    for index in range(3):
        if index:
            assert v.buttons(0,0)==0 and v.buttons(1,0)==1 and v.drive()==0
        assert v.offer(1,9_900_000)==1
        if index==1:assert v.cancel()==1
        else:assert v.trigger(10_000_000)==1
        assert v.drive()==0
        expected=2 if index==1 else 1
        assert v.view()['result']==expected and not v.ledger
        summaries.append(dict(generation=v.generation,result=expected,saved=sorted(v.saved)))
    assert [d['generation'] for d in summaries]==[7,8,9]
    assert [d['saved'] for d in summaries]==[[1],[],[1]]
    tickets=[e['ticket'] for e in v.journal if e['event']=='request']
    assert len(tickets)==len(set(tickets))
    record('same-switch-save-cancel-save-rearm',v,result=1,saved=(1,))
    reports[-1]['sessions']=summaries

    v=new('unknown-save').arm()
    assert v.offer(1,9_900_000)==1 and v.trigger(10_000_000)==1
    for _ in range(20):
        action=v.next();assert isinstance(action,dict)
        if action['kind']==6:break
        assert v.finish(action)==1
    else:raise AssertionError('No save action')
    assert v.finish(action,outcome=2)==-5 and v.view()['status']==4
    frozen=bytes(v.cpu.mem_read(STATE,960))
    assert v.switch(False)==-5 and v.switch(True)==-5 and v.cancel()==-5 and v.next()==-5
    assert bytes(v.cpu.mem_read(STATE,960))==frozen and len(v.ledger)==1
    record('unknown-save-freezes-the-entire-session',v)

    v=new('invalid-input').arm()
    frozen=bytes(v.cpu.mem_read(STATE,960))
    assert v.buttons(2,0)==-22 and v.buttons(1,1,0)==-22
    assert bytes(v.cpu.mem_read(STATE,960))==frozen
    assert v.call('buttons',STATE,STATE+928)==-22
    assert v.call('view',STATE,STATE+928)==-22
    assert bytes(v.cpu.mem_read(STATE,960))==frozen
    record('invalid-and-aliasing-events-preserve-session',v)
    for native_trigger,internal in ((1,1),(2,2),(0,3)):
        v=new('native-menu-'+str(native_trigger))
        assert v.call('menu',STATE,1,14,native_trigger) in (0,1)
        assert v.view()['trigger']==internal and v.view()['duration_ms']==500
        assert v.call('menu',STATE,0,14,native_trigger)==1
        if native_trigger==1:
            assert v.native_buttons(0,1,0)==0 and v.next()==0
            assert v.native_buttons(0,0,0)==0
            assert v.native_buttons(1,0,0)==1
        elif native_trigger==2:
            assert v.native_buttons(1,0,0)==0 and v.next()==0
            assert v.native_buttons(1,1,0)==1
        else:assert v.native_buttons(0,1,0)==1
        assert v.drive()==0 and v.offer(1,9_900_000)==1
        frozen=bytes(v.cpu.mem_read(STATE,960))
        assert v.call('menu',STATE,0,19,native_trigger)==-16
        assert bytes(v.cpu.mem_read(STATE,960))==frozen
        assert v.native_buttons(1,1,1,10_000_000)==1
        assert v.call('menu',STATE,1,14,native_trigger)==1
        assert v.drive()==0 and v.view()['status']==0
        record('native-menu-trigger-mapping-'+str(native_trigger),v,result=1,saved=(1,))
    v=new('native-packet-off-drains')
    assert v.native_menu_packet(500,3)==1
    assert v.buttons(1,0)==1 and v.drive()==0
    assert v.offer(1,9_900_000)==1
    assert v.native_menu_packet(0,0)==1
    assert v.view()['requested_on']==0 and v.view()['active']==1
    assert v.drive()==0 and v.view()['status']==0
    record('native-packet-off-cancels-and-releases-before-idle',v,result=2)
    v=new('native-packet-off-after-S2').arm()
    assert v.offer(1,9_900_000)==1 and v.trigger(10_000_000)==1
    assert v.native_menu_packet(0,0)==1 and v.drive()==0
    record('native-packet-off-after-S2-finishes-save-and-release',v,result=1,saved=(1,))
    v=new('native-packet-held-enable')
    assert v.buttons(1,0)==0 and v.native_menu_packet(500,1)==-16
    assert v.native_menu_packet(500,3)==1
    assert v.buttons(1,0)==0 and v.next()==0
    assert v.cancel()==0 and v.buttons(1,0)==1 and v.drive()==0
    assert v.native_menu_packet(0,0)==1 and v.drive()==0
    record('native-packet-enable-while-held-needs-new-edge',v,result=2)
    v=new('native-packet-invalid').arm()
    frozen=bytes(v.cpu.mem_read(STATE,960))
    for ms,bits in ((0,1),(500,0),(500,4),(501,3)):
        assert v.native_menu_packet(ms,bits)==-22
        assert bytes(v.cpu.mem_read(STATE,960))==frozen
    assert v.call('native_menu_packet',STATE,STATE+928,8)==-22
    assert v.call('native_menu_packet',STATE,BUTTONS,7)==-22
    assert v.call('native_menu_packet',STATE,0,8)==-22
    assert bytes(v.cpu.mem_read(STATE,960))==frozen
    record('native-packet-invalid-or-aliased-input-preserves-session',v)
    v=new('corrupt-workflow')
    v.cpu.mem_write(STATE,bytes(4));frozen=bytes(v.cpu.mem_read(STATE,960))
    assert v.switch(True)==-22 and v.next()==-22
    assert v.call('view',STATE,VIEW)==-22
    assert bytes(v.cpu.mem_read(STATE,960))==frozen
    reports.append(dict(case='invalid-embedded-workflow-cannot-be-enabled',preserved=True,events=[]))
    return reports


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--zig',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();a.output.mkdir(exist_ok=False);root=Path(__file__).parent;results={}
    for arch in ('thumb','aarch64'):
        elf=a.output/(arch+'-session.elf')
        compile_shared(a.zig,arch,elf,[root/'precapture_session.c',root/'capture_workflow.c',root/'frame_route.c'])
        results[arch]=exercise(elf,arch,a.output/arch)
    assert results['thumb']==results['aarch64']
    paths={p.relative_to(a.output/'thumb') for p in (a.output/'thumb').rglob('*.pgm')}
    assert paths=={p.relative_to(a.output/'aarch64') for p in (a.output/'aarch64').rglob('*.pgm')}
    for rel in paths:assert (a.output/'thumb'/rel).read_bytes()==(a.output/'aarch64'/rel).read_bytes()
    sources=[Path(__file__),root/'precapture_session.c',root/'precapture_session.h',
             root/'capture_workflow.c',root/'capture_workflow.h',root/'support/workflow_model.py']
    report=dict(schema='OFFLINE_COMBINED_PRECAPTURE_SESSION/1',camera_io=False,
        cases_per_ISA=len(results['thumb']),implementation=results,
        virtual_saved_files_per_ISA=len(paths),pixel_files_and_action_traces_identical=True,
        native_firmware_loaded=False,native_services_stubbed=False,
        native_menu_or_hooks_bound=False,physical_precapture_complete=False,
        sources={str(p):hashlib.sha256(p.read_bytes()).hexdigest() for p in sources},
        limits=['Pixel files and service actors are explicit synthetic test devices',
            'The switch API is a controller backend,not an installed in-camera menu',
            'Native half-press/source/clock/retained-frame/writer/fence and menu bindings remain required'])
    (a.output/'report.private.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    print(len(results['thumb']),'combined session scenarios per ISA;virtual pixel files agree;no camera IO')


if __name__=='__main__':main()
