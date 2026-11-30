"""Acquire current body files/settings for heap-service planning; reads only."""
import json,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'src/looks'))
from looktool.devicesession import Camera

PROGRAMS={'cpapp-b.bin':'/cp/cpapp-b.bin','appFw.so':'/usr/lib/appFw.so'}
def main(out,existing_programs=None):
    out.mkdir(exist_ok=False)
    report={'camera_IO':True,'writes':False,'capture':False,'module_load':False,'settings_write':False,'files':{},'states':{}}
    with Camera() as camera:
        camera.link.mutating=True # suppress automatic rescue after unknown I/O
        report['identity']=camera.identity
        if report['identity'].get('model') not in (None,'ILCE-7CM2'):
            raise ValueError('Unexpected body model; retain read-only session')
        report['boot_id']=None
        report['boot_note']='MSC file read does not supply procfs contents; native metadata needed before installation'
        for name,path in PROGRAMS.items():
            if existing_programs is not None:
                saved=existing_programs/(name+'.private.bin')
                report['files'][name]={'path':path,'local_file':str(saved.resolve()),'bytes':saved.stat().st_size,
                    'acquisition':'preceding read-only session; not reread in this session'}
                continue
            raw=camera.read(path)
            if not raw:raise ValueError('Empty program read: '+path)
            (out/(name+'.private.bin')).write_bytes(raw)
            report['files'][name]={'path':path,'bytes':len(raw)}
        for memory,label in ((False,'persistent'),(True,'runtime')):
            raw=camera.snapshot(memory)
            if not raw:raise ValueError('Empty settings snapshot: '+label)
            (out/(label+'.private.bin')).write_bytes(raw)
            report['states'][label]={'bytes':len(raw)}
        for path,label in (('/tmp/jiritsu/libJit.so','fixed_launcher'),('/etc/ld.so.preload','preload')):
            raw=camera.read(path,True)
            report['states'][label]={'present':raw is not None,'bytes':0 if raw is None else len(raw),
                }
            if raw is not None:raise ValueError('Existing loader state; retain without cleanup: '+path)
    report['finished']='USB_FINISHED_READ_ONLY'
    (out/'report.private.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report,indent=2))
if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser();p.add_argument('--output',type=Path,required=True)
    p.add_argument('--existing-programs',type=Path);a=p.parse_args();main(a.output,a.existing_programs)
