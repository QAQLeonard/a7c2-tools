"""Advance original MPR initialization and Capture to a concrete dependency."""
import argparse,json
from pathlib import Path
from support.native_mpr_runtime import MPRRuntime,RAM


def trace(mpr,libraries,libc,out):
    out.mkdir(exist_ok=False);runtime=MPRRuntime(mpr,libraries,libc,out);steps=[];context={}
    try:
        config=libraries.parent/'stock-memory/a7c2-2.01-DmmCfg.bin'
        if config.exists():
            source=runtime.word(runtime.kernel_symbols['dmm_module_GetConfigData']+0x110,8)
            runtime.u.mem_write(RAM+0x40000,config.read_bytes());runtime.put(source+8,0,8)
            runtime.put(source+0x10,RAM+0x40000,8);runtime.kernel_config_source=source
            context=dict(stage='original_AP_DMM_bootstrap_with_explicit_configuration')
            result=runtime.call(runtime.kernel_symbols['dmm_ctrl_Init'],0,budget=4000000)
            assert result==0;steps.append(dict(**context,result=result))
        for index,entry in enumerate(runtime.modules[0]['initializers']):
            context=dict(stage='original_MPR_static_initialization',index=index,entry=hex(entry))
            result=runtime.call(entry);steps.append(dict(**context,result=result))
            (out/'completed-steps.json').write_text(json.dumps(steps,indent=2),encoding='utf-8')
        for name in('_ZN3mpr17InitStillRecParamEv','_ZN3mpr20IntegRecordStillInitEv'):
            context=dict(stage='original_MPR_runtime_initialization',name=name)
            result=runtime.call(name);steps.append(dict(**context,result=result))
        (out/'native-default-stillRecParam.bin').write_bytes(bytes(runtime.u.mem_read(0x38f418,0x2a8)))
        request,output=RAM,RAM+0x1000
        runtime.u.mem_write(request,bytes(0x20));runtime.put(request,0x18)
        context=dict(stage='original_Capture',input='native-defaults and declared time/type fixture')
        result=runtime.call('_ZN3mpr7CaptureERKNS_14captureInParamEPNS_15captureOutParamE',request,output)
        steps.append(dict(**context,result=result))
        (out/'report.json').write_text(json.dumps(dict(steps=steps,complete_native_precapture=False,
            capture_output=bytes(runtime.u.mem_read(output,0x38)).hex()),indent=2)+'\n',encoding='utf-8')
        print(json.dumps(dict(completed=len(steps),Capture_result=result)))
    except Exception as error:
        report=runtime.save_boundary(error,context);report['completed_steps']=len(steps)
        (out/'frontier.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
        print(json.dumps(dict(completed=len(steps),frontier=report['error'])))
        raise


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in('mpr','libraries','libc','output'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();trace(a.mpr,a.libraries,a.libc,a.output)
