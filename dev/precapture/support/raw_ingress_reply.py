"""Host interpretation AFTER a completed trace-only message is released."""
import struct


def decode(raw,nonce,expected_call_word,*,expected_mode,profile='selector'):
    if not isinstance(raw,bytes) or len(raw)!=24 or not 0<nonce<=0xffffffff:
        raise ValueError('Exact reply and nonzero nonce required')
    mode,status,pad,phase,selector,loaded,echo=struct.unpack('<BB6s4I',raw)
    if profile not in ('selector','buffer-type','roundtrip','roundtrip-init','frame-identity','frame-ingress-identity'):raise ValueError('Unknown trace reply profile')
    packed_phase=phase
    if profile=='frame-ingress-identity':
        if expected_mode not in (0xe2,0xe3) or mode!=expected_mode or status!=0x65 or any(pad) or echo!=nonce:
            raise ValueError('Foreign or incomplete ingress identity reply')
        if mode==0xe2:
            if (phase,selector,loaded)!=(1,expected_call_word,0):raise ValueError('Ingress arm/code mismatch')
            return dict(phase=1,loaded_call_matches=True,RAW_identity_eligible=False)
        if phase==1:
            if selector!=expected_call_word or loaded:raise ValueError('Changed unobserved ingress state')
            return dict(phase=1,RAW_identity_eligible=False)
        stage,kind=phase&255,phase>>8
        if stage not in (3,4):raise ValueError('Incomplete ingress identity observation')
        valid=loaded&0xffff0000==0 and bool(loaded&0x8000) and loaded&1023!=1023
        return dict(phase=stage,frame_counter=selector,native_handle=loaded,metadata_kind=kind,
            handle_shape_valid=valid,RAW_identity_eligible=stage==3 and valid and kind==0x5056e,
            coherent_or_ABA_safe_metadata_snapshot=False,RAW_ownership_proven=False,
            complete_precapture=False)
    if profile=='frame-identity':
        if expected_mode not in (0xe2,0xe3) or mode!=expected_mode or status!=0x64 or any(pad) or echo!=nonce:
            raise ValueError('Foreign or incomplete frame identity reply')
        if mode==0xe2:
            if (phase,selector,loaded)!=(1,expected_call_word,0):raise ValueError('Identity arm/code mismatch')
            return dict(phase=1,loaded_call_matches=True,frame_identity_observed=False)
        if phase==1:
            if loaded or selector!=expected_call_word:raise ValueError('Changed unobserved identity state')
            return dict(phase=1,frame_identity_observed=False)
        if phase not in (3,4):raise ValueError('Incomplete identity observation')
        valid=loaded&0xffff0000==0 and bool(loaded&0x8000) and loaded&1023!=1023
        return dict(phase=phase,native_handle=loaded,frame_counter=selector,
            frame_identity_observed=phase==3,handle_shape_valid=valid,
            coherent_or_ABA_safe_metadata_snapshot=False,RAW_ownership_proven=False,
            complete_precapture=False)
    if profile in ('roundtrip','roundtrip-init'):
        wanted,expected_task=(0x62,136) if profile=='roundtrip' else (0x63,134)
        if expected_mode not in (0xe2,0xe3) or mode!=expected_mode or status!=wanted or any(pad) or echo!=nonce:
            raise ValueError('Foreign or incomplete combined reply')
        if mode==0xe2:
            if (phase,selector,loaded)!=(1,0,expected_call_word):raise ValueError('Combined arm/code word mismatch')
            return dict(phase=1,loaded_call_matches=True,native_roundtrip_completed=False)
        stage=phase&7;task=(phase>>3)&511;count=(phase>>12)&15;flags=(phase>>16)&255;reason=phase>>24
        if stage==3:
            if task!=expected_task or not 1<=count<=12 or flags!=255 or reason or loaded==0xffffffff:
                raise ValueError('Incomplete combined success flags')
            h=selector&65535;o=(selector>>16)&255;p=(selector>>24)&255
            if not h&0x8000 or h&1023==1023 or not 0<o<255 or p==255:raise ValueError('Invalid combined handle/counts')
            return dict(phase=3,task=task,descriptor_count=count,flags=flags,native_handle=h,
                owners_before=o,pins_before=p,sequence=loaded,native_roundtrip_completed=True,
                counts_restored=True,RAW_kind=0x5056e,long_retention_proven=False,
                terminal_backing_completion_proven=False,pre_S2_exposure_proven=False)
        if stage!=4 or not reason:raise ValueError('Unknown combined result state')
        return dict(phase=4,task=task,descriptor_count=count,flags=flags,reason=reason,
            native_status=loaded if loaded<0x80000000 else loaded-0x100000000,
            mutation_may_be_incomplete=6<=reason<=11,native_roundtrip_completed=False)
    if profile=='buffer-type':phase=packed_phase&255
    wanted=0x60 if profile=='selector' else 0x61
    if expected_mode not in (0xe2,0xe3) or mode!=expected_mode or status!=wanted or any(pad) or echo!=nonce:
        raise ValueError('Foreign or incomplete ingress reply')
    if loaded!=expected_call_word:
        raise ValueError('Running selector call does not match the candidate;do not shoot')
    if profile=='buffer-type' and phase==1 and packed_phase!=1:
        raise ValueError('Unexpected kind bits in unobserved state')
    if mode==0xe2 and (phase,selector)!=(1,0):
        raise ValueError('Not the exact armed trace state')
    if mode==0xe3 and (phase not in (1,3) or profile=='selector' and selector not in (0,1) or phase==1 and selector):
        raise ValueError('Unqualified trace phase/value')
    if profile=='buffer-type':
        kind=packed_phase>>8
        valid_handle=selector&0xffff0000==0 and bool(selector&0x8000) and selector&1023!=1023
        return dict(phase=phase,metadata_kind=kind,native_handle=selector,loaded_call_matches=True,
            getter_return_observed=mode==0xe3 and phase==3,
            metadata_eligible=mode==0xe3 and phase==3 and kind!=0xffffff and valid_handle,
            expected_RAW_kind_observed=mode==0xe3 and phase==3 and kind==0x50504 and valid_handle,
            coherent_or_ABA_safe_metadata_snapshot=False,RAW_ownership_proven=False,complete_precapture=False)
    return dict(phase=phase,selector=selector,loaded_call_matches=True,
        ingress_observed=mode==0xe3 and phase==3,
        getter_FILE=('0xa04f28' if selector else '0xa04e24') if mode==0xe3 and phase==3 else None,
        RAW_ownership_proven=False,complete_precapture=False)
