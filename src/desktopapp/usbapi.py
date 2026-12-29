"""Use the installed camera API through one normal USB service session."""
import json
from pathlib import Path
import shlex
import struct
import time
import uuid

from .paths import ROOT,write_json

NAMES=('a7c2.api.request','a7c2.api.stdin','a7c2.api.stdout','a7c2.api.stderr',
       'a7c2.api.result','a7c2.api.result.new','a7c2.api.staged.so','libJit.so','a7c2.probe.result')


class ApiNotStarted(RuntimeError):
    """The adaptor child failed before executing the installed API."""


def _other_temp_names():
    from looktool.devicesession import TEMP_NAMES
    from looktool.checkpointjob import TEMPS
    return sorted((TEMP_NAMES|TEMPS|{'a7c2-preview-staged.so','shutter.staged.so',
                                     'shutter.probe.result','shutter.custom.lease'})-set(NAMES))


class Connection:
    def __init__(self,workspace,*,zig=None,drivers_prepared=False,camera=None):
        self.workspace=Path(workspace);self.workspace.mkdir(parents=True,exist_ok=True)
        self.zig=zig;self.drivers_prepared=drivers_prepared
        self.camera=camera;self._owns_camera=camera is None

    def __enter__(self):
        from looktool.nativebuild import compile_worker
        from looktool.devicesession import Camera
        from .platforms import usb_drivers
        config=self.workspace/'usb-api.h';config.write_text('/* fixed API adaptor */\n',encoding='ascii')
        binary=self.workspace/'usb-api.so'
        compile_worker(ROOT/'src/camera_api/usb_command.c',config,binary,self.zig,fingerprints=False)
        self.blob=binary.read_bytes()
        if self._owns_camera:
            if not self.drivers_prepared:usb_drivers.prepare(self.workspace)
            self.camera=Camera();self.camera.__enter__()
        return self

    def __exit__(self,*args):
        if self._owns_camera:return self.camera.__exit__(*args)

    def _read(self,name,missing=False):return self.camera.link.read('/tmp/jiritsu/'+name,missing)
    def _write(self,name,data):
        # This adaptor proves the native model itself before any API invocation;
        # unlike the old program writer it does not need whole AP/CP copies.
        self.camera.link.select('/tmp/jiritsu/'+name)
        self.camera.link.jiritsu(16,b'\0\xff\0'+data)

    def _collect(self,raw,*,recovered=False):
        if len(raw)!=8:raise RuntimeError('USB API 结果尚未完整保存；不会重发。')
        if self._read('a7c2.api.result.new',True) is not None:
            raise RuntimeError('相机仍有未发布的 USB API 回执；保留现场，不重复写入。')
        code=struct.unpack('<q',raw)[0]
        output=self._read('a7c2.api.stdout',True)
        try:response=json.loads(output.decode('utf-8'))if output is not None else None
        except (ValueError,UnicodeError):response=None
        if not isinstance(response,dict) or code not in (0,256) or (code and response.get('state')!='failed'):
            stderr=self._read('a7c2.api.stderr',True)
            evidence=self.workspace/('invalid-api-response-'+str(time.time_ns())+'.private.json')
            write_json(evidence,dict(wait_status=code,result_hex=raw.hex(),
                stdout_hex=output.hex()if output is not None else None,
                stderr_hex=stderr.hex()if stderr is not None else None))
            if code in (126<<8,127<<8) and not output:
                self._clear_result(raw)
                raise ApiNotStarted('机内 API 未能启动，退出码 %d (exit=%d)；原始回复已保存到 %s'%(code>>8,code>>8,evidence))
            detail=f'code={code}'
            if code>0 and (code&0x7f)==0:detail+=f', exit={code>>8}'
            if stderr:
                excerpt=stderr.decode('utf-8',errors='replace').strip().replace('\r',' ').replace('\n',' ')
                if excerpt:detail+=f', stderr={excerpt[:160]}'
            raise RuntimeError(f'机内 API 回复不完整（{detail}），原始回复已保存到 {evidence}')
        name=f'recovered-response-{uuid.uuid4().hex}.private.json' if recovered else 'last-response.private.json'
        write_json(self.workspace/name,response)
        self._clear_result(raw)
        return response

    def _clear_result(self,raw):
        if self._read('a7c2.api.result',True)!=raw:
            raise RuntimeError('USB API 结果仍在变化；原始回复已保留。')
        if self._read('a7c2.api.result.new',True) is not None:
            raise RuntimeError('相机仍有未发布的 USB API 回执；保留现场，不重复写入。')
        for name in NAMES:
            if name == 'a7c2.api.result.new':continue
            if self._read(name,True) is not None:
                self.camera.link.select('/tmp/jiritsu/'+name);self.camera.link.jiritsu(18,b'\0\xff')

    def execute_api(self,command,data=None):
        from .cameraapi import COMMAND
        argv=shlex.split(command)
        if len(argv)<2 or argv[0]!=COMMAND or argv[1] not in ('info','task','look','sound'):
            raise ValueError('Unsupported USB camera command')
        arguments=argv[1:]
        if len(arguments) not in (1,3) or any('\0' in v or len(v.encode('utf-8'))>128 for v in arguments):
            raise ValueError('Invalid camera command arguments')
        payload=data or b''
        if len(payload)>51200:raise ValueError('Camera command payload exceeds limit')
        request=bytes([len(arguments)])+b''.join(v.encode('utf-8')+b'\0' for v in arguments)+payload
        # Never touch or overwrite an unresolved temporary state from another worker namespace.
        for name in _other_temp_names():
            if self._read(name,True) is not None:
                if name=='shutter.custom.lease':
                    raise RuntimeError('检测到试听标记 shutter.custom.lease，本次操作已停止。'
                        '如已结束试听并断电重开，可在原试听工作区选择“快门音效 → USB 高级工具 → 清理已完成的试听标记”。'
                        '无法核对来源时请保留现场。')
                raise RuntimeError('相机存在未处理的其他临时工作文件（'+name+'）；保留现场，不重复写入。')
        # A read-only reconciliation may collect a previously finished request.
        # The saved exit report is emitted only after the API child has exited.
        old=self._read('a7c2.api.result',True)
        if old is not None:
            try:self._collect(old,recovered=True)
            except ApiNotStarted:
                if arguments[0] not in ('info','task'):raise
            if arguments[0] not in ('info','task'):
                raise RuntimeError('已收取上次相机 API 结果；本次没有重复写入，请重新选择操作。')
        for name in NAMES:
            if self._read(name,True) is not None:
                raise RuntimeError('上次 USB API 结果尚未处理；保留现场，不重复写入。')
        if self.camera.read('/etc/ld.so.preload',True):raise ValueError('Existing camera loader needs review')
        try:
            self._write('a7c2.api.request',request)
            self._write('a7c2.api.staged.so',self.blob)
            self._write('libJit.so',self.blob)
            deadline=time.monotonic()+120
            while True:
                raw=self._read('a7c2.api.result',True)
                if raw is not None and len(raw)==8:break
                if time.monotonic()>=deadline:raise TimeoutError('相机 API 结果待确认；没有重发或结束任务。')
                time.sleep(.15)
            return self._collect(raw)
        except ApiNotStarted:raise
        except BaseException:
            self.camera.mark_unknown();raise
