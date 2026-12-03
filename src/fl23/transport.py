"""有界的索尼服务通道。所有 USB 访问都经 usbdev，驱动差异在那里处理。"""
from io import BytesIO
import struct
import time

import core
import usbdev
from pmca.usb.driver.generic import GenericUsbDriver, MscBbbDriver, GenericUsbException
from pmca.usb.driver.generic.libusb import UsbBackend
from pmca.usb.sony import (SonySenserAuthDevice, SonySenserCamera,
                           SonyExtCmdCamera, SonyMscExtCmdDevice)
from pmca.usb.sony import SonySenserDevice as PmcaSenserDevice
from pmca.usb import MscDevice


class SenserProtocolError(RuntimeError):
    """The reply cannot be associated with the current request."""


class JiritsuError(RuntimeError):
    """A complete file-command reply reported a camera-side failure."""
    def __init__(self,status,command,mode=None):
        self.jiritsu_status=status
        self.command=command
        self.request_mode=mode
        super().__init__(f'Jiritsu 狀態 {status:#x}')


class SonySenserDevice(PmcaSenserDevice):
    """Length-delimited Senser reader matching camera_runtime/transport.py.

    Avoids upstream PMCA-RE's 512-byte discard after every 0x8000 chunk, which
    drops real payload bytes on Windows libusb-win32 transfers > 1 MiB.
    """
    END_PACKET_MS = 1000

    def __init__(self, driver):
        super().__init__(driver)
        self._failed = False
        self._pending = bytearray()

    def _end_packet(self):
        if self._pending:
            return
        try:
            data = self.driver.read(self.SenserMinSize, timeout=self.END_PACKET_MS)
        except Exception as exc:
            if type(exc).__name__ == 'USBTimeoutError':
                return
            cause = exc.__cause__ or exc.__context__
            if isinstance(exc, GenericUsbException) and type(cause).__name__ == 'USBTimeoutError':
                return
            raise
        if data:
            self._pending.extend(data)

    def _read_nonempty(self, length):
        if self._pending:
            data = bytes(self._pending[:length])
            del self._pending[:length]
            return data
        for _ in range(16):
            data = self.driver.read(length)
            if data:
                return data
        raise SenserProtocolError('Senser transfer stalled with repeated empty USB reads')

    def _readAll(self, length):
        chunks, done = [], 0
        while done < length:
            data = self._read_nonempty(length - done)
            if len(data) > length - done:
                raise SenserProtocolError('Senser payload exceeds requested length')
            chunks.append(data)
            done += len(data)
        return b''.join(chunks)

    def sendSenserPacket(self, pFunc, data, oData=None):
        if self._failed:
            raise SenserProtocolError('Senser channel is unusable after a failed exchange; no request sent')
        try:
            return self._exchange(pFunc, data, oData)
        except BaseException:
            self._failed = True
            raise

    def _exchange(self, pFunc, data, oData):
        finish_cp_read = (pFunc == SonySenserCamera.SONY_PFUNC_AdjustControl
                          and data[:4] == struct.pack('<HH', 0x603, 0x40))
        while data != b'':
            header = self.SenserPacketHeader.pack(size=len(data), pFunc=pFunc, sequence=self._sequence,
                                                  version=0, miconType=0, offsetType=0, response=0)
            self.driver.write(header + data[:self.SenserMaxSize])
            data = data[self.SenserMaxSize:]
        outData = BytesIO() if oData is None else oData
        minSize = 0 if self.driver.getId()[1] == 0x0336 else self.SenserMinSize
        while True:
            l = max(minSize - self.SenserPacketHeader.size, 0)
            d = self._read_nonempty(self.SenserPacketHeader.size + l)
            if len(d) < self.SenserPacketHeader.size:
                raise SenserProtocolError('Short senser header: expected_bytes=%d actual_bytes=%d' % (
                    self.SenserPacketHeader.size, len(d)))
            header = self.SenserPacketHeader.unpack(d)
            if header.sequence != self._sequence or header.pFunc != pFunc:
                raise SenserProtocolError('Wrong senser sequence or function: expected=%d/%#x actual=%d/%#x' % (
                    self._sequence, pFunc, header.sequence, header.pFunc))
            first_payload = d[self.SenserPacketHeader.size:]
            done = len(first_payload)
            dataLen = min(header.size, self.SenserMaxSize)
            if done > dataLen:
                raise SenserProtocolError('Senser initial payload exceeds declared length')
            outData.write(first_payload)
            chunkLen = self.SenserChunkSize - minSize
            while done < dataLen:
                l = min(dataLen - done, chunkLen)
                outData.write(self._readAll(l))
                done += l
                if finish_cp_read and not (l & (self.SenserMinSize - 1)):
                    self._end_packet()
                chunkLen = self.SenserChunkSize
            if header.size <= self.SenserMaxSize:
                break
        self._sequence = (self._sequence + 1) & 0xFFFF
        return header.response, outData.getvalue() if oData is None else None


class Bounded(UsbBackend):
    """给每次读写加一个总预算，避免无限等待。"""

    def __init__(self, device, budget=180):
        super().__init__(device)
        self.budget = budget
        self.reset()

    def reset(self):
        self.deadline = time.monotonic() + self.budget

    def timeout(self, t=None):
        left = int((self.deadline - time.monotonic()) * 1000)
        if left <= 0:
            raise TimeoutError('相机操作超出有界等待时间')
        return max(1, min(left, t or self.budget * 1000))

    def read(self, ep, length, timeout=None):
        return super().read(ep, length, self.timeout(timeout))

    def write(self, ep, data):
        self.dev.default_timeout = self.timeout()
        written = super().write(ep, data)
        if written is not None and written != len(data):
            raise GenericUsbException('Short USB command write: expected_bytes=%d actual_bytes=%s' % (len(data), written))
        return written


def _dispose(device):
    """释放 pyusb 资源；``None`` 或不是设备的对象都安静返回。"""
    usbdev.dispose(device)


def identity():
    """在 0E8A 身份上确认这是目标机型，并取出机身短码。"""
    device = usbdev.require(usbdev.PID_MSC,
                            hint='没有找到 054C:0E8A 身份的相机，请确认已开机并以 USB 海量存储模式连接')
    try:
        driver = MscBbbDriver(Bounded(device, 20))
        if MscDevice(driver).getDeviceInfo().manufacturer.strip() != 'Sony':
            raise RuntimeError('这不是 Sony 设备')
        info = SonyExtCmdCamera(SonyMscExtCmdDevice(driver)).getCameraInfo()
        if info.modelName != core.MODEL:
            raise RuntimeError('只支持 ' + core.MODEL)
        return {'model': info.modelName, 'serial_sha256': core.sha(info.serial.encode())}
    finally:
        _dispose(device)


def _matches(actual, expected):
    if not expected:
        return True
    for key, value in expected.items():
        if value is None:
            continue
        if actual.get(key) != value:
            return False
    return True


class Session:
    """一次完整的服务会话：认证 → 切到 0336 → 打开通道。"""

    def __init__(self, expected=None, service_timeout=120):
        self.expected = expected
        self.healthy = True
        self.service_timeout = service_timeout

    def __enter__(self):
        self.identity = identity()
        if not _matches(self.identity, self.expected):
            raise RuntimeError('当前机身与备份的机身不同，拒绝继续')
        device = usbdev.require(usbdev.PID_MSC,
                                hint='没有找到 054C:0E8A 身份的相机，请确认已开机并以 USB 海量存储模式连接')
        try:
            auth = SonySenserAuthDevice(GenericUsbDriver(Bounded(device, 20)))
            auth.start()
            auth.authenticate()
        finally:
            _dispose(device)
        deadline = time.monotonic() + self.service_timeout
        while True:
            probe = None
            try:
                probe = usbdev.find(usbdev.PID_SERVICE)
            except RuntimeError as exc:
                if '需要且只能连接一台' in str(exc):
                    raise
            if probe is not None:
                self.dev = probe          # 找到就保留，不要在这里 dispose
                break
            if time.monotonic() >= deadline:
                raise RuntimeError('服务身份未出现，请确认 0336 驱动已安装')
            time.sleep(0.5)
        time.sleep(2)
        self.backend = Bounded(self.dev)
        self.auth = SonySenserAuthDevice(GenericUsbDriver(self.backend))
        authenticated = False
        try:
            self.auth.start()
            self.auth.authenticate()
            authenticated = True
            self.channel = SonySenserDevice(self.auth.driver)
            self.camera = SonySenserCamera(self.channel)
            if len(self.call(self.camera.readHasp)) != 88:
                raise RuntimeError('ProductInfo 响应不符')
        except BaseException:
            try:
                if authenticated and self.healthy:
                    self.auth.stop()
            finally:
                _dispose(self.dev)
            raise
        return self

    def __exit__(self, *args):
        try:
            if self.healthy:
                self.auth.stop()
        finally:
            _dispose(self.dev)

    # ---------- 基本操作 ----------
    def call(self, method, *args):
        if not self.healthy:
            raise RuntimeError('会话结果未知，停止后续命令')
        self.backend.reset()
        try:
            return method(*args)
        except BaseException:
            self.healthy = False
            raise

    def jiritsu(self, cmd, data=b'', missing=False):
        if cmd not in (15, 16, 17, 18):
            raise ValueError('不允许此 Jiritsu 命令')
        response, out = self.call(self.channel.sendSenserPacket, 0x40,
                                  struct.pack('<HH', 0x1001, cmd) + data)
        if response or len(out) < 4:
            raise RuntimeError('Jiritsu 响应格式错误')
        status = struct.unpack_from('<I', out)[0]
        if missing and status == 0x10000006:
            return None
        if status:
            raise JiritsuError(status,cmd,data[0] if data else None)
        return out[4:]

    def select(self, path):
        if not path.startswith('/tmp/jiritsu/') or '\0' in path or len(path) > 510:
            raise ValueError('路径不符')
        self.jiritsu(15, b'\0' + path.encode('ascii') + b'\0')

    def read(self, path, missing=False):
        self.select(path)
        return self.jiritsu(17, b'\0\xff\0', missing)

    def temp(self, name, data=None, remove=False):
        if name not in core.NATIVE_PATHS:
            raise ValueError('不是指定临时文件')
        self.select('/tmp/jiritsu/' + name)
        if remove:
            self.jiritsu(18, b'\0\xff')
        elif data:
            if len(data) > 65536:
                raise ValueError('临时文件过大')
            self.jiritsu(16, b'\0\xff\0' + data)
        else:
            raise ValueError('不允许空文件写入')

    # ---------- 设置读写 ----------
    def cp_read(self, key):
        if key not in core.CP_KEYS:
            raise ValueError('不允许此 CP 单元')
        return self.call(self.camera._sendAdjustControlPacket, 0x603, 0x40,
                         struct.pack('<II', key, 1))

    def cp_write(self, key, data):
        sizes = {core.CP_KEYS[0]: 8192, core.CP_KEYS[1]: 28672}
        if key not in core.CP_KEYS or len(data) != sizes[key]:
            raise ValueError('CP 写入目标或长度不符')
        return self.call(self.camera._sendAdjustControlPacket, 0x603, 0x41,
                         struct.pack('<II', key, 1) + data)

    def ap_write(self, key, data):
        if key not in core.AP_KEYS or len(data) != 1:
            raise ValueError('AP 绑定目标或长度不符')
        return self.call(self.camera.writeBackup, key, data)
