"""Read-only USB enumeration for macOS. Opening the application never scans devices."""
import platform
import sys

PIDS = {'0e8a', '0336'}


def scan():
    report = {'platform': sys.platform, 'architecture': platform.machine(),
              'camera_io': False, 'devices': [], 'errors': []}
    try:
        import usb.core
        import usb.util
        import usb.backend.libusb1
        import libusb_package
        backend = usb.backend.libusb1.get_backend(find_library=libusb_package.find_library)
        report['libusb_available'] = backend is not None
        if backend:
            report['libusb_devices'] = []
            for d in usb.core.find(find_all=True, idVendor=0x054c, backend=backend):
                row = {'vid': '054c', 'pid': f'{d.idProduct:04x}', 'known_camera_identity': f'{d.idProduct:04x}' in PIDS}
                try:
                    row['product'] = usb.util.get_string(d, d.iProduct) if d.iProduct else ''
                    row['interfaces'] = [{'class': i.bInterfaceClass, 'subclass': i.bInterfaceSubClass,
                        'protocol': i.bInterfaceProtocol, 'number': i.bInterfaceNumber} for config in d for i in config]
                except Exception as exc:
                    row['descriptor_error'] = repr(exc)
                finally:
                    usb.util.dispose_resources(d)
                report['libusb_devices'].append(row)
            if any(not row['known_camera_identity'] for row in report['libusb_devices']):
                report['usb_identity_note'] = '已列出所有 Sony USB 身份；未知 PID 不等于已确认的 A7C II。请核对设备名称、接口类型及海量存储模式。'
    except Exception as exc:
        report['errors'].append({'stage': 'libusb-enumeration', 'error': repr(exc)})
    report['note'] = '请先关闭「照片」和「图像捕捉」，仅推出相机对应的存储卷。'
    return report
