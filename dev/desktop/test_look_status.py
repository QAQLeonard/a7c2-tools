"""Exercise the combined fixed and extra status routes, with a synthetic current look."""
from pathlib import Path
import sys
import unittest

ROOT=Path(__file__).resolve().parents[2]


class StatusTests(unittest.TestCase):
    def test_status_routes(self):
        from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE
        from unicorn.arm64_const import (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X19,
                                         UC_ARM64_REG_PC, UC_ARM64_REG_NZCV)
        sys.path[:0]=[str(ROOT/'src/looks'),str(ROOT/'desktop-assets/native-looks')]
        try:
            from looktool.fixedlookscode import status_icons
            from ap_extra_look_menu import menu_hooks, status_gate_instructions
            from ap_extra_look_ui import labels
            from link_ap_extra_look_model import asm
        finally:
            del sys.path[:2]
        for slots,mask in ((count,bits) for count in range(7,19) for bits in range(64)):
            u=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
            for addr in (0x1b6b000,0x23e3000,0x4000000,0x4100000):
                u.mem_map(addr,4096)
            for addr,data in status_icons(mask).items():
                u.mem_write(addr,data)
            cursor=0x4000000
            def emit(lines):
                nonlocal cursor
                addr=cursor
                data=asm(lines(addr) if callable(lines) else lines,addr)
                u.mem_write(addr,data)
                cursor+=len(data)
                return addr
            report=menu_hooks(emit,{'a7look_model_register_menu':0x4000f00},
                {'menu_items':0,'current_look_callbacks':[],'current_look_callback':0},slots)
            status=report['seventh_status_icon_hook']
            u.mem_write(status['site'],asm([f'b {status["wrapper"]}'],status['site']))
            gate=emit(lambda address:labels(address,status_gate_instructions(slots-6)))
            selected=[0]
            requests=[]
            def current(cpu,*_):
                requests.append(cpu.reg_read(UC_ARM64_REG_X0))
                cpu.reg_write(UC_ARM64_REG_X0,selected[0])
            u.mem_write(0x1b6bb2c,asm(['ret'],0x1b6bb2c))
            u.hook_add(UC_HOOK_CODE,current,begin=0x1b6bb2c,end=0x1b6bb2c)
            for exit_at in (0x23e31e0,0x23e31f4,0x23e32fc):
                u.hook_add(UC_HOOK_CODE,lambda cpu,*_:cpu.emu_stop(),begin=exit_at,end=exit_at)
            def check(mode, stop, expected, *, visible=True):
                requests.clear()
                # Supply the native conditional branch outcome independently
                # of W1. During a transition the old menu ID can remain valid.
                flags=0x60000000 if visible else 0x80000000
                u.reg_write(UC_ARM64_REG_NZCV,flags)
                u.reg_write(UC_ARM64_REG_X0,0xface)
                u.reg_write(UC_ARM64_REG_X19,0x4100000)
                u.reg_write(UC_ARM64_REG_X1,mode)
                u.emu_start(gate,stop,count=150)
                context=(slots,mask,selected[0],focus,mode,visible)
                self.assertEqual(u.reg_read(UC_ARM64_REG_PC),stop,context)
                self.assertEqual(requests,[0x1d8] if visible else [],context)
                if not visible:
                    self.assertEqual(u.reg_read(UC_ARM64_REG_NZCV),flags,context)
                    self.assertEqual(u.reg_read(UC_ARM64_REG_X1),mode,context)
                if expected is not None:
                    self.assertEqual(u.reg_read(UC_ARM64_REG_X0),expected,context)
            def check_fallback():
                for mode in (1,0,2):
                    check(mode,0x23e32fc,0xface,visible=False)
                    check(mode,0x23e31e0,None)
            for focus in (0,0x5e4):
                u.mem_write(0x4100050,focus.to_bytes(4,'little'))
                for slot in [1,2,*range(3,slots+1),1,slots,2]:
                    if slot<=6:
                        selected[0]=0x7f8+slot-1
                        if not mask & (1 << (slot-1)):
                            check_fallback()
                            continue
                        icon=0x181a+13*(slot-1) if focus else 0x33a3+slot-1
                    else:
                        selected[0]=0x1532+slot-7
                        icon=0x1ea6+3*(slot-7) if focus else 0x3ec8+slot-7
                    for mode in (1,0,2):
                        # Visible -> inhibited (PP/Log) -> visible again.
                        check(mode,0x23e31f4,0x2000000+icon)
                        check(mode,0x23e32fc,0xface,visible=False)
                        check(mode,0x23e31f4,0x2000000+icon)
                for selected[0] in (0x7ec,0x7f7,0x7fe,0x1531,0x1532+slots-6,0xffffffff):
                    check_fallback()


if __name__=='__main__':
    unittest.main()
