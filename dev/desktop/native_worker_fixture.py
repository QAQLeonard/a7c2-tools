"""Run an AArch64 worker with all syscalls supplied by an offline test."""
import struct

import pytest


def run_worker(path, syscall):
    unicorn = pytest.importorskip('unicorn')
    elf_file = pytest.importorskip('elftools.elf.elffile')
    from unicorn import arm64_const as regs

    base, stack, stop = 0x10000000, 0x20000000, 0x30000000
    cpu = unicorn.Uc(unicorn.UC_ARCH_ARM64, unicorn.UC_MODE_ARM)
    cpu.mem_map(base, 0x100000)
    cpu.mem_map(stack, 0x10000)
    cpu.mem_map(stop, 0x1000)
    with path.open('rb') as stream:
        elf = elf_file.ELFFile(stream)
        for segment in elf.iter_segments():
            if segment['p_type'] == 'PT_LOAD' and segment['p_filesz']:
                cpu.mem_write(base + segment['p_vaddr'], segment.data())
        relocations = elf.get_section_by_name('.rela.dyn')
        if relocations is not None:
            for row in relocations.iter_relocations():
                assert row['r_info_type'] == 1027 and row['r_info_sym'] == 0
                cpu.mem_write(base + row['r_offset'], struct.pack('<Q', base + row['r_addend']))
        init = next(tag.entry.d_val for tag in elf.get_section_by_name('.dynamic').iter_tags()
                    if tag.entry.d_tag == 'DT_INIT')
    cpu.reg_write(regs.UC_ARM64_REG_SP, stack + 0x10000)
    cpu.reg_write(regs.UC_ARM64_REG_X30, stop)
    cpu.reg_write(regs.UC_ARM64_REG_CPACR_EL1, 0x300000)

    def call(uc, _number, _data):
        op = uc.reg_read(regs.UC_ARM64_REG_X8)
        args = [uc.reg_read(reg) for reg in (regs.UC_ARM64_REG_X0, regs.UC_ARM64_REG_X1,
                                          regs.UC_ARM64_REG_X2, regs.UC_ARM64_REG_X3)]
        result = syscall(uc, op, args)
        uc.reg_write(regs.UC_ARM64_REG_X0, result & ((1 << 64) - 1))

    cpu.hook_add(unicorn.UC_HOOK_INTR, call)
    cpu.emu_start(base + init, stop, count=500_000)
    assert cpu.reg_read(regs.UC_ARM64_REG_PC) == stop
