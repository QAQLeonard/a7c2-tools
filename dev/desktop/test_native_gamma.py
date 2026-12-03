"""Compare the on-camera Gamma transform to the desktop builder on the same record."""
import os
import shutil
import subprocess

import pytest

from desktopapp.paths import ROOT
from looktool import photobasis
from test_photoformat import curve


@pytest.fixture(scope='module')
def native_gamma(tmp_path_factory):
    cc = shutil.which('cc')
    if os.name != 'posix' or not cc:
        pytest.skip('A POSIX host C compiler is required')
    work = tmp_path_factory.mktemp('native-gamma')
    source = work / 'gamma.c'
    source.write_text(r'''
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define API_FULL_NATIVE 1
static const unsigned cp_file_size = 0;
static int transfer(int fd, void *data, size_t size, long offset, int writing) { abort(); }
static int bad(const char *reason) { fputs(reason, stderr); return -1; }
static uint32_t get32(const unsigned char *p) { uint32_t n; memcpy(&n, p, 4); return n; }
static int get16(const unsigned char *p) { int16_t n; memcpy(&n, p, 2); return n; }
static void put32(unsigned char *p, uint32_t n) { memcpy(p, &n, 4); }
#include "full_look.h"
int main(int argc, char **argv) {
    unsigned char record[576];
    if (argc != 2 || fread(record, 1, sizeof record, stdin) != sizeof record) return 2;
    const int tone[3] = {atoi(argv[1]), 0, 0};
    if (full_curve(record, NULL, tone)) return 1;
    return fwrite(record, 1, sizeof record, stdout) == sizeof record ? 0 : 2;
}
''', encoding='ascii')
    binary = work / 'gamma'
    subprocess.run([cc, '-std=c11', '-I', str(ROOT / 'src/camera_api'), str(source),
                    '-o', str(binary)], check=True, timeout=30)
    return binary


@pytest.mark.parametrize('gain', [-1024, -1023, -128, 0, 1024])
def test_native_curve_endpoint_matches_desktop(native_gamma, gain):
    record = curve()
    result = subprocess.run([str(native_gamma), str(gain)], input=record,
                            capture_output=True, timeout=5)
    if gain == -1024:
        assert (result.returncode, result.stdout, result.stderr) == (1, b'', b'full-native-endpoint')
    else:
        assert result.returncode == 0
        assert result.stdout == photobasis.curve(record, (gain, 0, 0))
