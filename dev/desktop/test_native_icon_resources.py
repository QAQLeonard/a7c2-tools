"""Compile the invocation-only icon code against synthetic local banks."""
import os
import shutil
import subprocess

import pytest

from desktopapp import iconresources, menuicons
from desktopapp.paths import ROOT
from looktool import iconfile
from test_menu_icons import bank


HARNESS = r'''
#define _GNU_SOURCE
#define API_MENU_ICONS 1
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static const char *root;
static const char *icon_names[] = {"image_00_32_IPSX.uxc", "image_01_32_IPSX.uxc",
                                  "image_00_23_IPSX.uxc", "image_01_23_IPSX.uxc"};
static unsigned writes;

static int bad(const char *reason) {
    fprintf(stderr, "%s\n", reason);
    return -1;
}
static uint32_t get32(const unsigned char *p) {
    return p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}
static void put32(unsigned char *p, uint32_t value) {
    for (unsigned i = 0; i < 4; i++) p[i] = (unsigned char)(value >> (8 * i));
}
static int transfer(int fd, void *data, size_t size, off_t offset, int writing) {
    ssize_t n = writing ? pwrite(fd, data, size, offset) : pread(fd, data, size, offset);
    return n == (ssize_t)size ? 0 : bad("transfer");
}
static int replace_bytes(int fd, off_t offset, const void *data, size_t size) {
    writes++;
    return transfer(fd, (void *)data, size, offset, 1);
}
struct edit {off_t at; const void *data; size_t size;};
static int replace_ordered(int fd, const struct edit *rows, unsigned count) {
    for (unsigned i = 0; i < count; i++)
        if (replace_bytes(fd, rows[i].at, rows[i].data, rows[i].size)) return -1;
    return 0;
}

#include "look_icons.h"

int main(int argc, char **argv) {
    if (argc != 2) return 2;
    root = argv[1];
    unsigned char masks[I_MASK_BYTES];
    memset(masks, 255, sizeof masks);
    icon_masks = masks;
    int failed = icons_prepare(2);
    unsigned snapshots = 0, append_buffers = 0;
    for (unsigned i = 0; i < 4; i++) {
        snapshots += icon_banks[i].before != NULL;
        append_buffers += icon_banks[i].after != NULL;
    }
    if (!failed) failed = icons_publish();
    printf("%u %u %u\n", snapshots, append_buffers, writes);
    icons_close();
    return failed != 0;
}
'''


@pytest.fixture(scope='module')
def native_icon_command(tmp_path_factory):
    compiler = shutil.which('cc')
    if os.name != 'posix' or compiler is None:
        pytest.skip('Requires a host C compiler with POSIX file operations')
    work = tmp_path_factory.mktemp('native-icons')
    source = work / 'icon_harness.c'
    source.write_text(HARNESS, encoding='utf-8')
    binary = work / 'icon_harness'
    subprocess.run([compiler, '-std=c99', '-I', str(ROOT / 'src/camera_api'),
                    str(source), '-o', str(binary)], check=True, timeout=30)
    return binary


@pytest.mark.parametrize('change_first', [False, True])
def test_native_icon_preflight_retains_only_changed_banks(tmp_path, native_icon_command, change_first):
    folder = tmp_path / 'usr/share/app'
    folder.mkdir(parents=True)
    white = iconfile.from_mask(bytes([255]) * 494)
    inputs = {}
    for index, name in enumerate(iconresources.NAMES):
        group = index % 2
        original = bank(group=group, all_views=True)
        matching, _ = menuicons.replace(original, {2: white}, group=group, all_views=True)
        initial = original if change_first and index == 0 else matching
        inputs[name] = initial + b'X'
        (folder / name).write_bytes(inputs[name])

    output = subprocess.run([str(native_icon_command), str(tmp_path)], check=True,
                            capture_output=True, text=True, timeout=10)

    assert output.stdout.split() == (['1', '1', '4'] if change_first else ['0', '0', '0'])
    for index, name in enumerate(iconresources.NAMES):
        actual = (folder / name).read_bytes()
        if change_first and index == 0:
            assert actual != inputs[name]
            assert actual[len(inputs[name]) - 1:len(inputs[name])] == b'X'
        else:
            assert actual == inputs[name]
