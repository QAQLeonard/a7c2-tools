"""Compile and exercise Wi-Fi SSH daemon shutdown, signal and boot-script safety."""
import os
import shutil
import subprocess
import time

import pytest

from desktopapp import sshboot
from desktopapp.paths import ROOT


@pytest.fixture(scope='module')
def wifi_harness(tmp_path_factory):
    cc = shutil.which('cc')
    if os.name != 'posix' or not cc:
        pytest.skip('A POSIX host C compiler is required')
    work = tmp_path_factory.mktemp('wifi-ssh-harness')
    source = work / 'harness.c'
    source.write_text(r'''
#define WIFI_SSH_TEST 1
#define STOP_TERM_STEPS 6
#define STOP_KILL_STEPS 6
#define STOP_STEP_MS 20
#include "wifi_ssh.c"

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    int detached = !strcmp(argv[1], "detached-transaction");
    if (!strcmp(argv[1], "leader-exits") || !strcmp(argv[1], "stop-leader-first") || detached) {
        int ready[2], lifetime[2];
        if (pipe(ready) || pipe(lifetime)) return 3;
        pid_t child = fork();
        if (child < 0) return 3;
        if (!child) {
            if (setpgid(0, 0)) _exit(3);
            close(ready[0]);
            close(lifetime[0]);
            pid_t descendant = fork();
            if (descendant < 0) _exit(3);
            if (!descendant) {
                if (detached && setpgid(0, 0)) _exit(3);
                signal(SIGTERM, SIG_IGN);
                pid_t self = getpid();
                if (write(ready[1], &self, sizeof self) != sizeof self) _exit(3);
                close(ready[1]);
                for (;;) pause();
            }
            close(ready[1]);
            close(lifetime[1]);
            for (;;) pause();
        }
        close(ready[1]);
        close(lifetime[1]);
        pid_t descendant;
        if (read(ready[0], &descendant, sizeof descendant) != sizeof descendant) return 3;
        close(ready[0]);
        pid_t group = child;
        if (!strcmp(argv[1], "leader-exits")) {
            if (kill(child, SIGTERM)) return 3;
            for (int i = 0; i < 50 && !reap_child(&child); i++) {
                struct timespec brief = {0, 10000000L};
                nanosleep(&brief, NULL);
            }
        } else {
            stop_service(&child);
        }
        struct pollfd watch = {.fd = lifetime[0], .events = POLLIN};
        int polled = poll(&watch, 1, detached ? 0 : 500);
        int correct = detached ? polled == 0 : polled == 1 && (watch.revents & POLLHUP);
        close(lifetime[0]);
        if (detached) kill(descendant, SIGKILL);
        if (!correct) kill(-group, SIGKILL);
        return correct && child == 0 ? 0 : 4;
    }
    if (!strcmp(argv[1], "stop-stubborn")) {
        pid_t child = fork();
        if (child < 0) return 3;
        if (!child) {
            setpgid(0, 0);
            signal(SIGTERM, SIG_IGN);
            pid_t grand = fork();
            if (!grand) {
                signal(SIGTERM, SIG_IGN);
                for (;;) pause();
            }
            for (;;) pause();
        }
        setpgid(child, child);
        struct timespec brief = {0, 50000000L};
        nanosleep(&brief, NULL);
        stop_service(&child);
        if (child != 0) return 4;
        return 0;
    }
    if (!strcmp(argv[1], "stop-polite")) {
        pid_t child = fork();
        if (child < 0) return 3;
        if (!child) {
            setpgid(0, 0);
            for (;;) pause();
        }
        setpgid(child, child);
        struct timespec brief = {0, 30000000L};
        nanosleep(&brief, NULL);
        stop_service(&child);
        return child == 0 ? 0 : 4;
    }
    if (!strcmp(argv[1], "stop-detached-session")) {
        pid_t child = fork();
        if (child < 0) return 3;
        if (!child) {
            setsid();
            signal(SIGTERM, SIG_IGN);
            for (;;) pause();
        }
        struct timespec brief = {0, 40000000L};
        nanosleep(&brief, NULL);
        stop_service(&child);
        return child == 0 ? 0 : 4;
    }
    if (!strcmp(argv[1], "wake-before-poll")) {
        if (open_wake_pipe()) return 3;
        struct sigaction stop_act = {.sa_handler = stop_signal};
        sigemptyset(&stop_act.sa_mask);
        sigaction(SIGTERM, &stop_act, NULL);
        raise(SIGTERM);
        struct pollfd pfd = {.fd = wake_pipe[0], .events = POLLIN};
        int r = poll(&pfd, 1, 2000);
        int ok = (r == 1) && (pfd.revents & POLLIN) && quitting == 1;
        drain_wake();
        close(wake_pipe[0]);
        close(wake_pipe[1]);
        return ok ? 0 : 4;
    }
    if (!strcmp(argv[1], "reap-sigchld")) {
        if (open_wake_pipe()) return 3;
        struct sigaction chld_act = {.sa_handler = child_signal, .sa_flags = SA_NOCLDSTOP};
        sigemptyset(&chld_act.sa_mask);
        sigaction(SIGCHLD, &chld_act, NULL);
        pid_t child = fork();
        if (child < 0) return 3;
        if (!child) _exit(0);
        struct pollfd pfd = {.fd = wake_pipe[0], .events = POLLIN};
        int r;
        do { r = poll(&pfd, 1, 2000); } while (r < 0 && errno == EINTR);
        drain_wake();
        pid_t reaped = waitpid(child, NULL, WNOHANG);
        close(wake_pipe[0]);
        close(wake_pipe[1]);
        return (r == 1 && child_changed == 1 && reaped == child) ? 0 : 4;
    }
    if (!strcmp(argv[1], "wifi-address")) {
        char addr[INET_ADDRSTRLEN];
        wifi_address(addr, sizeof(addr));
        return 0;
    }
    return 2;
}
''', encoding='ascii')
    binary = work / 'wifi-harness'
    done = subprocess.run([cc, '-std=c11', '-Wall', '-Wextra', '-Wno-unused-function', '-Werror',
                           '-I', str(ROOT / 'src/camera_api'), str(source), '-o', str(binary)],
                          capture_output=True, text=True, timeout=30)
    assert done.returncode == 0, done.stderr
    return binary


def test_stop_service_escalates_sigkill_for_sigterm_ignoring_group(wifi_harness):
    started = time.monotonic()
    result = subprocess.run([str(wifi_harness), 'stop-stubborn'], capture_output=True, timeout=5)
    elapsed = time.monotonic() - started
    assert result.returncode == 0
    assert elapsed < 2.0


def test_stop_service_reaps_polite_child_promptly(wifi_harness):
    started = time.monotonic()
    result = subprocess.run([str(wifi_harness), 'stop-polite'], capture_output=True, timeout=5)
    elapsed = time.monotonic() - started
    assert result.returncode == 0
    assert elapsed < 1.0


@pytest.mark.parametrize('case', ['leader-exits', 'stop-leader-first'])
def test_listener_exit_also_stops_its_remaining_session_processes(wifi_harness, case):
    result = subprocess.run([str(wifi_harness), case], capture_output=True, timeout=5)
    assert result.returncode == 0


def test_listener_shutdown_preserves_detached_transaction(wifi_harness):
    result = subprocess.run([str(wifi_harness), 'detached-transaction'], capture_output=True, timeout=5)
    assert result.returncode == 0


def test_stop_service_kills_child_even_if_it_detached_session(wifi_harness):
    started = time.monotonic()
    result = subprocess.run([str(wifi_harness), 'stop-detached-session'], capture_output=True, timeout=5)
    elapsed = time.monotonic() - started
    assert result.returncode == 0
    assert elapsed < 2.0


def test_signal_delivered_before_poll_wakes_without_hanging(wifi_harness):
    result = subprocess.run([str(wifi_harness), 'wake-before-poll'], capture_output=True, timeout=5)
    assert result.returncode == 0


def test_exited_child_wakes_poll_and_is_reaped_immediately(wifi_harness):
    result = subprocess.run([str(wifi_harness), 'reap-sigchld'], capture_output=True, timeout=5)
    assert result.returncode == 0


def test_boot_script_unlinks_stale_dropbear_and_authorized_keys():
    lines = sshboot.BOOT.splitlines()
    rm_idx = next(i for i, line in enumerate(lines)
                  if 'rm -f' in line
                  and '"$session/dropbear"' in line
                  and '"$session/hostkey"' in line
                  and '"$session/password.hash"' in line
                  and '"$session/authorized_keys"' in line)
    cp_idx = next(i for i, line in enumerate(lines) if 'cp "$source/dropbear"' in line)
    assert rm_idx < cp_idx
    assert any('chmod 600 "$session/authorized_keys"' in line for line in lines)


def test_stop_service_cleans_up_tmp_wbshd_session_files(tmp_path):
    cc = shutil.which('cc')
    if os.name != 'posix' or not cc:
        pytest.skip('A POSIX host C compiler is required')
    state_root = tmp_path / 'tmp_wbshd'
    session = state_root / 'a7c2-ssh-boot'
    session.mkdir(parents=True)
    for name in ('dropbear', 'hostkey', 'password.hash', 'authorized_keys', 'dropbear.pid'):
        (session / name).write_bytes(b'fixture')
    source = tmp_path / 'cleanup_harness.c'
    source.write_text(
        '#define WIFI_SSH_TEST 1\n'
        f'#define STATE_ROOT "{state_root.as_posix()}"\n'
        '#define STOP_TERM_STEPS 4\n'
        '#define STOP_KILL_STEPS 4\n'
        '#define STOP_STEP_MS 10\n'
        '#include "wifi_ssh.c"\n'
        'int main(void) {\n'
        '    pid_t child = fork();\n'
        '    if (child < 0) return 3;\n'
        '    if (!child) { setpgid(0, 0); for (;;) pause(); }\n'
        '    setpgid(child, child);\n'
        '    struct timespec brief = {0, 20000000L};\n'
        '    nanosleep(&brief, NULL);\n'
        '    stop_service(&child);\n'
        '    return child == 0 ? 0 : 4;\n'
        '}\n',
        encoding='ascii',
    )
    binary = tmp_path / 'cleanup-harness'
    done = subprocess.run([cc, '-std=c11', '-Wall', '-Wextra', '-Wno-unused-function', '-Werror',
                           '-I', str(ROOT / 'src/camera_api'), str(source), '-o', str(binary)],
                          capture_output=True, text=True, timeout=30)
    assert done.returncode == 0, done.stderr
    res = subprocess.run([str(binary)], capture_output=True, timeout=5)
    assert res.returncode == 0
    assert not session.exists()


def test_reap_child_cleans_up_tmp_wbshd_on_unexpected_exit(tmp_path):
    cc = shutil.which('cc')
    if os.name != 'posix' or not cc:
        pytest.skip('A POSIX host C compiler is required')
    state_root = tmp_path / 'tmp_wbshd'
    session = state_root / 'a7c2-ssh-boot'
    session.mkdir(parents=True)
    for name in ('dropbear', 'hostkey', 'password.hash', 'authorized_keys', 'dropbear.pid'):
        (session / name).write_bytes(b'fixture')
    source = tmp_path / 'reap_harness.c'
    source.write_text(
        '#define WIFI_SSH_TEST 1\n'
        f'#define STATE_ROOT "{state_root.as_posix()}"\n'
        '#include "wifi_ssh.c"\n'
        'int main(void) {\n'
        '    pid_t child = fork();\n'
        '    if (child < 0) return 3;\n'
        '    if (!child) _exit(1);\n'
        '    struct timespec brief = {0, 30000000L};\n'
        '    nanosleep(&brief, NULL);\n'
        '    int reaped = reap_child(&child);\n'
        '    return (reaped == 1 && child == 0) ? 0 : 4;\n'
        '}\n',
        encoding='ascii',
    )
    binary = tmp_path / 'reap-harness'
    done = subprocess.run([cc, '-std=c11', '-Wall', '-Wextra', '-Wno-unused-function', '-Werror',
                           '-I', str(ROOT / 'src/camera_api'), str(source), '-o', str(binary)],
                          capture_output=True, text=True, timeout=30)
    assert done.returncode == 0, done.stderr
    res = subprocess.run([str(binary)], capture_output=True, timeout=5)
    assert res.returncode == 0
    assert not session.exists()


def test_detach_daemon_closes_inherited_fds_and_chdirs_root(tmp_path):
    cc = shutil.which('cc')
    if os.name != 'posix' or not cc:
        pytest.skip('A POSIX host C compiler is required')
    source = tmp_path / 'detach_harness.c'
    source.write_text(
        '#define WIFI_SSH_TEST 1\n'
        '#include "wifi_ssh.c"\n'
        'int main(void) {\n'
        '    int p[2];\n'
        '    if (pipe(p) != 0) return 3;\n'
        '    int extra = p[0] > 2 ? p[0] : p[1];\n'
        '    detach_daemon();\n'
        '    char cwd[128] = {0};\n'
        '    if (!getcwd(cwd, sizeof(cwd)) || strcmp(cwd, "/") != 0) return 4;\n'
        '    errno = 0;\n'
        '    if (fcntl(extra, F_GETFD) != -1 || errno != EBADF) return 5;\n'
        '    return 0;\n'
        '}\n',
        encoding='ascii',
    )
    binary = tmp_path / 'detach-harness'
    done = subprocess.run([cc, '-std=c11', '-Wall', '-Wextra', '-Wno-unused-function', '-Werror',
                           '-I', str(ROOT / 'src/camera_api'), str(source), '-o', str(binary)],
                          capture_output=True, text=True, timeout=30)
    assert done.returncode == 0, done.stderr
    res = subprocess.run([str(binary)], cwd=str(tmp_path), capture_output=True, timeout=5)
    assert res.returncode == 0
