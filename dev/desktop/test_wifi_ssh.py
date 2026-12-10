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
    if (!strcmp(argv[1], "restart-backoff")) {
        int delay = RETRY_INITIAL_MS;
        int64_t now = 10000;
        for (int expected = RETRY_INITIAL_MS; expected < RETRY_MAX_MS; expected *= 2)
            if (retry_listener(now, &delay) != now + expected) return 5;
        if (retry_listener(now, &delay) != now + RETRY_MAX_MS) return 6;
        return retry_listener(now, &delay) == now + RETRY_MAX_MS ? 0 : 7;
    }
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


def test_boot_script_sets_idle_timeout_without_keepalives():
    assert '-K 0 -I 300' in sshboot.BOOT
    assert '-I 0' not in sshboot.BOOT


def test_listener_restart_backoff_is_bounded(wifi_harness):
    done = subprocess.run([str(wifi_harness), 'restart-backoff'], capture_output=True, timeout=5)
    assert done.returncode == 0, done.stderr


@pytest.fixture(scope='module')
def wifi_refresh_harness(tmp_path_factory):
    cc = shutil.which('cc')
    if os.name != 'posix' or not cc:
        pytest.skip('A POSIX host C compiler is required')
    work = tmp_path_factory.mktemp('wifi-refresh-harness')
    source = work / 'harness.c'
    source.write_text(r'''
#define WIFI_SSH_TEST 1
#define getifaddrs fake_getifaddrs
#define freeifaddrs fake_freeifaddrs
#define if_nametoindex fake_if_nametoindex
#define clock_gettime fake_clock_gettime
#define poll fake_poll
#define fork fake_fork
#define setpgid fake_setpgid
#define waitid fake_waitid
#define waitpid fake_waitpid
#define kill fake_kill
#include "wifi_ssh.c"
#include <assert.h>

enum {BOOT_FAILURE, ACTIVE_FAILURE, ADDRESS_LOST};
static int scenario, queries, polls, started, stopped;
static int64_t time_ms = 10000;
static struct sockaddr_in wifi_addr;
static struct ifaddrs wifi;

int fake_getifaddrs(struct ifaddrs **result) {
    int sample = queries++;
    *result = NULL;
    if ((scenario == BOOT_FAILURE && sample == 0) || (scenario == ACTIVE_FAILURE && sample == 1)) {
        errno = EIO;
        return -1;
    }
    if (scenario != ADDRESS_LOST || sample != 1) *result = &wifi;
    return 0;
}
void fake_freeifaddrs(struct ifaddrs *entry) { (void)entry; }
unsigned fake_if_nametoindex(const char *name) { assert(!strcmp(name, "wlan0")); return 5; }
int fake_clock_gettime(clockid_t clock, struct timespec *ts) {
    assert(clock == CLOCK_MONOTONIC);
    ts->tv_sec = time_ms / 1000;
    ts->tv_nsec = time_ms % 1000 * 1000000;
    return 0;
}
pid_t fake_fork(void) { started++; return 500; }
int fake_setpgid(pid_t pid, pid_t group) { assert(pid == 500 && group == pid); return 0; }
int fake_waitid(idtype_t type, id_t pid, siginfo_t *info, int opts) {
    assert(type == P_PID && pid == 500 && opts == (WEXITED | WNOHANG | WNOWAIT));
    info->si_pid = stopped ? 500 : 0;
    return 0;
}
pid_t fake_waitpid(pid_t pid, int *status, int opts) {
    (void)status;
    assert(pid == 500 && stopped && opts == WNOHANG);
    return pid;
}
int fake_kill(pid_t pid, int sig) {
    assert(pid == -500);
    if (sig == SIGTERM) stopped++;
    return 0;
}
int fake_poll(struct pollfd *fds, nfds_t count, int timeout) {
    assert(count == 2);  /* The synthetic child acknowledges stop immediately. */
    int step = polls++;
    if (scenario != BOOT_FAILURE && step == 0) {
        assert(timeout == -1 && started == 1 && stopped == 0);
        fds[0].revents = POLLIN;
        return 1;
    }
    if ((scenario == BOOT_FAILURE && step == 0) || (scenario == ACTIVE_FAILURE && step == 1)) {
        assert(timeout == RETRY_INITIAL_MS && stopped == 0);
        assert(started == (scenario == ACTIVE_FAILURE));
        time_ms += timeout;
        return 0;
    }
    assert(timeout == -1 && started == 1 && stopped == (scenario == ADDRESS_LOST));
    raise(SIGTERM);
    return 0;
}

int main(int argc, char **argv) {
    assert(argc == 2);
    scenario = argv[1][0] == 'b' ? BOOT_FAILURE : argv[1][0] == 'a' ? ACTIVE_FAILURE : ADDRESS_LOST;
    wifi_addr.sin_family = AF_INET;
    assert(inet_pton(AF_INET, "192.0.2.8", &wifi_addr.sin_addr) == 1);
    wifi.ifa_addr = (struct sockaddr *)&wifi_addr;
    wifi.ifa_name = "wlan0";
    wifi.ifa_flags = IFF_UP | IFF_RUNNING;
    int link[2];
    assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, link) == 0);
    assert(open_wake_pipe() == 0);
    if (scenario != BOOT_FAILURE) {
        struct nlmsghdr address_event = {sizeof(address_event), RTM_NEWADDR, 0, 0, 0};
        assert(write(link[1], &address_event, sizeof(address_event)) == sizeof(address_event));
    }
    assert(supervise_listener(link[0], -1));
    assert(queries == (scenario == ACTIVE_FAILURE ? 3 : 2));
    assert(stopped == 1);
    return 0;
}
''', encoding='ascii')
    binary = work / 'wifi-refresh-harness'
    done = subprocess.run([cc, '-std=c11', '-Wall', '-Wextra', '-Wno-unused-function', '-Werror',
                           f'-DSTATE_ROOT="{work}"', '-I', str(ROOT / 'src/camera_api'),
                           str(source), '-o', str(binary)], capture_output=True, text=True, timeout=30)
    assert done.returncode == 0, done.stderr
    return binary


@pytest.mark.parametrize('case', ['boot-query-failure', 'active-query-failure', 'confirmed-address-loss'])
def test_wifi_address_refresh_distinguishes_query_failure_from_disconnection(wifi_refresh_harness, case):
    result = subprocess.run([str(wifi_refresh_harness), case], capture_output=True, text=True, timeout=5)
    assert result.returncode == 0, result.stderr


def test_netlink_filter_suppresses_chatter_and_catches_real_transitions(tmp_path):
    cc = shutil.which('cc')
    if os.name != 'posix' or not cc:
        pytest.skip('A POSIX host C compiler is required')
    source = tmp_path / 'netlink_filter_harness.c'
    source.write_text(r'''
#define WIFI_SSH_TEST 1
#include "wifi_ssh.c"
static size_t append_link(unsigned char *dst, size_t off, unsigned short type, int idx, unsigned flags) {
    struct nlmsghdr nh = {0};
    struct ifinfomsg ifi = {0};
    nh.nlmsg_len = (unsigned)(sizeof(nh) + sizeof(ifi));
    nh.nlmsg_type = type;
    ifi.ifi_index = idx;
    ifi.ifi_flags = flags;
    memcpy(dst + off, &nh, sizeof(nh));
    memcpy(dst + off + sizeof(nh), &ifi, sizeof(ifi));
    return off + ((nh.nlmsg_len + 3U) & ~3U);
}
static size_t append_addr(unsigned char *dst, size_t off, unsigned short type, unsigned idx) {
    struct nlmsghdr nh = {0};
    struct ifaddrmsg ifa = {0};
    nh.nlmsg_len = (unsigned)(sizeof(nh) + sizeof(ifa));
    nh.nlmsg_type = type;
    ifa.ifa_index = idx;
    memcpy(dst + off, &nh, sizeof(nh));
    memcpy(dst + off + sizeof(nh), &ifa, sizeof(ifa));
    return off + ((nh.nlmsg_len + 3U) & ~3U);
}
int main(void) {
    unsigned char buf[256];
    size_t n;
    /* 1. Loopback link chatter ignored whether active or idle. */
    n = append_link(buf, 0, RTM_NEWLINK, 1, IFF_LOOPBACK | IFF_UP | IFF_RUNNING);
    if (netlink_needs_refresh(buf, n, 0, 0) != 0) return 10;
    if (netlink_needs_refresh(buf, n, 1, 5) != 0) return 11;
    /* 2. Active Wi-Fi UP+RUNNING RTM_NEWLINK (bcmdhd scan/RSSI chatter) ignored. */
    n = append_link(buf, 0, RTM_NEWLINK, 5, IFF_UP | IFF_RUNNING);
    if (netlink_needs_refresh(buf, n, 1, 5) != 0) return 12;
    /* 3. Active Wi-Fi link down triggers refresh; unrelated interface down ignored. */
    n = append_link(buf, 0, RTM_NEWLINK, 5, IFF_UP);
    if (netlink_needs_refresh(buf, n, 1, 5) != 1) return 13;
    n = append_link(buf, 0, RTM_NEWLINK, 7, IFF_UP);
    if (netlink_needs_refresh(buf, n, 1, 5) != 0) return 14;
    /* 4. Inactive daemon ignores down link, wakes on UP+RUNNING link. */
    n = append_link(buf, 0, RTM_NEWLINK, 5, IFF_UP);
    if (netlink_needs_refresh(buf, n, 0, 0) != 0) return 15;
    n = append_link(buf, 0, RTM_NEWLINK, 5, IFF_UP | IFF_RUNNING);
    if (netlink_needs_refresh(buf, n, 0, 0) != 1) return 16;
    /* 5. RTM_DELLINK / RTM_DELADDR only trigger for active interface (or unknown ifindex). */
    n = append_link(buf, 0, RTM_DELLINK, 5, 0);
    if (netlink_needs_refresh(buf, n, 1, 5) != 1) return 17;
    if (netlink_needs_refresh(buf, n, 1, 7) != 0) return 18;
    if (netlink_needs_refresh(buf, n, 0, 0) != 0) return 19;
    n = append_addr(buf, 0, RTM_DELADDR, 5);
    if (netlink_needs_refresh(buf, n, 1, 5) != 1) return 20;
    if (netlink_needs_refresh(buf, n, 1, 7) != 0) return 21;
    if (netlink_needs_refresh(buf, n, 1, 0) != 1) return 22;
    /* 6. RTM_NEWADDR always refreshes; NLMSG_NOOP/DONE ignored. */
    n = append_addr(buf, 0, RTM_NEWADDR, 5);
    if (netlink_needs_refresh(buf, n, 0, 0) != 1) return 23;
    struct nlmsghdr noop = {(unsigned)sizeof(noop), NLMSG_NOOP, 0, 0, 0};
    memcpy(buf, &noop, sizeof(noop));
    if (netlink_needs_refresh(buf, sizeof(noop), 1, 5) != 0) return 24;
    /* 7. Multi-message batch catches second actionable event after chatter. */
    n = append_link(buf, 0, RTM_NEWLINK, 5, IFF_UP | IFF_RUNNING);
    n = append_addr(buf, n, RTM_DELADDR, 5);
    if (netlink_needs_refresh(buf, n, 1, 5) != 1) return 25;
    /* 8. Truncated/malformed frames fail safe to refresh. */
    if (netlink_needs_refresh(buf, 4, 1, 5) != 1) return 26;
    struct nlmsghdr bad = {9999U, RTM_NEWLINK, 0, 0, 0};
    memcpy(buf, &bad, sizeof(bad));
    if (netlink_needs_refresh(buf, sizeof(bad), 1, 5) != 1) return 27;
    return 0;
}
''', encoding='ascii')
    binary = tmp_path / 'netlink-filter-harness'
    done = subprocess.run([cc, '-std=c11', '-Wall', '-Wextra', '-Wno-unused-function', '-Werror',
                           '-I', str(ROOT / 'src/camera_api'), str(source), '-o', str(binary)],
                          capture_output=True, text=True, timeout=30)
    assert done.returncode == 0, done.stderr
    res = subprocess.run([str(binary)], capture_output=True, timeout=5)
    assert res.returncode == 0, f'failed check {res.returncode}'


def test_wait_child_bounded_wakes_on_sigchld_before_step_expires(tmp_path):
    cc = shutil.which('cc')
    if os.name != 'posix' or not cc:
        pytest.skip('A POSIX host C compiler is required')
    source = tmp_path / 'wait_pipe_harness.c'
    source.write_text(r'''
#define WIFI_SSH_TEST 1
#define STOP_TERM_STEPS 4
#define STOP_KILL_STEPS 2
#define STOP_STEP_MS 500
#include "wifi_ssh.c"
int main(void) {
    if (open_wake_pipe()) return 3;
    struct sigaction chld_act = {0};
    chld_act.sa_handler = child_signal;
    chld_act.sa_flags = SA_NOCLDSTOP;
    sigaction(SIGCHLD, &chld_act, NULL);
    pid_t child = fork();
    if (child < 0) return 4;
    if (!child) {
        setpgid(0, 0);
        for (;;) pause();
    }
    setpgid(child, child);
    struct timespec brief = {0, 15000000L};
    nanosleep(&brief, NULL);
    /* Time stop_service() itself: process launch latency (for example the
       first-run code assessment of a new binary on macOS) is not under test. */
    int64_t started = monotonic_ms();
    stop_service(&child);
    int64_t elapsed = monotonic_ms() - started;
    close(wake_pipe[0]);
    close(wake_pipe[1]);
    printf("elapsed_ms=%lld\n", (long long)elapsed);
    if (child != 0) return 5;
    return started < 0 || elapsed >= 350 ? 6 : 0;
}
''', encoding='ascii')
    binary = tmp_path / 'wait-pipe-harness'
    done = subprocess.run([cc, '-std=c11', '-Wall', '-Wextra', '-Wno-unused-function', '-Werror',
                           '-I', str(ROOT / 'src/camera_api'), str(source), '-o', str(binary)],
                          capture_output=True, text=True, timeout=30)
    assert done.returncode == 0, done.stderr
    res = subprocess.run([str(binary)], capture_output=True, text=True, timeout=5)
    assert res.returncode == 0, f'expected fast SIGCHLD wake via pipe: {res.stdout.strip()}'


def test_bootmode_gate_allows_norm_and_missing_but_blocks_non_norm(tmp_path):
    cc = shutil.which('cc')
    if os.name != 'posix' or not cc:
        pytest.skip('A POSIX host C compiler is required')
    mode_file = tmp_path / 'upm_bootmode'
    missing_file = tmp_path / 'missing_bootmode'
    source = tmp_path / 'bootmode_harness.c'
    source.write_text(
        '#define WIFI_SSH_TEST 1\n'
        f'#define BOOTMODE_PATH "{mode_file.as_posix()}"\n'
        '#include "wifi_ssh.c"\n'
        'int main(int argc, char **argv) {\n'
        '    if (argc < 2) return 2;\n'
        '    return bootmode_allows_path(argv[1]) ? 0 : 1;\n'
        '}\n',
        encoding='ascii',
    )
    binary = tmp_path / 'bootmode-harness'
    done = subprocess.run([cc, '-std=c11', '-Wall', '-Wextra', '-Wno-unused-function', '-Werror',
                           '-I', str(ROOT / 'src/camera_api'), str(source), '-o', str(binary)],
                          capture_output=True, text=True, timeout=30)
    assert done.returncode == 0, done.stderr

    for content, expected_rc in (
        ('NORM', 0),
        ('NORM\n', 0),
        ('NORM\r\n', 0),
        ('USB_CHARGE\n', 1),
        ('ADJUST\n', 1),
        ('BIS\n', 1),
        ('UPDT\n', 1),
        ('', 1),
        ('NORMAL\n', 1),
        ('NORM ' + 'X' * 40 + '\n', 1),
    ):
        mode_file.write_text(content, encoding='ascii')
        res = subprocess.run([str(binary), str(mode_file)], capture_output=True, timeout=5)
        assert res.returncode == expected_rc, f'bootmode {content!r} returned {res.returncode}'

    # Non-Sony Linux test namespaces without /proc/udm/upm_bootmode remain allowed.
    res = subprocess.run([str(binary), str(missing_file)], capture_output=True, timeout=5)
    assert res.returncode == 0


def test_wait_child_bounded_does_not_busy_spin_on_closed_wake_pipe_or_spurious_writes(tmp_path):
    cc = shutil.which('cc')
    if os.name != 'posix' or not cc:
        pytest.skip('A POSIX host C compiler is required')
    source = tmp_path / 'wait_deadline_harness.c'
    source.write_text(r'''
#define WIFI_SSH_TEST 1
#define STOP_TERM_STEPS 6
#define STOP_KILL_STEPS 2
#define STOP_STEP_MS 40
#include "wifi_ssh.c"
static long long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000LL + ts.tv_nsec / 1000000LL;
}
int main(int argc, char **argv) {
    if (argc < 2) return 2;
    if (open_wake_pipe()) return 3;
    pid_t child = fork();
    if (child < 0) return 4;
    if (!child) {
        setpgid(0, 0);
        signal(SIGTERM, SIG_IGN);
        for (;;) pause();
    }
    setpgid(child, child);
    struct timespec brief = {0, 15000000L};
    nanosleep(&brief, NULL);
    pid_t writer = 0;
    if (!strcmp(argv[1], "closed-writer")) {
        close(wake_pipe[1]);
        wake_pipe[1] = -1;
    } else if (!strcmp(argv[1], "spurious-writes")) {
        writer = fork();
        if (writer == 0) {
            for (int i = 0; i < 10; i++) {
                wake_write();
                struct timespec t = {0, 5000000L};
                nanosleep(&t, NULL);
            }
            _exit(0);
        }
    }
    long long started = now_ms();
    int r = wait_child_bounded(&child, STOP_TERM_STEPS);
    long long elapsed = now_ms() - started;
    if (writer > 0) waitpid(writer, NULL, 0);
    kill(-child, SIGKILL);
    waitpid(child, NULL, 0);
    close(wake_pipe[0]);
    if (wake_pipe[1] >= 0) close(wake_pipe[1]);
    if (r != 0) return 5;
    /* 6 * 40ms = 240ms deadline; busy-spin or dropped steps return well below 180ms. */
    if (elapsed < 180) {
        fprintf(stderr, "elapsed=%lldms\n", elapsed);
        return 6;
    }
    return 0;
}
''', encoding='ascii')
    binary = tmp_path / 'wait-deadline-harness'
    done = subprocess.run([cc, '-std=c11', '-Wall', '-Wextra', '-Wno-unused-function', '-Werror',
                           '-I', str(ROOT / 'src/camera_api'), str(source), '-o', str(binary)],
                          capture_output=True, text=True, timeout=30)
    assert done.returncode == 0, done.stderr

    for mode in ('closed-writer', 'spurious-writes'):
        res = subprocess.run([str(binary), mode], capture_output=True, text=True, timeout=5)
        assert res.returncode == 0, f'{mode} rc={res.returncode} stderr={res.stderr}'


def test_wait_child_bounded_reaps_immediately_on_pollin_pollhup(tmp_path):
    cc = shutil.which('cc')
    if os.name != 'posix' or not cc:
        pytest.skip('A POSIX host C compiler is required')
    source = tmp_path / 'wait_hup_harness.c'
    source.write_text(r'''
#define WIFI_SSH_TEST 1
#define STOP_TERM_STEPS 4
#define STOP_KILL_STEPS 2
#define STOP_STEP_MS 400
#include "wifi_ssh.c"
static long long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000LL + ts.tv_nsec / 1000000LL;
}
int main(void) {
    if (open_wake_pipe()) return 3;
    pid_t child = fork();
    if (child < 0) return 4;
    if (!child) {
        setpgid(0, 0);
        close(wake_pipe[0]);
        close(wake_pipe[1]);
        struct timespec brief = {0, 15000000L};
        nanosleep(&brief, NULL);
        _exit(0);
    }
    setpgid(child, child);
    pid_t helper = fork();
    if (helper < 0) return 7;
    if (!helper) {
        close(wake_pipe[0]);
        /* Wait until child is already a zombie, then deliver wake byte + EOF (POLLIN|POLLHUP). */
        struct timespec delay = {0, 45000000L};
        nanosleep(&delay, NULL);
        wake_write();
        close(wake_pipe[1]);
        _exit(0);
    }
    /* Parent closes its own write end so helper holds the sole write end of wake_pipe[1]. */
    close(wake_pipe[1]);
    wake_pipe[1] = -1;
    long long started = now_ms();
    int r = wait_child_bounded(&child, STOP_TERM_STEPS);
    long long elapsed = now_ms() - started;
    waitpid(helper, NULL, 0);
    close(wake_pipe[0]);
    if (r != 1) return 5;
    /* Must reap immediately on wake instead of sleeping a full 400ms STOP_STEP_MS after POLLHUP. */
    if (elapsed >= 250) {
        fprintf(stderr, "slept_after_hup=%lldms\n", elapsed);
        return 6;
    }
    return 0;
}
''', encoding='ascii')
    binary = tmp_path / 'wait-hup-harness'
    done = subprocess.run([cc, '-std=c11', '-Wall', '-Wextra', '-Wno-unused-function', '-Werror',
                           '-I', str(ROOT / 'src/camera_api'), str(source), '-o', str(binary)],
                          capture_output=True, text=True, timeout=30)
    assert done.returncode == 0, done.stderr
    res = subprocess.run([str(binary)], capture_output=True, text=True, timeout=5)
    assert res.returncode == 0, f'rc={res.returncode} stderr={res.stderr}'


def test_detach_daemon_lowers_background_priority(tmp_path):
    cc = shutil.which('cc')
    if os.name != 'posix' or not cc:
        pytest.skip('A POSIX host C compiler is required')
    source = tmp_path / 'prio_harness.c'
    source.write_text(
        '#define _GNU_SOURCE\n'
        '#define WIFI_SSH_TEST 1\n'
        '#include <sys/resource.h>\n'
        'static int prio_calls = 0, prio_which = -1, prio_who = -1, prio_val = -1;\n'
        'static int test_setpriority(int which, id_t who, int prio) {\n'
        '    prio_calls++; prio_which = which; prio_who = (int)who; prio_val = prio;\n'
        '    return setpriority(which, who, prio);\n'
        '}\n'
        '#define setpriority test_setpriority\n'
        '#include "wifi_ssh.c"\n'
        '#undef setpriority\n'
        'int main(void) {\n'
        '    detach_daemon();\n'
        '    if (prio_calls != 1 || prio_which != PRIO_PROCESS || prio_who != 0 || prio_val != 10) return 5;\n'
        '    return 0;\n'
        '}\n',
        encoding='ascii',
    )
    binary = tmp_path / 'prio-harness'
    done = subprocess.run([cc, '-std=c11', '-Wall', '-Wextra', '-Wno-unused-function', '-Werror',
                           '-I', str(ROOT / 'src/camera_api'), str(source), '-o', str(binary)],
                          capture_output=True, text=True, timeout=30)
    assert done.returncode == 0, done.stderr
    res = subprocess.run([str(binary)], capture_output=True, timeout=5)
    assert res.returncode == 0
