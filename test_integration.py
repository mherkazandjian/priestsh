"""
Integration tests for priestsh.py using Docker Compose + toxiproxy.

Architecture:
    priestsh container -> toxiproxy:2222 -> sshd:22

Tests use the toxiproxy REST API to inject network faults (latency, reset,
timeout, bandwidth throttle) and verify that priestsh.py detects failures
and reconnects.

Run with:
    docker compose build && docker compose run --rm priestsh
"""

import os
import re
import shutil
import tempfile
import time
import signal
import socket
import subprocess

import pytest
import requests

# The two bounds the forward's check is judged against, imported rather than
# repeated: a slow answer must outlast the probe's own clock and beat the bound
# that decides the session is dead.
from priestsh import PROBE_TIMEOUT, REPLY_TIMEOUT

# ---------------------------------------------------------------------------
# Configuration from environment
# ---------------------------------------------------------------------------

TOXIPROXY_HOST = os.environ.get("TOXIPROXY_HOST", "toxiproxy")
TOXIPROXY_API = f"http://{TOXIPROXY_HOST}:8474"
SSHD_HOST = os.environ.get("SSHD_HOST", "sshd")
SSH_KEY_VOLUME_PATH = os.environ.get("SSH_KEY_PATH", "/ssh-keys/id_ed25519")
SSH_USER = os.environ.get("SSH_USER", "testuser")
REMOTE_PORT = int(os.environ.get("REMOTE_PORT", "19999"))
LOCAL_PORT = int(os.environ.get("LOCAL_PORT", "22"))
# Forward mode (-L): the port the copy listens on here, the sshd container's
# own ssh port as a target that accepts and then stays quiet, and a port
# nothing listens on (a dead remote target).
FORWARD_LOCAL_PORT = int(os.environ.get("FORWARD_LOCAL_PORT", "18080"))
FORWARD_TARGET_PORT = 22
FORWARD_DEAD_PORT = int(os.environ.get("FORWARD_DEAD_PORT", "19997"))
# Forward mode on a throttled uplink: the port a sink listens on over there,
# and the toxic's rate -- toxiproxy's `rate` is bytes per millisecond, so 512
# is 512,000 B/s, about 4 Mbit/s. That puts the probe's round trip behind a
# full channel window at 4.2 s (measured, round-4 repro N): longer than a 2 s
# bound, shorter than the 10 s one the code uses.
FORWARD_SINK_PORT = int(os.environ.get("FORWARD_SINK_PORT", "19998"))
FORWARD_THROTTLE_KBS = 512
IDLE_CONNECTIONS = 32

PROXY_NAME = "sshd_proxy"
PROXY_LISTEN = "0.0.0.0:22"
PROXY_UPSTREAM = f"{SSHD_HOST}:22"

# Module-level path to the local (writable) copy of the SSH key.
# Set by the session-scoped `setup_ssh_key` fixture before any tests run.
_local_key_path = None


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def wait_until(predicate, timeout=30, interval=1, description="condition"):
    """Poll predicate() until it returns True or timeout expires."""
    deadline = time.time() + timeout
    last_exc = None
    while time.time() < deadline:
        try:
            if predicate():
                return True
        except Exception as exc:
            last_exc = exc
        time.sleep(interval)
    msg = f"Timed out waiting for {description} after {timeout}s"
    if last_exc:
        msg += f" (last error: {last_exc})"
    raise TimeoutError(msg)


def tcp_port_open(host, port, timeout=2):
    """Check whether a TCP port is reachable."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except (socket.timeout, ConnectionRefusedError, OSError):
        return False


def run_on_sshd(cmd):
    """Run a command on the sshd container via SSH (direct, not through toxiproxy)."""
    result = subprocess.run(
        [
            "ssh", "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=/dev/null",
            "-o", "LogLevel=ERROR",
            "-i", _local_key_path,
            f"{SSH_USER}@{SSHD_HOST}",
            cmd,
        ],
        capture_output=True, text=True, timeout=10,
    )
    return result


def reverse_tunnel_reachable():
    """Check if the reverse tunnel port is listening on sshd."""
    result = run_on_sshd(f"nc -zv localhost {REMOTE_PORT}")
    return result.returncode == 0


def remote_port_free(port):
    """True if nothing listens on <port> on the sshd container."""
    return run_on_sshd(f"nc -zv localhost {port}").returncode != 0


# ---------------------------------------------------------------------------
# toxiproxy API helpers
# ---------------------------------------------------------------------------

def toxi_create_proxy():
    """Create the sshd_proxy in toxiproxy."""
    requests.delete(f"{TOXIPROXY_API}/proxies/{PROXY_NAME}")

    resp = requests.post(
        f"{TOXIPROXY_API}/proxies",
        json={
            "name": PROXY_NAME,
            "listen": PROXY_LISTEN,
            "upstream": PROXY_UPSTREAM,
            "enabled": True,
        },
    )
    resp.raise_for_status()
    return resp.json()


def toxi_delete_proxy():
    """Delete the sshd_proxy."""
    requests.delete(f"{TOXIPROXY_API}/proxies/{PROXY_NAME}")


def toxi_add_toxic(toxic_name, toxic_type, attributes=None, stream="downstream"):
    """Add a toxic to the proxy."""
    payload = {
        "name": toxic_name,
        "type": toxic_type,
        "stream": stream,
        "toxicity": 1.0,
    }
    if attributes:
        payload["attributes"] = attributes
    resp = requests.post(
        f"{TOXIPROXY_API}/proxies/{PROXY_NAME}/toxics",
        json=payload,
    )
    resp.raise_for_status()
    return resp.json()


def toxi_remove_toxic(toxic_name):
    """Remove a toxic from the proxy."""
    resp = requests.delete(
        f"{TOXIPROXY_API}/proxies/{PROXY_NAME}/toxics/{toxic_name}",
    )
    resp.raise_for_status()


def toxi_reset():
    """Remove all toxics from the proxy."""
    resp = requests.get(f"{TOXIPROXY_API}/proxies/{PROXY_NAME}")
    if resp.status_code == 404:
        return
    proxy = resp.json()
    for toxic in proxy.get("toxics", []):
        toxi_remove_toxic(toxic["name"])


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture(scope="session", autouse=True)
def setup_ssh_key():
    """Copy the SSH key from the read-only volume to a local writable path."""
    global _local_key_path
    tmp_dir = tempfile.mkdtemp(prefix="priestsh_test_")
    local_key = os.path.join(tmp_dir, "id_ed25519")
    shutil.copy2(SSH_KEY_VOLUME_PATH, local_key)
    os.chmod(local_key, 0o600)
    _local_key_path = local_key
    yield local_key
    shutil.rmtree(tmp_dir, ignore_errors=True)


@pytest.fixture(scope="session", autouse=True)
def toxiproxy_api(setup_ssh_key):
    """Wait for toxiproxy API to be ready and create the SSH proxy."""
    wait_until(
        lambda: requests.get(f"{TOXIPROXY_API}/version").status_code == 200,
        timeout=30,
        description="toxiproxy API ready",
    )
    toxi_create_proxy()
    yield
    toxi_delete_proxy()


@pytest.fixture(autouse=True)
def clean_toxics():
    """Reset toxics before and after each test."""
    toxi_reset()
    yield
    toxi_reset()


@pytest.fixture()
def local_listener():
    """
    Start a TCP listener on LOCAL_PORT so the reverse tunnel has something
    to connect to when nc -zv probes through it.
    """
    # ncat/nc with -k keeps listening for multiple connections
    listener = subprocess.Popen(
        ["python", "-c",
         f"import socketserver; "
         f"socketserver.TCPServer.allow_reuse_address = True; "
         f"socketserver.TCPServer(('0.0.0.0', {LOCAL_PORT}), "
         f"socketserver.BaseRequestHandler).serve_forever()"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    # Wait for it to start listening
    wait_until(
        lambda: tcp_port_open("127.0.0.1", LOCAL_PORT),
        timeout=5,
        description=f"local listener on port {LOCAL_PORT}",
    )
    yield listener
    listener.kill()
    listener.wait()


@pytest.fixture()
def priestsh_process(local_listener):
    """
    Start priestsh.py as a subprocess connecting through toxiproxy.
    Yields the Popen object. Kills the process on teardown.
    """
    ssh_dir = os.path.expanduser("~/.ssh")
    os.makedirs(ssh_dir, exist_ok=True)
    config_path = os.path.join(ssh_dir, "config")
    with open(config_path, "w") as f:
        f.write(
            f"Host toxiproxy\n"
            f"  HostName {TOXIPROXY_HOST}\n"
            f"  User {SSH_USER}\n"
            f"  IdentityFile {_local_key_path}\n"
            f"  StrictHostKeyChecking no\n"
            f"  UserKnownHostsFile /dev/null\n"
        )

    proc = subprocess.Popen(
        [
            "python", "priestsh.py",
            "-H", "toxiproxy",
            "-u", SSH_USER,
            "-l", str(LOCAL_PORT),
            "-r", str(REMOTE_PORT),
            "-i", "5",   # 5s keep-alive interval (faster detection)
            "-c", "2",   # 2 consecutive failures before reconnect
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    yield proc

    if proc.poll() is None:
        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


@pytest.fixture()
def established_tunnel(priestsh_process):
    """Start priestsh and wait for the reverse tunnel to become reachable."""
    try:
        wait_until(
            reverse_tunnel_reachable,
            timeout=45,
            interval=2,
            description="reverse tunnel established",
        )
    except TimeoutError:
        # Dump priestsh stderr for debugging
        if priestsh_process.poll() is not None:
            _, stderr = priestsh_process.communicate(timeout=5)
            pytest.fail(
                f"priestsh exited with code {priestsh_process.returncode}\n"
                f"stderr:\n{stderr}"
            )
        raise
    return priestsh_process


def write_ssh_config():
    """~/.ssh/config with both routes: 'toxiproxy' through the fault
    injector, 'sshd-direct' straight to sshd."""
    ssh_dir = os.path.expanduser("~/.ssh")
    os.makedirs(ssh_dir, exist_ok=True)
    with open(os.path.join(ssh_dir, "config"), "w") as f:
        for name, host in (("toxiproxy", TOXIPROXY_HOST), ("sshd-direct", SSHD_HOST)):
            f.write(
                f"Host {name}\n"
                f"  HostName {host}\n"
                f"  Port 22\n"
                f"  User {SSH_USER}\n"
                f"  IdentityFile {_local_key_path}\n"
                f"  StrictHostKeyChecking no\n"
                f"  UserKnownHostsFile /dev/null\n"
            )


def start_priestsh(host, log_path, mode="reverse", local_port=None, remote_port=None):
    """priestsh.py with its stderr in a file the test can read while it runs."""
    with open(log_path, "w") as log:
        return subprocess.Popen(
            ["python", "priestsh.py", "-m", mode, "-H", host, "-u", SSH_USER,
             "-l", str(LOCAL_PORT if local_port is None else local_port),
             "-r", str(REMOTE_PORT if remote_port is None else remote_port),
             "-i", "5", "-c", "2"],
            stdout=subprocess.DEVNULL, stderr=log)


def stop_priestsh(proc, timeout=15):
    """SIGTERM; return the seconds it took to exit, or None if it had to be
    killed."""
    if proc.poll() is not None:
        return 0.0
    proc.send_signal(signal.SIGCONT)      # in case a test froze it
    t0 = time.monotonic()
    proc.send_signal(signal.SIGTERM)
    try:
        proc.wait(timeout=timeout)
        return time.monotonic() - t0
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)
        return None


def read_log(path):
    with open(path, errors="replace") as f:
        return f.read()


def port_holder_pids():
    """Pids listening on REMOTE_PORT on sshd."""
    result = run_on_sshd(f"sudo ss -tlnp '( sport = :{REMOTE_PORT} )'")
    return sorted(set(re.findall(r"pid=(\d+)", result.stdout)))


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

class TestTunnelEstablishes:
    """Verify that priestsh.py can establish a reverse tunnel end-to-end."""

    def test_tunnel_establishes(self, established_tunnel):
        """Start priestsh and verify the reverse tunnel port is reachable on sshd."""
        result = run_on_sshd(f"nc -zv localhost {REMOTE_PORT}")
        assert result.returncode == 0, (
            f"Reverse tunnel port {REMOTE_PORT} not reachable on sshd.\n"
            f"stdout: {result.stdout}\nstderr: {result.stderr}"
        )


class TestConnectionDropReconnects:
    """Verify recovery after a connection reset (RST)."""

    def test_connection_drop_reconnects(self, established_tunnel):
        proc = established_tunnel

        assert reverse_tunnel_reachable(), "Tunnel should be up before injecting fault"

        toxi_add_toxic("reset", "reset_peer", attributes={"timeout": 0})

        time.sleep(15)

        toxi_remove_toxic("reset")

        wait_until(
            reverse_tunnel_reachable,
            timeout=60,
            interval=3,
            description="tunnel re-established after connection drop",
        )

        assert proc.poll() is None, "priestsh process should still be running"


class TestHighLatencyKeepalive:
    """Verify recovery when high latency causes keepalive timeouts."""

    def test_high_latency_keepalive(self, established_tunnel):
        proc = established_tunnel

        assert reverse_tunnel_reachable(), "Tunnel should be up before injecting fault"

        toxi_add_toxic("slow", "latency", attributes={"latency": 15000, "jitter": 1000})

        time.sleep(30)

        toxi_remove_toxic("slow")

        wait_until(
            reverse_tunnel_reachable,
            timeout=60,
            interval=3,
            description="tunnel re-established after high latency",
        )

        assert proc.poll() is None, "priestsh process should still be running"


class TestStallTimeoutRecovery:
    """Verify recovery from a completely stalled/frozen connection."""

    def test_stall_timeout_recovery(self, established_tunnel):
        proc = established_tunnel

        assert reverse_tunnel_reachable(), "Tunnel should be up before injecting fault"

        toxi_add_toxic("stall", "timeout", attributes={"timeout": 1000})

        time.sleep(30)

        toxi_remove_toxic("stall")

        wait_until(
            reverse_tunnel_reachable,
            timeout=60,
            interval=3,
            description="tunnel re-established after stall",
        )

        assert proc.poll() is None, "priestsh process should still be running"


class TestBandwidthThrottle:
    """A slow-but-working link must not cause a reconnect.

    This measures it by counting the sessions the process opened. Reaching the
    tunnel afterwards proves nothing: a reconnect re-establishes the listener
    too, so the reachability check passed either way.
    """

    def test_bandwidth_throttle(self, local_listener, tmp_path):
        write_ssh_config()
        log = tmp_path / "priestsh.log"
        proc = start_priestsh("toxiproxy", log)
        try:
            wait_until(reverse_tunnel_reachable, timeout=45, interval=2,
                       description="reverse tunnel established")

            toxi_add_toxic("throttle", "bandwidth", attributes={"rate": 1})
            time.sleep(20)
            toxi_remove_toxic("throttle")

            wait_until(reverse_tunnel_reachable, timeout=30, interval=3,
                       description="tunnel reachable after throttle removed")

            assert proc.poll() is None, "priestsh process should still be running"
            text = read_log(log)
            assert text.count("connecting to host") == 1, (
                f"the throttled link caused a reconnect:\n{text[-3000:]}")
        finally:
            stop_priestsh(proc)


class TestRemotePortCleanup:
    """RemoteCleanup sees what holds the remote port, and leaves a process
    that is not an ssh session alone (only stale ssh sessions are killed)."""

    def test_remote_port_cleanup(self):
        # A root listener on the remote port: not an ssh session, so the
        # cleanup must report it and leave it alone (only stale ssh sessions
        # are killed). Root, so that `sudo ss -tlnp` names its process.
        run_on_sshd(
            f"sudo nohup nc -l -k -p {REMOTE_PORT} > /dev/null 2>&1 &"
        )

        time.sleep(2)

        result = run_on_sshd(f"nc -zv localhost {REMOTE_PORT}")
        if result.returncode != 0:
            pytest.skip("Could not start stale listener on sshd")

        # Write SSH config for priestsh.py (direct to sshd, not toxiproxy)
        ssh_dir = os.path.expanduser("~/.ssh")
        os.makedirs(ssh_dir, exist_ok=True)
        config_path = os.path.join(ssh_dir, "config")
        with open(config_path, "w") as f:
            f.write(
                f"Host sshd-direct\n"
                f"  HostName {SSHD_HOST}\n"
                f"  Port 22\n"
                f"  User {SSH_USER}\n"
                f"  IdentityFile {_local_key_path}\n"
                f"  StrictHostKeyChecking no\n"
                f"  UserKnownHostsFile /dev/null\n"
            )

        proc = subprocess.Popen(
            [
                "python", "priestsh.py",
                "-H", "sshd-direct",
                "-u", SSH_USER,
                "-l", str(LOCAL_PORT),
                "-r", str(REMOTE_PORT),
                "-i", "5",
                "-c", "2",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

        # Give priestsh enough time to connect and run cleanup
        time.sleep(10)

        proc.send_signal(signal.SIGTERM)
        try:
            _, stderr_bytes = proc.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            _, stderr_bytes = proc.communicate(timeout=5)

        stderr_output = stderr_bytes.decode(errors="replace")

        # Verify RemoteCleanup detected the listener -- and left it alone
        assert "found processes bound to port" in stderr_output, (
            f"RemoteCleanup did not detect the stale listener.\n"
            f"priestsh stderr:\n{stderr_output[-2000:]}"
        )
        assert "not an ssh session" in stderr_output, stderr_output[-2000:]
        assert run_on_sshd(f"nc -zv localhost {REMOTE_PORT}").returncode == 0, (
            "a holder that is not an ssh session must never be killed")

        # Clean up the nc listener ourselves
        run_on_sshd(f"sudo pkill -f 'nc -l -k -p {REMOTE_PORT}'")


class TestBlackHoleTeardownIsBounded:
    """A black-holed link: toxiproxy keeps the TCP connection up and
    acknowledges every byte, but no SSH reply comes back. Tearing the forward
    down waits for a reply -- without the teardown watchdog, forever."""

    def test_teardown_is_cut_and_the_tunnel_recovers(self, local_listener, tmp_path):
        write_ssh_config()
        log = tmp_path / "priestsh.log"
        proc = start_priestsh("toxiproxy", log)
        try:
            wait_until(reverse_tunnel_reachable, timeout=45, interval=2,
                       description="tunnel up")
            t0 = time.monotonic()
            toxi_add_toxic("hole", "timeout", attributes={"timeout": 0})
            wait_until(lambda: "the tunnel teardown did not finish" in read_log(log),
                       timeout=60, interval=1, description="teardown watchdog fired")
            fired_after = time.monotonic() - t0
            toxi_remove_toxic("hole")
            wait_until(reverse_tunnel_reachable, timeout=90, interval=3,
                       description="tunnel back after the black hole")
            assert proc.poll() is None, "priestsh process should still be running"
        finally:
            stop_priestsh(proc)
        # probe every 3 x 5 s (+2 s timeout), then REPLY_TIMEOUT (10 s)
        assert fired_after < 45, f"watchdog fired after {fired_after:.0f}s"

    def test_sigterm_on_a_black_holed_link_exits_promptly(self, local_listener, tmp_path):
        write_ssh_config()
        log = tmp_path / "priestsh.log"
        proc = start_priestsh("toxiproxy", log)
        try:
            wait_until(reverse_tunnel_reachable, timeout=45, interval=2,
                       description="tunnel up")
            toxi_add_toxic("hole", "timeout", attributes={"timeout": 0})
            time.sleep(3)             # the link is dead; nothing has noticed yet
        finally:
            took = stop_priestsh(proc, timeout=30)
        assert took is not None and took < 20, (
            f"SIGTERM took {took}s (None = had to be killed)\n{read_log(log)[-2000:]}")


class TestTwoCopiesNeverFight:
    """Two copies of the same tunnel on different routes. The second must
    leave the first's live session alone and wait as a standby -- the old
    cleanup killed any holder, so two copies knocked each other off on every
    reconnect. Once the first goes silent (SIGSTOP: its TCP connection stays
    up but carries no data, which is what sshd sees after a silent network
    drop), the standby must kill the stale session and take over."""

    def test_standby_then_takeover(self, local_listener, tmp_path):
        write_ssh_config()
        log_a, log_b = tmp_path / "a.log", tmp_path / "b.log"
        a = start_priestsh("toxiproxy", log_a)
        b = None
        try:
            wait_until(reverse_tunnel_reachable, timeout=45, interval=2,
                       description="first copy's tunnel")
            holder = port_holder_pids()
            assert holder, ("ss names no holder of the remote port -- does the "
                            "sshd container have CAP_SYS_PTRACE?")
            b = start_priestsh("sshd-direct", log_b)     # other route: own lock

            # Well past stale_after (3 x 5 s): the live session must survive.
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                assert port_holder_pids() == holder, (
                    f"the second copy took the port from a live session\n"
                    f"{read_log(log_b)[-3000:]}")
                time.sleep(3)
            text = read_log(log_b)
            assert "live ssh session" in text, text[-3000:]
            assert "refused to listen" in text, text[-3000:]
            assert "killing stale" not in text, text[-3000:]

            a.send_signal(signal.SIGSTOP)
            wait_until(lambda: port_holder_pids() not in ([], holder),
                       timeout=150, interval=3,
                       description="the standby took the stale session's port")
            assert "killing stale ssh session" in read_log(log_b)
            wait_until(reverse_tunnel_reachable, timeout=30, interval=2,
                       description="tunnel through the standby")
        finally:
            stop_priestsh(a)
            if b is not None:
                stop_priestsh(b)


class TestForwardIdleTeardown:
    """Forward mode with a dozen-plus idle forwarded connections. fabric's
    TunnelManager stops its relay threads one at a time and joins each (an idle
    one notices within its 1 s select timeout), so tearing the forward down
    overruns REPLY_TIMEOUT on a healthy link. Every relay must be told to stop
    first, and then joined -- about a second in total.

    What this measures is SIGTERM against a live forward with idle relays, which
    is the exit path. It is *not* a layer-1 recreate: nothing outside the process
    can force one in forward mode (the health check is a local connect to the
    listener, which is inside it). The recreate's own failure -- rebinding a port
    this forward's teardown left a TIME-WAIT socket on -- is pinned at the unit
    level instead, by TestForwardStrategyPreflightBind in test_priestsh.py."""

    def test_teardown_of_many_idle_connections_is_fast(self, tmp_path):
        write_ssh_config()
        log = tmp_path / "priestsh.log"
        # The remote's own sshd is the target: it takes every forwarded
        # connection and then says nothing, so each relay sits idle.
        proc = start_priestsh("toxiproxy", log, mode="forward",
                             local_port=FORWARD_LOCAL_PORT,
                             remote_port=FORWARD_TARGET_PORT)
        clients = []
        try:
            wait_until(lambda: tcp_port_open("127.0.0.1", FORWARD_LOCAL_PORT),
                       timeout=45, interval=2, description="the local listener")
            for _ in range(IDLE_CONNECTIONS):
                clients.append(socket.create_connection(
                    ("127.0.0.1", FORWARD_LOCAL_PORT), timeout=5))
            time.sleep(2)                       # every relay is up and idle
            took = stop_priestsh(proc, timeout=30)
            text = read_log(log)
            assert took is not None and took < 6, (
                f"SIGTERM took {took}s with {IDLE_CONNECTIONS} idle connections "
                f"(None = had to be killed)\n{text[-2000:]}")
            assert "did not finish" not in text, text[-2000:]
        finally:
            for client in clients:
                client.close()
            stop_priestsh(proc)


class TestForwardRemoteTargetDown:
    """ssh -L with the remote target down. fabric opened each forwarded
    connection's channel inline in its accept loop with no error handling, so
    the ChannelException ended the TunnelManager thread: invoke's thread
    wrapper keeps the dead thread's frame -- and so the listening socket -- so
    the port stayed bound with nobody accepting, and the forward's exit then
    re-raised the stored exception. A failed open must close just that client
    (what ssh -L does), and the SSH session must stay up."""

    def test_a_dead_remote_target_closes_only_that_connection(self, tmp_path):
        write_ssh_config()
        if not remote_port_free(FORWARD_DEAD_PORT):
            pytest.skip(f"something listens on {FORWARD_DEAD_PORT} on the sshd "
                        f"container, so it is not a dead target")
        log = tmp_path / "priestsh.log"
        proc = start_priestsh("toxiproxy", log, mode="forward",
                             local_port=FORWARD_LOCAL_PORT,
                             remote_port=FORWARD_DEAD_PORT)
        try:
            wait_until(lambda: tcp_port_open("127.0.0.1", FORWARD_LOCAL_PORT),
                       timeout=45, interval=2, description="the local listener")
            for _ in range(3):
                client = socket.create_connection(
                    ("127.0.0.1", FORWARD_LOCAL_PORT), timeout=5)
                client.settimeout(10)
                try:
                    data = client.recv(16)
                except TimeoutError as exc:
                    pytest.fail(f"the connection was accepted and then hung "
                                f"({exc}): nothing is accepting on the forward\n"
                                f"{read_log(log)[-2000:]}")
                assert data == b"", f"the dead target answered: {data!r}"
                client.close()
            time.sleep(25)                      # > 2 tunnel checks
            text = read_log(log)
            assert "cannot reach the remote" in text, text[-3000:]
            # sshd answers the probe's keep-alive request with REQUEST_FAILURE,
            # which paramiko returns as None. A probe that read that as "no"
            # would fail every check here and nowhere else.
            assert "tunnel check failed" not in text, text[-3000:]
            assert text.count("connecting to host") == 1, (
                f"the SSH session was re-established\n{text[-3000:]}")
            assert proc.poll() is None, "priestsh process should still be running"
        finally:
            stop_priestsh(proc)


class TestForwardOnAThrottledUplink:
    """The forward's health check asks the remote for a reply, and the request
    queues behind the tunnel's own data: up to a channel window per busy
    channel. So the bound on that wait decides whether a busy link looks dead.

    Measured (round-4 repro N, against toxiproxy's own pacing): a full window
    drains in 4.2 s, so a 2 s bound failed the check on the first probe -- and
    a fired watchdog closes the transport, which turned a slow upload into a
    session kill. This test is red at 2 s and green at 10 s, which is the pair
    "prove every fix twice" asks for. It also counts the bytes and looks for a
    slow answer in the log, because without the toxic biting this passes at any
    bound -- a green run has to prove the link was slow."""

    def test_an_upload_survives_the_tunnel_check(self, tmp_path):
        write_ssh_config()
        # The sink has to listen where the forward's remote target is -- on the
        # sshd, not in this container -- and it must not outlive the test.
        sink = run_on_sshd(
            f"nohup nc -lk {FORWARD_SINK_PORT} > /dev/null 2>&1 & echo $!")
        try:
            wait_until(lambda: not remote_port_free(FORWARD_SINK_PORT), timeout=30,
                       interval=1, description="the sink to listen")
            self._upload_survives(tmp_path)
        finally:
            run_on_sshd(f"pkill -f 'nc -lk {FORWARD_SINK_PORT}' || true")

    def _upload_survives(self, tmp_path):
        """The upload is timed and counted: a green run has to prove the link
        was slow, or it proves nothing about the bound."""
        write_ssh_config()
        log = tmp_path / "priestsh.log"
        proc = start_priestsh("toxiproxy", log, mode="forward",
                             local_port=FORWARD_LOCAL_PORT,
                             remote_port=FORWARD_SINK_PORT)
        try:
            wait_until(lambda: tcp_port_open("127.0.0.1", FORWARD_LOCAL_PORT),
                       timeout=45, interval=2, description="the local listener")
            # Upstream: the upload is what fills the window the probe queues behind.
            toxi_add_toxic("throttle_up", "bandwidth",
                           attributes={"rate": FORWARD_THROTTLE_KBS},
                           stream="upstream")
            up = socket.create_connection(("127.0.0.1", FORWARD_LOCAL_PORT),
                                          timeout=10)
            up.settimeout(10)
            sent = 0
            t_start = time.monotonic()
            try:
                # Checks are ~19 s apart at -i 5 (3 ticks of 5 s plus the 4.2 s
                # probe), so 50 s gets two of them.
                deadline = time.monotonic() + 50
                while time.monotonic() < deadline:
                    up.sendall(b"u" * 65536)          # raises if the relay was cut
                    sent += 65536
            except OSError as exc:
                pytest.fail(f"the upload was cut: {exc!r}\n{read_log(log)[-2000:]}")
            finally:
                toxi_remove_toxic("throttle_up")
                up.close()

            text = read_log(log)
            assert text.count("connecting to host") == 1, (
                f"the busy link caused a reconnect:\n{text[-3000:]}")
            assert "tunnel check failed" not in text, text[-3000:]
            assert "did not finish within" not in text, text[-3000:]
            assert proc.poll() is None, "priestsh exited during the upload"

            # The two things that make this a measurement rather than a green
            # run: the bytes really went through a 512 KB/s toxic, and a check
            # really did wait behind that traffic. Without the toxic the probe
            # answers in milliseconds and this passes at any bound.
            rate = FORWARD_THROTTLE_KBS * 1000          # toxiproxy: 1 KB = 1000 bytes
            elapsed = time.monotonic() - t_start
            assert 0.5 * rate * elapsed < sent < 2 * rate * elapsed, (
                f"{sent / elapsed / 1e3:.0f} KB/s through a {FORWARD_THROTTLE_KBS} KB/s "
                f"toxic: the throttle was not on, or the upload stalled")
            # ... and the answer really was slow, in numbers rather than wording:
            # a build that logged every answer as slow would satisfy a
            # "took" substring check, and in production that is one INFO line per
            # check on a healthy link -- 2,880 a day at the defaults.
            slow = [float(x) for x in
                    re.findall(r"keep-alive request took ([\d.]+)s", text)]
            assert slow and max(slow) > PROBE_TIMEOUT, (
                f"no keep-alive answer outlasted the {PROBE_TIMEOUT}s probe bound "
                f"(slowest: {max(slow) if slow else None}): the check never queued\n"
                f"{text[-3000:]}")
            assert max(slow) < REPLY_TIMEOUT, (
                f"the slowest answer took {max(slow)}s, against a {REPLY_TIMEOUT}s "
                f"bound: the margin is gone\n{text[-3000:]}")
        finally:
            stop_priestsh(proc)


class TestLocalServiceDown:
    """While the local service is down, every forwarded connection -- a
    guest's or the tunnel check's -- is refused locally. That must close
    just that connection, not the SSH session: fabric's own forward_remote
    let the error kill the transport, so the tunnel reconnected every check.
    No local_listener fixture here: nothing listens on LOCAL_PORT."""

    def test_tunnel_stays_up_while_the_local_service_is_down(self, tmp_path):
        assert not tcp_port_open("127.0.0.1", LOCAL_PORT), "something listens on LOCAL_PORT"
        write_ssh_config()
        log = tmp_path / "priestsh.log"
        proc = start_priestsh("toxiproxy", log)
        try:
            wait_until(reverse_tunnel_reachable, timeout=45, interval=2,
                       description="remote listener up")
            time.sleep(40)            # > 2 tunnel checks (every 3 x 5 s)
            text = read_log(log)
            assert "cannot reach the local service" in text, text[-3000:]
            assert text.count("connecting to host") == 1, (
                f"the SSH session was re-established\n{text[-3000:]}")
            assert proc.poll() is None, "priestsh process should still be running"
        finally:
            stop_priestsh(proc)
