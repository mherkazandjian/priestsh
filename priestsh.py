"""
<keywords>
test, python, persistent, ssh, tunnel, reverse, forward, connection, keepalive
</keywords>
<description>
Create a persistent SSH tunnel (reverse or forward) and keep it alive.

Purpose:
    Establish and maintain an SSH tunnel that survives network hiccups, SSH
    disconnects, and transient failures via automatic reconnection with
    exponential backoff. Two modes:
      - reverse (default, ssh -R): traffic arriving at <remote_port> on the
        remote host is forwarded to <local_port> on the local machine.
      - forward (ssh -L): traffic arriving at <local_port> on the local
        machine is forwarded to <remote_port> on the remote host.

Architecture (single file, organized into small classes):
    SshConfigResolver   parses ~/.ssh/config + ~/.ssh/config.d/**/*
    BackoffPolicy       1 -> 2 -> 4 -> ... -> 60 s exponential backoff
    HealthMonitor       counts keep-alives + decides when to probe the tunnel
    TunnelStrategy      ABC; ReverseTunnelStrategy / ForwardTunnelStrategy
                        own the mode-specific differences (open + check_health
                        + needs_remote_cleanup).
    reverse_forward     ssh -R on paramiko directly (not fabric's forward_remote):
                        a local service that is down closes just the forwarded
                        connection, never the SSH session.
    local_forward       ssh -L on paramiko directly (not fabric's forward_local):
                        a remote target that is down closes just the forwarded
                        connection, and a torn-down forward stops all of its
                        relays together, in bounded time, instead of one at a
                        time -- a relay writing to a client that stopped reading
                        is closed, not waited for.
    _stop_relays        the shared teardown of both forwards' relays: stop all,
                        join against a deadline, then shut the sockets of the
                        ones still up and join again.
    _add_relay          record a relay, dropping the finished ones (a finished
                        Tunnel holds its channel, sockets and buffers).
    TransportWatchdog   closes the SSH transport when a step that waits on the
                        remote's reply overruns (a silently dead link).
    GuardedForward      a TunnelStrategy's forward, with its set-up and its
                        tear-down each under a TransportWatchdog.
    PersistentTunnel    drives the SSH connection + retry/recovery loop;
                        delegates mode-specific work to its TunnelStrategy.
    RemoteCleanup       before each SSH session's reverse tunnel is set up,
                        kills a *stale* ssh session still holding the remote
                        port; live holders and non-ssh processes are left alone.

Failure recovery (innermost -> outermost):
    1. Tunnel-check failure -> raise TunnelCheckFailed -> the tunnel context
       is recreated inside the same SSH connection.
    2. N consecutive keep-alive failures (N = --keep-alive-count) -> raise
       SshConnectionFailed -> the whole SSH connection is torn down and
       re-opened.
    3. Any other exception (paramiko, socket, OS, ...) -> caught at the
       outermost loop, logged, retried with exponential backoff. The backoff
       resets only after a session stays up past --gate-time (default 30s), so
       a connect-then-die loop climbs 1 -> 2 -> ... -> 60s instead of flapping
       (cf. C autossh's AUTOSSH_GATETIME).
    Every step that waits on the remote's reply -- each cleanup command, the
    forward request, and tearing a forward down (after any of the above, or
    on a signal) -- runs under a TransportWatchdog. On a silently dead link
    no reply comes; after REPLY_TIMEOUT (a cleanup command: plus
    REMOTE_COMMAND_TIMEOUT) the transport is closed and the session
    reconnects (layer 2). So a silent drop is recovered in about a minute,
    not TCP's ~15 min, and a signal is obeyed within ~REPLY_TIMEOUT. Nothing
    is ever done on a closed transport -- fabric would silently log in again,
    skipping the cleanup -- so a layer-1 recreate on a dead link becomes a
    layer-2 reconnect.
    Reverse mode, at the start of EVERY SSH session (the first and each
    reconnect): kill a *stale* ssh session still holding the remote port --
    typically our own previous session that died silently, which the remote
    keeps until its own dead-peer detection fires (~2 h with OpenSSH
    defaults). Stale = an sshd process whose SSH connection received no data
    for STALE_AFTER_KEEPALIVES keep-alive intervals (of THIS copy's -i), or
    is closing. A live holder (e.g. another copy of this tool with the same
    -i), an sshd with no client connection (a daemon) and any non-ssh process
    are left alone: this copy's forward is then refused and it retries with
    backoff, as a standby.
    Not done on a layer-1 recreate inside a live session, where the holder
    may be that session itself.
    One copy per tunnel per host: a lock in ~/.local/state/priestsh refuses a
    second.
    SIGTERM / SIGHUP / Ctrl-C exit cleanly.
    The script should **never** crash/die under normal operation.

Liveness probing never runs a command on the remote, so the remote's auth log
    is NOT flooded with pam_unix(sshd:session) open/close entries:
      - keep-alive: paramiko's protocol keepalive + an SSH_MSG_IGNORE on the
        connection (detects a dead SSH transport).
      - reverse tunnel-check: a direct-tcpip channel opened to
        127.0.0.1:<remote_port> on the remote. sshd handles this as a forward
        channel (a connect(), not a session) — PAM-silent — yet it is a true
        end-to-end probe of the actual reverse listener, so it catches a "live
        drop" (connection up but forward silently dead) that a transport check
        would miss.
      - forward tunnel-check: a local socket connect to 127.0.0.1:<local_port>
        (the listener is local, so that alone proves nothing about the remote),
        ending with the request OpenSSH's ServerAliveInterval sends -- sshd
        answers it with REQUEST_FAILURE, and the round trip is the point. It is
        bounded by REPLY_TIMEOUT, not by --probe-timeout: a busy link answers
        late, and a fired watchdog closes the transport.
Pre-requisites:
    pip install invoke fabric paramiko

Usage examples:
    # reverse (default):  ssh -R 12345:localhost:22 my.server.org
    python priestsh.py -H my.server.org -l 22 -r 12345

    # forward:            ssh -L 8080:localhost:80 my.server.org
    python priestsh.py -m forward -H my.server.org -l 8080 -r 80
</description>
"""
import os
import re
import errno
import sys
import time
import glob
import fcntl
import hashlib
import ipaddress
import signal
import select
import socket
import logging
import argparse
import threading
import contextlib
import subprocess

import invoke
from fabric import Connection
from fabric.tunnels import Tunnel
from paramiko.config import SSHConfig
from paramiko.ssh_exception import SSHException


logger = logging.getLogger("priestsh")


# ---------------------------------------------------------------------------
# Tunable defaults (operator-facing ones are also exposed as CLI flags)
# ---------------------------------------------------------------------------

CONNECT_TIMEOUT = 30              # s; bound conn.open() so a black-holed peer can't hang it
PROBE_TIMEOUT = 2                 # s; reverse probe (direct-tcpip) and forward local connect.
                                  # The forward's round trip to the remote is bounded by
                                  # REPLY_TIMEOUT instead: a busy link answers late.
TUNNEL_RECREATE_DELAY = 1         # s; pause between tunnel-context recreations
DEFAULT_TUNNEL_CHECK_EVERY = 3    # run the end-to-end tunnel check every Nth keep-alive tick
DEFAULT_TUNNEL_CHECK_RETRIES = 3  # consecutive tunnel-check failures -> escalate to full reconnect
REPLY_TIMEOUT = 10                # s; bound each wait for the remote's reply (forward set-up / tear-down)
REMOTE_COMMAND_TIMEOUT = 10       # s; bound each cleanup command (a stalled sudo must not hang a reconnect)
STALE_AFTER_KEEPALIVES = 3        # an ssh session silent for this many keep-alive intervals is stale
LOCAL_CONNECT_TIMEOUT = 5         # s; reverse mode: connect a forwarded connection to the local service
LOCAL_LISTEN_BACKLOG = 128        # forward mode: pending local connections the listener holds (fabric: 1)
ACCEPT_POLL = 1                   # s; forward mode: how long the accept thread waits for a client
# accept() errnos that mean "this one connection is gone", not "the listener is
# gone" (accept(2): ECONNABORTED, EPROTO, ENOTCONN, ENETDOWN, EHOSTUNREACH ...).
TRANSIENT_ACCEPT_ERRNOS = frozenset(
    getattr(errno, name) for name in ("ECONNABORTED", "EPROTO", "ENOTCONN",
                                      "ENETDOWN", "ENETUNREACH", "EHOSTUNREACH",
                                      "EINTR") if hasattr(errno, name))
RELAY_STOP_TIMEOUT = 1.5          # s; per round: wait for the relays of a torn-down forward to stop
PRUNE_EVERY = 32                  # connections between scans that drop finished relays
UNREACHABLE_WARN_EVERY = 60       # s; at most one "target unreachable" warning per this
LOCK_DIR = "~/.local/state/priestsh"  # one lock file per tunnel: refuses a second copy on this host


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------

class TunnelCheckFailed(Exception):
    """The periodic tunnel health probe failed (reverse or forward mode)."""

class SshConnectionFailed(Exception):
    """The SSH connection is dead or unusable: reconnect (layer 2)."""

class ForwardRefused(Exception):
    """On a live connection, the remote refused to set up the forward: its
    port is taken (e.g. by a live session) or forwarding is not allowed."""


# ---------------------------------------------------------------------------
# Signal handling
# ---------------------------------------------------------------------------

def _handle_signal(signum, frame):
    """Handle SIGTERM / SIGHUP for a clean shutdown."""
    name = signal.Signals(signum).name
    logger.info("received %s, shutting down", name)
    sys.exit(0)


def install_signal_handlers():
    """Install SIGTERM / SIGHUP handlers. Call from main(), not at import."""
    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGHUP, _handle_signal)


# ---------------------------------------------------------------------------
# SSH config resolution
# ---------------------------------------------------------------------------

def connect_kwargs_for(identity_files):
    """Fabric ``connect_kwargs`` for a connection: always bound the TCP connect
    with ``CONNECT_TIMEOUT``; pass ``key_filename`` only when the SSH config
    names IdentityFile(s).

    Fabric merges ``key_filename`` with ``list.extend()``, so passing ``None``
    (a host with no IdentityFile, e.g. ``-H 1.2.3.4``) raised ``TypeError``
    inside ``Connection()`` -- and since the outer loop retries every
    exception, the tunnel retried forever without ever connecting. Leaving the
    key out lets paramiko fall back to the default keys (``~/.ssh/id_*``) and
    the agent, as ``ssh`` does. Build every ``Connection`` with this."""
    kwargs = {"timeout": CONNECT_TIMEOUT}
    if identity_files:
        kwargs["key_filename"] = identity_files
    return kwargs


class SshConfigResolver:
    """Parse ~/.ssh/config and ~/.ssh/config.d/**/* and resolve host aliases."""

    DEFAULT_CONFIG = "~/.ssh/config"
    DEFAULT_CONFIG_D = "~/.ssh/config.d/"

    def __init__(self, config_path=None, config_d_path=None):
        self.config_path = os.path.expanduser(config_path or self.DEFAULT_CONFIG)
        self.config_d_path = os.path.expanduser(config_d_path or self.DEFAULT_CONFIG_D)

    def lookup(self, host_alias):
        config = SSHConfig()
        if os.path.exists(self.config_path):
            try:
                with open(self.config_path) as fobj:
                    config.parse(fobj)
            except Exception as exc:
                logger.warning("could not parse main SSH config %s: %s",
                               self.config_path, exc)

        if os.path.exists(self.config_d_path):
            for path in glob.glob(os.path.join(self.config_d_path, "**/*"),
                                  recursive=True):
                if os.path.isfile(path):
                    try:
                        with open(path) as fobj:
                            config.parse(fobj)
                    except Exception as exc:
                        # config.d may contain editor backups / READMEs / etc.
                        # Demote to DEBUG so the log doesn't get spammy.
                        logger.debug("could not parse config file %s: %s",
                                     path, exc)
        return config.lookup(host_alias)

    def resolve(self, host_alias):
        """Return (hostname, user, identity_files) for the given alias.

        identity_files is a list of expanded paths (all IdentityFile entries
        from the SSH config), or None when no IdentityFile is configured.
        """
        host_config = self.lookup(host_alias)
        hostname = host_config.get("hostname", host_alias)
        user = host_config.get("user", None)
        identity_files = host_config.get("identityfile", None)
        if identity_files:
            identity_files = [os.path.expanduser(p) for p in identity_files]
        return hostname, user, identity_files

    def resolve_proxy(self, host_alias):
        """Return a Fabric ``gateway`` for the host's ProxyJump/ProxyCommand, or
        None. paramiko already parses these from the SSH config; the rest of the
        resolver dropped them, so a bastion-routed host connected *directly* and
        silently failed. ProxyJump -> a gateway ``Connection`` (recursively
        resolved through this same Include-aware resolver); ProxyCommand -> the
        command string (Fabric runs it). ProxyJump wins when both are present,
        matching OpenSSH. Only the first hop of a comma-separated ProxyJump
        chain is honored (the common single-bastion case)."""
        cfg = self.lookup(host_alias)
        proxyjump = cfg.get("proxyjump")
        if proxyjump and proxyjump.lower() != "none":
            first_hop = proxyjump.split(",")[0].strip()
            jump_host, jump_user, jump_keys = self.resolve(first_hop)
            return Connection(host=jump_host, user=jump_user,
                              connect_kwargs=connect_kwargs_for(jump_keys))
        proxycommand = cfg.get("proxycommand")
        if proxycommand:
            return proxycommand
        return None


# Module-level wrappers for back-compat (tests patch these names).
def load_ssh_config(host_alias):
    return SshConfigResolver().lookup(host_alias)


def get_connection_details(remote_host):
    return SshConfigResolver().resolve(remote_host)


def get_proxy_gateway(remote_host):
    return SshConfigResolver().resolve_proxy(remote_host)


# ---------------------------------------------------------------------------
# Retry helper
# ---------------------------------------------------------------------------

class BackoffPolicy:
    """Exponential backoff: 1, 2, 4, 8, ... up to a cap.

    Owns the *whole* retry-reset policy. ``reset_if_session_outlived`` resets
    only when a session stayed up past ``gate_time`` (cf. C autossh's
    AUTOSSH_GATETIME): resetting on a bare successful auth would let a
    connect-then-die loop pin the backoff at its minimum and hammer the remote
    with a fresh login every ~1s, so the reset decision and the threshold both
    live here rather than being split into the connection driver.
    """

    def __init__(self, initial=1, maximum=60, gate_time=30):
        self.initial = initial
        self.maximum = maximum
        self.gate_time = gate_time
        self.current = initial

    def reset(self):
        self.current = self.initial

    def reset_if_session_outlived(self, uptime):
        """Reset the backoff iff the session lasted >= gate_time. Returns True
        if it reset, False if the session died too fast (backoff kept to grow)."""
        if uptime >= self.gate_time:
            self.reset()
            return True
        return False

    def sleep_and_advance(self):
        time.sleep(self.current)
        self.current = min(self.current * 2, self.maximum)


# ---------------------------------------------------------------------------
# Health monitor
# ---------------------------------------------------------------------------

class HealthMonitor:
    """Tracks keep-alive bookkeeping and the every-Nth tunnel-check cadence."""

    TUNNEL_CHECK_EVERY = DEFAULT_TUNNEL_CHECK_EVERY  # default; overridable per-instance

    def __init__(self, tunnel_check_every=None):
        self.counter = 0
        self.consecutive_failures = 0
        self.tunnel_check_every = tunnel_check_every or self.TUNNEL_CHECK_EVERY

    def note_keepalive(self, ok: bool):
        self.counter += 1
        if ok:
            self.consecutive_failures = 0
        else:
            self.consecutive_failures += 1

    def should_check_tunnel(self) -> bool:
        return self.counter % self.tunnel_check_every == 0


# ---------------------------------------------------------------------------
# Tunnel strategies
# ---------------------------------------------------------------------------

class TunnelStrategy:
    """Base class. Each mode (reverse / forward) implements these three."""

    local_port: int
    remote_port: int

    def open(self, conn):
        """Return the forward as a context manager (reverse: reverse_forward;
        forward: local_forward)."""
        raise NotImplementedError

    def check_health(self, conn) -> bool:
        """Probe the tunnel; True if healthy."""
        raise NotImplementedError

    def needs_remote_cleanup(self) -> bool:
        return False


@contextlib.contextmanager
def reverse_forward(conn, remote_port, local_port, local_host="localhost"):
    """``ssh -R remote_port:local_host:local_port`` on ``conn``'s transport:
    fabric's ``forward_remote``, minus two defects.

    - fabric connects to the local service inside paramiko's transport
      thread, with no error handling, and paramiko treats any exception there
      as fatal to the transport. So while the local service was down, every
      forwarded connection -- a guest's, or the tunnel check's, which loops
      back through the forward -- killed the whole SSH session, and the
      tunnel reconnected every check until the service was back. Here the
      handler only starts a thread; the connect happens there, and a failure
      closes just that forwarded connection (one warning per
      ``UNREACHABLE_WARN_EVERY``). The tunnel check still passes: it tests
      the remote listener, which is fine.
    - fabric's teardown stops the relay threads one at a time, up to 1 s each
      (their ``select`` timeout); here all are told to stop, then joined.

    The relay is fabric's ``Tunnel``. It uses ``conn.transport`` directly, so
    it never logs in again by itself; the caller makes sure the transport is
    up (GuardedForward does), and bounds the set-up and teardown waits."""
    transport = conn.transport
    lock = threading.Lock()
    tunnels = []
    state = {"closed": False}
    connect_failed = RateLimitedWarnings(UNREACHABLE_WARN_EVERY)
    unreachable_limiter = RateLimitedWarnings(UNREACHABLE_WARN_EVERY)
    since_prune = [0]

    def unreachable(exc):
        with lock:
            if state["closed"] or not transport.is_active():
                # Either this forward is being torn down, or the transport is
                # gone and the connection failed because of that: the other end
                # did not refuse it. A warning would read as a new fault. A
                # target that is really down warns again on the next check,
                # which travels through the next forward and its fresh limiter.
                logger.debug("a forwarded connection failed while the transport "
                             "was going away: %s", exc)
                return
        unreachable_limiter.warn(
            f"cannot reach the local service {local_host}:{local_port} ({exc}): "
            f"closing the forwarded connection; the tunnel stays up")

    def connect(channel):
        sock = socket.socket()
        try:
            sock.settimeout(LOCAL_CONNECT_TIMEOUT)
            sock.connect((local_host, local_port))
            sock.settimeout(None)
        except OSError as exc:
            sock.close()
            unreachable(exc)        # say why before the client sees the close
            channel.close()
            return
        try:
            with lock:
                if not state["closed"]:
                    _add_relay(tunnels, channel, sock, since_prune)
                    return
        except Exception as exc:
            connect_failed.warn(f"cannot handle a forwarded connection: {exc}")
        sock.close()               # torn down, or no relay could start
        channel.close()

    def handler(channel, origin, server):
        # Runs in paramiko's transport thread: must neither block nor raise.
        try:
            threading.Thread(target=connect, args=(channel,), daemon=True,
                             name="priestsh-forward-connect").start()
        except Exception as exc:
            connect_failed.warn(f"cannot handle a forwarded connection: {exc}")

    transport.request_port_forward(address="localhost", port=remote_port,
                                   handler=handler)
    try:
        yield
    finally:
        with lock:
            state["closed"] = True
            live = list(tunnels)
        _stop_relays(live)
        connect_failed.flush("forwarded connections (no worker thread)")
        unreachable_limiter.flush("forwarded connections (the local service is "
                                  "unreachable)")
        # Same reasoning as the forward's join: cancel_port_forward sends a
        # global request and waits for the reply, and paramiko's wait loop runs
        # until the transport goes inactive -- which a frozen transport thread
        # never does. An abandoned reverse forward would hang the shutdown.
        if not sys.is_finalizing():
            transport.cancel_port_forward(address="localhost", port=remote_port)


class ReverseTunnelStrategy(TunnelStrategy):
    """ssh -R: remote_port on the remote host -> localhost:local_port."""

    def __init__(self, local_port, remote_port, probe_timeout=PROBE_TIMEOUT):
        self.local_port = local_port
        self.remote_port = remote_port
        self.probe_timeout = probe_timeout

    def describe(self):
        return (f"reverse tunnel: remote port {self.remote_port} "
                f"-> local port {self.local_port}")

    def open(self, conn):
        return reverse_forward(conn, self.remote_port, self.local_port)

    def check_health(self, conn):
        # End-to-end probe of the reverse listener with NO remote command: open
        # a direct-tcpip channel to 127.0.0.1:<remote_port> on the remote. sshd
        # services this as a port-forward channel (a plain connect(), NOT a
        # login session), so it never calls pam_open_session() — no
        # pam_unix(sshd:session) entry — and it reuses the existing transport,
        # so no re-auth. The open succeeds iff the remote reverse listener is
        # alive and accepting, i.e. "is the tunnel actually usable right now?".
        # This catches a "live drop" (connection up, forward silently dead) that
        # a transport-liveness check would miss. A successful probe loops back
        # through the -R forward and briefly connects to the local service, then
        # closes — identical to what the old `nc -zv` check did.
        try:
            transport = conn.transport
            if transport is None or not transport.is_active():
                return False
            chan = transport.open_channel(
                "direct-tcpip",
                ("127.0.0.1", self.remote_port),
                ("127.0.0.1", 0),
                timeout=self.probe_timeout,
            )
            chan.close()
        except Exception as e:
            logger.warning("reverse tunnel check failed: %s", e)
            return False
        return True

    def needs_remote_cleanup(self):
        return True


class RateLimitedWarnings:
    """At most one warning per ``every`` seconds, counting the ones it swallowed.

    The failures it is for happen in floods -- a connection storm, a moment
    without file descriptors -- and one line per connection on a console nobody
    rotates is not information, it is the loss of the signal. The file log keeps
    every suppressed line at DEBUG; this protects stderr and the journal.

    ``flush()`` reports what a burst swallowed once the burst is over, because
    the count otherwise leaves with the object: a recreate or a reconnect throws
    the limiter away, and the next loud warning may be about something else,
    hours later. It gives the wall-clock span rather than "in the last Ns",
    which is a lie whenever the flush comes later than the burst."""

    def __init__(self, every):
        self._every = every
        self._lock = threading.Lock()
        self._warned = float("-inf")
        self._quiet = 0
        self._first = None      # wall clock of the first swallowed event
        self._last = None

    def warn(self, message):
        with self._lock:
            now = time.monotonic()
            if now - self._warned < self._every:
                self._quiet += 1
                wall = time.time()
                self._first = wall if self._first is None else self._first
                self._last = wall
                logger.debug("%s (suppressed)", message)
                return False           # swallowed: the file log has it
            quiet, first, last = self._quiet, self._first, self._last
            self._warned, self._quiet, self._first, self._last = now, 0, None, None
            what = message
        more = f"; {quiet} more failures since the last warning" if quiet else ""
        logger.warning("%s%s", what, more)
        return True            # this failure reached stderr

    def flush(self, what="failures"):
        """Report a burst that has ended, or nothing if there was none."""
        with self._lock:
            quiet, first, last = self._quiet, self._first, self._last
            self._quiet, self._first, self._last = 0, None, None
        if not quiet:
            return
        # "N more", never a total: the loud warning already said one of them.
        span = ""
        if first is not None and last is not None and last - first >= 1:
            fmt = "%Y-%m-%d %H:%M:%S"
            span = (f" between {time.strftime(fmt, time.localtime(first))}"
                    f" and {time.strftime(fmt, time.localtime(last))}")
        logger.warning("%d more %s were dropped%s", quiet, what, span)


def _stop_relays(relays):
    """Stop every relay, then join them -- in bounded time.

    A relay only looks at its stop flag between the halves of a 1 s ``select``,
    and fabric's ``Tunnel`` relays with a *blocking* ``sendall`` on the other end:
    a local client that stopped reading while the remote keeps sending leaves the
    relay asleep in that ``sendall``, where neither the stop flag nor the transport
    watchdog reaches it (the watchdog closes the channel, which unblocks the
    paramiko side but not a write to a local socket). An unbounded join there
    would hang the teardown, and with it the reconnect and the exit on SIGTERM.
    So: stop them all, join against a shared deadline, then shut the sockets of
    the ones still up -- which makes the blocked ``sendall`` fail -- and join
    again against a second deadline.
    """
    for relay in relays:
        relay.finished.set()
    deadline = time.monotonic() + RELAY_STOP_TIMEOUT
    for relay in relays:
        relay.join(max(0.0, deadline - time.monotonic()))

    stuck = [relay for relay in relays if relay.is_alive()]
    if not stuck:
        return
    logger.warning("%d forwarded connection(s) did not stop; closing them", len(stuck))
    for relay in stuck:
        try:
            relay.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            relay.channel.close()
        except Exception as exc:            # one stuck relay must not hide the rest
            logger.debug("could not close the channel of a stuck relay: %s", exc)
    deadline = time.monotonic() + RELAY_STOP_TIMEOUT
    for relay in stuck:
        relay.join(max(0.0, deadline - time.monotonic()))
    for relay in stuck:
        if relay.is_alive():
            logger.warning("a forwarded connection will not stop; leaving it to finish "
                           "on its own (it is a daemon thread)")


def _wait_for_wake(wake_r, timeout=1.0):
    """Wait for the teardown's wake byte, or for ``timeout``. Returns True if it
    came. Used where a loop would otherwise sleep where nothing can wake it.

    ``poll``, not ``select``: the wake socket is created beside the listener, so
    it is past descriptor 1023 exactly when the listener is, and ``select``
    raises ValueError there -- which would read as "the teardown is here" and end
    the accept loop without a word."""
    poller = select.poll()
    poller.register(wake_r, select.POLLIN)
    try:
        return bool(poller.poll(int(timeout * 1000)))
    except OSError:
        return True               # the socket is gone: the teardown is here


def _add_relay(tunnels, channel, sock, since_prune):
    """Record a relay for ``channel``/``sock``, now and then dropping the ones
    that finished.

    A finished ``Tunnel`` keeps its channel, both sockets and its buffers alive
    (measured at ~10 KB per finished connection), and the forward's health check
    opens one of these every few seconds, so an idle healthy forward would
    otherwise grow by tens of megabytes a day for the life of the session.

    Dropping them is a scan of the live list, and this runs under the forward's
    lock, so it happens once every ``PRUNE_EVERY`` connections instead of once
    per connection (measured 1.36 ms per new connection at 2000 live relays).
    ``since_prune`` is the caller's counter, so the bound on held memory is
    ``PRUNE_EVERY`` finished relays, not zero.

    Raises if the thread cannot start (a pids limit in a connection flood). It
    closes nothing: ``Channel.close`` can wait for window on a stalled link, and
    the caller does it outside the lock, where a teardown is not held up."""
    since_prune[0] += 1
    if since_prune[0] >= PRUNE_EVERY:
        tunnels[:] = [relay for relay in tunnels if relay.is_alive()]
        since_prune[0] = 0
    relay = Tunnel(channel=channel, sock=sock, finished=threading.Event())
    relay.start()
    tunnels.append(relay)
    return relay


@contextlib.contextmanager
def local_forward(conn, local_port, remote_port, remote_host="localhost",
                  local_host="localhost"):
    """``ssh -L local_port:remote_host:remote_port`` on ``conn``'s transport:
    fabric's ``forward_local``, minus four defects.

    - fabric's accept loop opened each forwarded connection's ``direct-tcpip``
      channel inline, with no error handling. A refused remote target raised
      inside the ``TunnelManager`` thread and ended it: invoke's thread wrapper
      keeps the dead thread's frame, and with it the listening socket, so the
      port stayed bound with nobody accepting -- local clients hung while the
      tunnel check (a local connect) kept passing -- and the forward's exit then
      re-raised the stored exception. Here every client gets a worker thread, and
      a failed open closes just that client (one warning per
      ``UNREACHABLE_WARN_EVERY``): what ``ssh -L`` does with a dead target.
    - The same inline open ran with paramiko's default channel timeout
      (``Transport.channel_timeout``, 1 h), so one peer whose remote was slow to
      answer blocked every new connection behind it. Here the open happens off
      the accept loop, in a worker per client, and it is deliberately given no
      deadline of its own: ``ssh -L`` waits for the open too, and a client-facing
      bound drops a connection that a busy link would have served (and paramiko
      sends no CLOSE for an abandoned open, so that channel stays open on the
      remote for the life of the session).
    - fabric's teardown stopped its relay threads one at a time and joined each
      (an idle one notices its stop flag within its 1 s ``select`` timeout), so
      ~10 idle forwarded connections overran ``REPLY_TIMEOUT`` on a healthy
      link, and ``GuardedForward``'s watchdog turned a layer-1 tunnel recreate
      into a layer-2 reconnect. Here all of them are told to stop, then joined.
    - ``listen(1)`` -- a burst of connections overflows the backlog -- and a
      10 ms busy-poll accept loop become a real backlog and a ``select`` with a
      timeout.

    The relay is fabric's ``Tunnel``, as in ``reverse_forward``. It uses
    ``conn.transport`` directly, so it never logs in again by itself; the caller
    makes sure the transport is up (GuardedForward does), and bounds the set-up
    and the teardown waits."""
    transport = conn.transport
    lock = threading.Lock()
    tunnels = []
    state = {"closed": False, "no_fd_since": None, "no_fd_loud": False}
    serve_failed = RateLimitedWarnings(UNREACHABLE_WARN_EVERY)
    fd_exhausted = RateLimitedWarnings(UNREACHABLE_WARN_EVERY)
    unreachable_limiter = RateLimitedWarnings(UNREACHABLE_WARN_EVERY)
    since_prune = [0]

    def unreachable(exc):
        with lock:
            if state["closed"] or not transport.is_active():
                # Either this forward is being torn down, or the transport is
                # gone and the connection failed because of that: the other end
                # did not refuse it. A warning would read as a new fault. A
                # target that is really down warns again on the next check,
                # which travels through the next forward and its fresh limiter.
                logger.debug("a forwarded connection failed while the transport "
                             "was going away: %s", exc)
                return
        unreachable_limiter.warn(
            f"cannot reach the remote service {remote_host}:{remote_port} ({exc}): "
            f"closing the forwarded connection; the tunnel stays up")

    def serve(client, addr):
        """One local client: open its channel on the remote, then relay it."""
        try:
            channel = transport.open_channel(
                "direct-tcpip", (remote_host, remote_port), addr)
        except Exception as exc:
            unreachable(exc)        # say why before the client sees the close
            client.close()
            return
        try:
            with lock:
                if not state["closed"]:
                    _add_relay(tunnels, channel, client, since_prune)
                    return
        except Exception as exc:
            serve_failed.warn(f"cannot serve a forwarded connection: {exc}")
        # Outside the lock, and for both ways of getting here: the forward was
        # torn down while this channel was opening, or no relay could start.
        # Channel.close sends EOF and CLOSE, which can wait for window on a
        # stalled link, so a teardown must not be queued behind it.
        channel.close()
        client.close()

    def accept_loop():
        """Hand every local client to a worker thread, until the forward is torn
        down. Fabric's accept loop did the same, but it also opened the channels
        there; here it only accepts, and waits in ``select`` with a timeout
        instead of busy-polling every 10 ms. It closes the listener itself, so
        the port is free by the time the teardown's join returns, and nothing
        ever selects on a descriptor another thread closed.

        The listener is non-blocking on purpose: a ``select`` that timed out, or
        one that reported a connection that was already gone, must not leave
        this thread asleep in ``accept()`` -- the teardown joins it, and a
        thread nothing can wake turns a clean stop into a killed process.

        Not every ``accept()`` error means "the listener went away": Linux
        documents a set of errnos to treat like EAGAIN, and running out of file
        descriptors -- a couple of fds per relay -- is a condition this recovers
        from, not one to die quietly in.

        ``poll`` rather than ``select``: ``select`` raises ValueError for any
        descriptor at or above 1024, which is exactly the state an operator who
        raised the fd limit and then ran out of them is in. The wait is on
        ``wake_r`` too, so a back-off can be ended by a teardown."""
        poller = select.poll()
        poller.register(listener, select.POLLIN)
        poller.register(wake_r, select.POLLIN)
        try:
            while True:
                try:
                    events = dict(poller.poll(int(ACCEPT_POLL * 1000)))
                except OSError as exc:       # the listener went away under us
                    logger.warning("cannot wait for forwarded connections: %s", exc)
                    return
                if wake_r.fileno() in events or state["closed"]:
                    return
                if listener.fileno() not in events:
                    # Nothing to accept. The listener is also non-blocking and
                    # accept() also tolerates EAGAIN, so this is a third way to
                    # say the same thing -- each of the three has a test that
                    # reaches its own path, and the original bug was an accept()
                    # on a poll that had said nothing.
                    continue
                try:
                    client, addr = listener.accept()
                except BlockingIOError:         # nothing pending after all
                    continue
                except OSError as exc:
                    code = getattr(exc, "errno", None)
                    if code in TRANSIENT_ACCEPT_ERRNOS:
                        continue           # this connection is gone, not the listener
                    if code in (errno.EMFILE, errno.ENFILE):
                        if state["no_fd_since"] is None:
                            state["no_fd_since"] = time.monotonic()
                            state["no_fd_loud"] = fd_exhausted.warn(
                                f"out of file descriptors; retrying the "
                                f"forwarded connections: {exc}")
                        # The backlog stays full while the descriptors are gone,
                        # so wait -- on the wake socket, which a teardown can end.
                        if _wait_for_wake(wake_r):
                            return
                        continue
                    logger.warning("cannot accept forwarded connections: %s", exc)
                    return
                if state["no_fd_since"] is not None:
                    # Nothing was lost: the backlog was served as soon as the
                    # descriptors came back. Only an episode that was *reported*
                    # gets a line here -- INFO goes to stderr like a warning
                    # does, and a shortage that flaps under a connection storm
                    # would otherwise put one line a second on the journal.
                    took = time.monotonic() - state["no_fd_since"]
                    loud, state["no_fd_since"] = state["no_fd_loud"], None
                    logger.log(logging.INFO if loud else logging.DEBUG,
                               "accepting forwarded connections again after %.0fs "
                               "without file descriptors", took)
                client.setblocking(True)     # see the note in the comment below
                try:
                    client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                except OSError as exc:
                    logger.debug("cannot disable Nagle on a forwarded "
                                 "connection: %s", exc)
                try:
                    threading.Thread(target=serve, args=(client, addr),
                                     daemon=True,
                                     name="priestsh-forward-serve").start()
                except Exception as exc:
                    serve_failed.warn(f"cannot handle a forwarded connection: {exc}")
                    client.close()
        finally:
            listener.close()

    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    wake_r, wake_w = socket.socketpair()
    try:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((local_host, local_port))
        listener.listen(LOCAL_LISTEN_BACKLOG)
        # Non-blocking, so accept() can never sleep: the teardown joins this
        # thread. The accepted sockets are set blocking again by hand, because
        # CPython's accept() only forces blocking when the listener had a
        # *positive* timeout (Lib/socket.py, issue #7995) and this one has 0 --
        # on Linux accept(2) does not pass O_NONBLOCK on, but on macOS it does,
        # and a relay's blocking sendall would then fail on the first slow client.
        listener.setblocking(False)
        acceptor = threading.Thread(target=accept_loop, daemon=True,
                                    name="priestsh-forward-accept")
        acceptor.start()
    except BaseException:
        # No half-open forward: nothing may be left bound or waiting.
        listener.close()
        wake_r.close()
        wake_w.close()
        raise

    try:
        yield
    finally:
        with lock:
            state["closed"] = True
            live = list(tunnels)
        try:
            wake_w.sendall(b"\0")      # take the accept thread out of select()
        except OSError:
            pass
        # Not while the interpreter is shutting down: a forward abandoned
        # without its __exit__ is finalised by the shutdown GC, and daemon
        # threads are frozen by then, so this join would never return and the
        # process would never exit -- a hung pytest instead of a failing one.
        # Nothing needs freeing at that point; the OS frees it all.
        if not sys.is_finalizing():
            acceptor.join()            # it closes the listener: port free again
        wake_r.close()
        wake_w.close()
        _stop_relays(live)
        # A burst that ended is reported here, while the count still exists.
        serve_failed.flush("forwarded connections (no worker thread)")
        unreachable_limiter.flush("forwarded connections (the remote refused)")


class ForwardTunnelStrategy(TunnelStrategy):
    """ssh -L: local_port on the local machine -> remote's localhost:remote_port."""

    def __init__(self, local_port, remote_port, probe_timeout=PROBE_TIMEOUT):
        self.local_port = local_port
        self.remote_port = remote_port
        self.probe_timeout = probe_timeout

    def describe(self):
        return (f"forward tunnel: local port {self.local_port} "
                f"-> remote port {self.remote_port}")

    def open(self, conn):
        # local_forward binds synchronously, so a taken port raises here anyway;
        # probe first so the operator gets the explanation before any SSH work
        # starts. Fabric's forward_local ran its bind in a thread and swallowed
        # the failure, leaving a context manager that "succeeded" with no local
        # listener -- which is why this check exists.
        self._preflight_bind()
        return local_forward(conn, local_port=self.local_port,
                             remote_port=self.remote_port)

    def _preflight_bind(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            # SO_REUSEADDR, exactly as the real listener sets it. Without it the
            # bind also fails against a TIME-WAIT or FIN-WAIT-2 socket left over
            # from a past connection on this port -- which this forward's own
            # teardown leaves behind every time it closes a live client -- and a
            # failed preflight is a layer-2 reconnect, not a layer-1 recreate: the
            # tool would re-login on a growing backoff for the ~60 s the kernel
            # keeps the socket, instead of reopening the forward.
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("127.0.0.1", self.local_port))
        except OSError as exc:
            raise RuntimeError(
                f"cannot bind local port {self.local_port}: {exc}. "
                f"Check that the port is free and that you have permission "
                f"to bind it (ports <1024 need root)."
            ) from exc
        finally:
            sock.close()

    def check_health(self, conn):
        # Two halves, because the listener is local to this process: a connect to
        # 127.0.0.1 proves the forward exists, and only that. A remote that has
        # stopped answering -- a NAT timeout, a wedged sshd, a link that went
        # silent -- leaves both the listener and the TCP connection looking fine,
        # and every new client then pins a worker thread and an fd waiting for a
        # channel open that never completes. The second half is the round trip.
        try:
            with socket.create_connection(("127.0.0.1", self.local_port),
                                          timeout=self.probe_timeout):
                pass
        except OSError as e:
            logger.warning("forward tunnel check failed: %s", e)
            return False
        return self._remote_answers(conn)

    def _remote_answers(self, conn):
        """Ask the remote to answer at all: the request OpenSSH's
        ``ServerAliveInterval`` sends, which sshd replies to with REQUEST_FAILURE.

        The answer is not the point; the round trip is. It opens no channel and no
        session, so like the reverse probe it costs nothing in the remote's auth
        log. ``global_request`` gives up by itself once the transport is gone (it
        polls ``active`` every 0.1 s); a remote whose TCP is up but which never
        replies is what the watchdog is for, and a fired watchdog closes the
        transport, which ends the session and takes us to layer 2 -- the same
        recovery reverse mode gets from its probe."""
        transport = conn.transport
        # REPLY_TIMEOUT, not probe_timeout: the watchdog's job here is to end a
        # wait that will never be answered, and a *busy* link answers late. The
        # request queues behind the forward's own data -- up to a channel window
        # per busy channel -- so a 2 s bound cut every upload on an uplink below
        # about 7 Mbit/s at its first check, and a fired watchdog closes the
        # transport, which made that a session kill rather than a failed check.
        started = time.monotonic()
        with TransportWatchdog(conn, max(REPLY_TIMEOUT, self.probe_timeout),
                               "the remote's answer to a keep-alive request"):
            try:
                transport.global_request("keepalive@openssh.com", wait=True)
            except Exception as exc:
                # A failed check is explained by the watchdog's WARNING or by
                # layer 2's reconnect -- never by an "answer" line, so this says
                # how long it waited and nothing more.
                logger.debug("the remote did not answer a keep-alive request in "
                             "%.1fs: %s", time.monotonic() - started, exc)
                return False
        took = time.monotonic() - started
        # ``is_active()`` and not just "no exception": paramiko's
        # ``global_request(wait=True)`` *returns None* once the transport is
        # gone (transport.py's wait loop returns when ``active`` goes false), so
        # a dead remote would otherwise log "took 3.0s" on the line after the
        # watchdog said it never answered.
        if took > self.probe_timeout and transport.is_active():
            # The link is nearing the bound that would decide it is dead. Worth
            # an INFO line for whoever is watching a slow uplink; it is also how
            # the integration test proves a green run was a *throttled* run.
            logger.info("the remote's answer to a keep-alive request took %.1fs; "
                        "--probe-timeout is %ds", took, self.probe_timeout)
        # No "the guard fired" branch here: _fire closes the transport, so the
        # check above returns first. _fire has already logged why.
        return bool(transport.is_active())


def make_strategy(mode, local_port, remote_port, probe_timeout=PROBE_TIMEOUT):
    if mode == "reverse":
        return ReverseTunnelStrategy(local_port, remote_port, probe_timeout)
    if mode == "forward":
        return ForwardTunnelStrategy(local_port, remote_port, probe_timeout)
    raise ValueError(f"unknown mode: {mode!r}")


# ---------------------------------------------------------------------------
# Persistent tunnel
# ---------------------------------------------------------------------------

class TransportWatchdog:
    """Close the SSH transport if a step that waits on the remote overruns.

    paramiko waits for the remote's reply with no time limit at several points
    this tool goes through: opening a channel and starting a command (invoke's
    own ``timeout`` starts only after both), ``request_port_forward``, and
    ``cancel_port_forward`` when a forward is torn down. On a silently dead
    link no reply ever comes, so each would sit there until TCP's retransmit
    timeout (~15 min) -- and a SIGTERM with it. Closing the transport wakes
    every one of those waits at once.

    Armed on creation; ``cancel()`` disarms it. Once ``cancel()`` has returned,
    ``fired`` is final: a timer that had not fired by then never will. Usable
    as a context manager, which cancels on exit."""

    def __init__(self, conn, timeout, what):
        self.fired = False
        self.what = what
        self.timeout = timeout
        self._conn = conn
        self._cancelled = False
        self._lock = threading.Lock()
        self._timer = threading.Timer(timeout, self._fire)
        self._timer.daemon = True
        self._timer.start()

    @property
    def reason(self):
        return f"{self.what} did not finish within {self.timeout}s"

    def _fire(self):
        with self._lock:
            if self._cancelled:
                return
            self.fired = True
        logger.warning("%s; closing the SSH transport", self.reason)
        transport = getattr(self._conn, "transport", None)
        if transport is not None:
            try:
                transport.close()
            except Exception as exc:
                logger.debug("closing the transport failed: %s", exc)

    def cancel(self):
        with self._lock:
            self._cancelled = True
        self._timer.cancel()

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        self.cancel()
        return False


def require_connection(conn, when):
    """Raise SshConnectionFailed unless ``conn``'s transport is still up.

    Fabric's ``@opens`` silently logs in again when a Connection whose
    transport is gone is used (``conn.run``, ``conn.forward_remote``, ...) --
    a session without the cleanup and keep-alive set-up of a real one. Check
    first, and let the caller reconnect properly instead."""
    if not conn.is_connected:
        raise SshConnectionFailed(f"the SSH connection is gone ({when})")


class GuardedForward:
    """A TunnelStrategy's forward, as a context manager whose set-up and
    tear-down are each bounded by a TransportWatchdog (``REPLY_TIMEOUT``).

    Set-up raises SshConnectionFailed if the connection is gone or dies, or
    the request gets no reply in time, and ForwardRefused if the remote says
    no on a live connection. Tear-down raises SshConnectionFailed if the
    watchdog had to close the transport -- in place of the TunnelCheckFailed
    being handled, so the caller reconnects instead of recreating the forward
    on a dead link -- except while the process is exiting (SystemExit /
    KeyboardInterrupt), which always goes through, even if the teardown
    itself fails."""

    def __init__(self, conn, strategy):
        self.conn = conn
        self.strategy = strategy
        self._forward = None

    def __enter__(self):
        require_connection(self.conn, "before the forward request")
        self._forward = self.strategy.open(self.conn)
        guard = TransportWatchdog(self.conn, REPLY_TIMEOUT, "the forward request")
        try:
            try:
                result = self._forward.__enter__()
            finally:
                guard.cancel()
        except Exception as exc:
            if guard.fired:
                raise SshConnectionFailed(guard.reason) from exc
            if not self.conn.is_connected:
                raise SshConnectionFailed(
                    f"the SSH connection died during the forward request ({exc})") from exc
            if isinstance(exc, SSHException) and "forwarding request denied" in str(exc):
                raise ForwardRefused(
                    f"the remote refused to listen on port {self.strategy.remote_port}: "
                    f"it is in use (e.g. by a live session), or forwarding is not "
                    f"allowed there") from exc
            raise
        if guard.fired:            # the reply came, but the transport is closed now
            try:
                self._forward.__exit__(None, None, None)
            except Exception as exc:
                logger.debug("releasing the forward failed: %s", exc)
            raise SshConnectionFailed(guard.reason)
        return result

    def __exit__(self, exc_type, exc, tb):
        exiting = exc_type is not None and not issubclass(exc_type, Exception)
        guard = TransportWatchdog(self.conn, REPLY_TIMEOUT, "the tunnel teardown")
        try:
            try:
                suppressed = self._forward.__exit__(exc_type, exc, tb)
            finally:
                guard.cancel()
        except Exception as err:
            if exiting:            # never let a failed teardown stop an exit
                logger.debug("tearing the tunnel down failed while exiting: %s", err)
                return False
            if guard.fired:
                raise SshConnectionFailed(guard.reason) from err
            raise
        if guard.fired and not exiting:
            raise SshConnectionFailed(guard.reason) from exc
        return suppressed


class PersistentTunnel:
    def __init__(self,
                 remote_host,
                 remote_user,
                 strategy,
                 keep_alive_interval,
                 keep_alive_count,
                 gate_time=30,
                 tunnel_check_every=DEFAULT_TUNNEL_CHECK_EVERY,
                 tunnel_check_retries=DEFAULT_TUNNEL_CHECK_RETRIES):
        self.remote_host = remote_host
        self.remote_user = remote_user
        self.strategy = strategy
        self.keep_alive_interval = keep_alive_interval
        self.keep_alive_count = keep_alive_count
        self.gate_time = gate_time
        self.tunnel_check_every = tunnel_check_every
        self.tunnel_check_retries = tunnel_check_retries

    def keep_alive_check(self, conn):
        """Confirm the SSH transport is up WITHOUT running a remote command.

        The previous implementation ran ``echo keep alive`` every tick — an
        exec session on the remote, so sshd logged a
        ``pam_unix(sshd:session): session opened/closed`` pair for every single
        keep-alive, flooding the auth log. An SSH_MSG_IGNORE (``send_ignore``)
        is a protocol no-op: no channel, no PAM session, no remote log entry.

        Detection caveat: this is a cheap *liveness ping*, not a strong
        dead-peer detector. ``send_ignore()`` only errors on a hard-dead socket;
        on a black-holed/stalled link the write buffers and ``is_active()`` can
        stay True until paramiko's read thread errors or TCP times out
        (minutes). Prompt detection of a silently-dead tunnel is carried by the
        layer-1 probes, which run every ``HealthMonitor.TUNNEL_CHECK_EVERY``
        ticks: the reverse one (a direct-tcpip channel, ``probe_timeout``) and
        the forward one (a local connect plus a keep-alive request to the remote,
        bounded by ``REPLY_TIMEOUT``)."""
        try:
            transport = conn.transport
            if transport is None or not transport.is_active():
                return False
            transport.send_ignore()
        except Exception as e:
            logger.warning("keep alive failed: %s", e)
            return False
        return True

    def main_loop(self, conn):
        monitor = HealthMonitor(self.tunnel_check_every)
        while True:
            ok = self.keep_alive_check(conn)
            monitor.note_keepalive(ok)

            if not ok:
                logger.warning("keep-alive failure %d/%d",
                               monitor.consecutive_failures, self.keep_alive_count)
                if monitor.consecutive_failures >= self.keep_alive_count:
                    raise SshConnectionFailed(
                        f"{monitor.consecutive_failures} consecutive keep-alive failures")

            if monitor.should_check_tunnel():
                if not self.strategy.check_health(conn):
                    raise TunnelCheckFailed

            time.sleep(self.keep_alive_interval)

    def _open_ssh_connection(self):
        """Resolve SSH config and return an unopened Fabric Connection.

        Honors ProxyJump/ProxyCommand via Fabric's ``gateway=`` and bounds the
        TCP connect with ``CONNECT_TIMEOUT`` so a black-holed peer can never
        wedge ``conn.open()`` (the outer loop must always get a chance to retry).
        """
        hostname, user, identity_files = get_connection_details(self.remote_host)
        effective_user = self.remote_user if self.remote_user else user
        gateway = get_proxy_gateway(self.remote_host)
        logger.info("connecting to host: %s", self.remote_host)
        logger.info("       resolved to: %s@%s", effective_user, hostname)
        if gateway is not None:
            logger.info("       via gateway: %s", gateway)
        return Connection(
            host=hostname,
            user=effective_user,
            gateway=gateway,
            connect_kwargs=connect_kwargs_for(identity_files))

    @staticmethod
    def _close_gateway(conn):
        """Close a ProxyJump gateway connection once its session is over.

        Fabric's ``Connection.close()`` leaves ``conn.gateway`` open, and every
        session builds a new gateway, so each reconnect would leak a socket and
        a paramiko thread until the process hit its fd limit and could never
        connect again. A ProxyCommand gateway is a string: nothing to close."""
        gateway = getattr(conn, "gateway", None)
        if gateway is None or isinstance(gateway, str):
            return
        try:
            gateway.close()
        except Exception as exc:
            logger.debug("closing the gateway failed: %s", exc)

    def _free_remote_port(self, conn):
        """Reverse mode: on THIS session's connection, before the forward is
        requested, kill a *stale* ssh session still holding the remote port.

        Done at the start of every SSH session, not only at process start.
        After a silent network drop the remote sshd keeps the dead session --
        and its listener on the port -- until its own dead-peer detection
        fires, which with ``ClientAliveInterval 0`` (the OpenSSH default) is
        only the kernel's ~2 h TCP keepalive. Until then every reconnect's
        forward request is refused. Only an sshd session whose connection
        received nothing for ``STALE_AFTER_KEEPALIVES`` keep-alive intervals is
        killed: a live holder -- e.g. another copy of this tool, which hears
        from its client every interval -- is left alone, so two copies never
        take turns killing each other; this one is refused and waits, with
        backoff, as a standby. NOT done when the tunnel is only recreated
        inside a live session (layer 1): there the holder may be this very
        session. A few bounded remote commands per reconnect (one when the
        port is free), never per tick. Failures are logged and non-fatal --
        except a lost connection, which ends the session."""
        if not self.strategy.needs_remote_cleanup():
            return
        try:
            RemoteCleanup(
                remote_port=self.strategy.remote_port,
                stale_after=STALE_AFTER_KEEPALIVES * self.keep_alive_interval,
            ).free_port(conn)
        except SshConnectionFailed:
            raise
        except Exception as exc:
            logger.warning("remote cleanup failed (continuing anyway): %s", exc)

    def _serve_tunnel(self, conn):
        """Open the tunnel and run the main loop; recover from TunnelCheckFailed
        by recreating the tunnel context inside the same SSH connection.

        After ``tunnel_check_retries`` consecutive failures *without a healthy
        interval*, escalate to a full reconnect (raise SshConnectionFailed) so a
        permanently-dead forward on an otherwise-healthy SSH connection can't
        spin here forever. A run that lasted long enough to have passed at least
        one tunnel check resets the counter — only a tight
        recreate->fail->recreate spin escalates.

        Each forward is a GuardedForward: its set-up and tear-down are bounded,
        a dead link during either becomes SshConnectionFailed (a full
        reconnect), and a forward is never recreated on a closed transport."""
        failures = 0
        healthy_run = (self.tunnel_check_every + 1) * self.keep_alive_interval
        while True:
            t0 = time.monotonic()
            try:
                with GuardedForward(conn, self.strategy):
                    self.main_loop(conn)
            except TunnelCheckFailed:
                require_connection(conn, "after a failed tunnel check")
                if time.monotonic() - t0 >= healthy_run:
                    failures = 0          # recreated tunnel worked for a while
                failures += 1
                if failures >= self.tunnel_check_retries:
                    raise SshConnectionFailed(
                        f"{failures} consecutive tunnel-check failures; "
                        f"escalating to a full reconnect")
                logger.warning("tunnel check failed (%d/%d), recreating tunnel",
                               failures, self.tunnel_check_retries)
            time.sleep(TUNNEL_RECREATE_DELAY)

    def _run_one_ssh_session(self, backoff):
        """One full SSH-connection lifecycle. Returns only if an exception
        propagates out (the outer loop handles retry + backoff).

        The backoff is reset ONLY if the session stayed up past ``gate_time``
        (cf. C autossh's AUTOSSH_GATETIME). Resetting on a bare successful auth
        — which is what ``conn.open()`` proves — would let a connect-then-die
        loop (e.g. auth succeeds but the forward immediately fails) pin the
        backoff at its minimum and hammer the remote with a fresh login every
        ~1s. Gating the reset on real uptime makes such a loop climb
        1 -> 2 -> 4 -> ... -> 60s instead, while a genuinely healthy session
        still resets to a snappy retry."""
        conn = self._open_ssh_connection()
        try:
            with conn:
                conn.open()
                conn.transport.set_keepalive(self.keep_alive_interval)
                self._free_remote_port(conn)
                logger.info("setting up %s", self.strategy.describe())
                start = time.monotonic()
                try:
                    self._serve_tunnel(conn)
                finally:
                    uptime = time.monotonic() - start
                    if backoff.reset_if_session_outlived(uptime):
                        logger.debug("session up %.0fs (>= gate %ds): backoff reset",
                                     uptime, backoff.gate_time)
                    else:
                        logger.warning("session died after %.0fs (< gate %ds): "
                                       "keeping backoff to avoid fast-flap",
                                       uptime, backoff.gate_time)
        finally:
            self._close_gateway(conn)

    def create_tunnel(self):
        backoff = BackoffPolicy(gate_time=self.gate_time)
        while True:
            try:
                self._run_one_ssh_session(backoff)
            except SshConnectionFailed as exc:
                logger.warning("SSH connection failed: %s", exc)
            except ForwardRefused as exc:
                # Expected while a live session (e.g. another copy of this
                # tool, elsewhere) holds the remote port: wait as a standby,
                # without a traceback every retry.
                logger.warning("%s; retrying", exc)
            except KeyboardInterrupt:
                raise
            except Exception as exc:
                logger.error("unexpected error: %s", exc, exc_info=True)

            logger.info("waiting %ds before reconnecting...", backoff.current)
            backoff.sleep_and_advance()


# ---------------------------------------------------------------------------
# Remote cleanup
# ---------------------------------------------------------------------------

class RemoteCleanup:
    """
    Reverse mode: before a session requests the forward, kill a *stale* ssh
    session still holding the remote port -- typically this tool's own
    previous session, dropped silently, which the remote keeps for ~2 h with
    OpenSSH defaults. Runs over the caller's connection (``free_port(conn)``):
    no second login, and ProxyJump is honoured.

    A holder is killed only if it is an sshd process (``sshd``, or OpenSSH
    >= 9.8's ``sshd-session``) whose SSH connection has received no data for
    ``stale_after`` seconds, or is closing. A live session -- e.g. another copy
    of this tool, which hears from its client every keep-alive interval --, an
    sshd with no client connection at all (a daemon listening there) and any
    non-ssh process are left alone; so is everything when the facts can't be
    read. ``ss -p`` needs passwordless sudo on the remote (``sudo -n``: it
    never prompts). The kill runs as the remote user, so it can only end that
    user's own sessions. Every command never reads stdin and is bounded: by
    invoke's ``timeout`` once running, and by a TransportWatchdog before that.
    """
    MAX_CLEANUP_ITERATIONS = 10
    SSHD_NAMES = ("sshd", "sshd-session")
    # users:(("sshd-session",pid=123,fd=4),...) -- the pid may also end the
    # tuple, as in ("nc",pid=123)
    _HOLDER_RE = re.compile(r'\("([^"]*)",pid=(\d+)[,)]')
    _LASTRCV_RE = re.compile(r'\blastrcv:(\d+)')
    # The client has gone (FIN received or sent): the session is ending.
    CLOSING_STATES = ("CLOSE-WAIT", "LAST-ACK", "CLOSING", "FIN-WAIT-1", "FIN-WAIT-2")

    def __init__(self, remote_port, stale_after):
        self.remote_port = remote_port
        self.stale_after = stale_after   # seconds

    def _run(self, conn, cmd):
        """Run ``cmd`` on the remote: quiet, never reading stdin, bounded.

        invoke's ``timeout`` starts only once the command is running; opening
        the channel and starting the command wait on the remote with no limit,
        so a TransportWatchdog bounds the whole call. If it fires, the link is
        dead: SshConnectionFailed, and the session reconnects."""
        require_connection(conn, f"before `{cmd}`")
        guard = TransportWatchdog(conn, REMOTE_COMMAND_TIMEOUT + REPLY_TIMEOUT, f"`{cmd}`")
        try:
            try:
                return conn.run(cmd, warn=True, hide=True, in_stream=False,
                                timeout=REMOTE_COMMAND_TIMEOUT)
            finally:
                guard.cancel()
        except Exception as exc:
            if guard.fired:
                raise SshConnectionFailed(guard.reason) from exc
            raise

    @staticmethod
    def _why(result):
        return (result.stderr or "").strip() or f"exit {result.return_code}"

    def port_holders(self, conn):
        """[(process name, pid)] of everything listening on the remote port."""
        result = self._run(conn, f"sudo -n ss -tlnp '( sport = :{self.remote_port} )'")
        if result.failed:
            logger.warning("cannot list the holders of port %s on the remote: %s",
                           self.remote_port, self._why(result))
            return []
        holders, unnamed = set(), False
        for line in result.stdout.splitlines():
            if line.startswith("LISTEN"):
                found = self._HOLDER_RE.findall(line)
                holders.update(found)
                unnamed = unnamed or not found
        if unnamed and not holders:
            # sshd marks its session processes non-dumpable, so naming them
            # takes CAP_SYS_PTRACE -- which root lacks in e.g. a container.
            logger.warning("port %s is in use on the remote, but ss names no "
                           "process for it (root without CAP_SYS_PTRACE?): "
                           "cannot tell whether it is stale; leaving it",
                           self.remote_port)
        return sorted(holders, key=lambda h: (int(h[1]), h[0]))

    def idle_ms(self, conn, pids):
        """{pid: ms since that sshd process's SSH connection last received
        data}, from ``ss -tnpi``; None if it can't be read. A closing
        connection counts as infinitely idle; with several connections the
        most recent activity wins.

        Each socket line is followed by a tab-indented info line, whose
        ``lastrcv`` is omitted when it is 0. A session's SSH connection is any
        of its sockets that carries no forwarded traffic: skipped are sockets
        accepted on the forwarded port (local port == it) and probes to it
        (peer == loopback:port) -- guest traffic, which can go on even on a
        dead session. A pid with no SSH connection is absent from the result:
        it is connected to no client (e.g. a daemon), so it can't be judged."""
        result = self._run(conn, "sudo -n ss -tnpi")
        if result.failed:
            logger.warning("cannot read the remote's ssh connections: %s",
                           self._why(result))
            return None
        wanted = set(pids)
        idle, current, state = {}, set(), None

        def note(pid_set, ms):
            for pid in pid_set:
                idle[pid] = min(idle.get(pid, ms), ms)

        for line in result.stdout.splitlines():
            if line[:1] in ("\t", " "):          # info line of the socket above
                if current and state == "ESTAB":
                    m = self._LASTRCV_RE.search(line)
                    note(current, int(m.group(1)) if m else 0)
                current = set()
                continue
            current, state = set(), None
            fields = line.split()
            if len(fields) < 5 or fields[0] not in ("ESTAB",) + self.CLOSING_STATES:
                continue
            if self._carries_forwarded_traffic(fields[3], fields[4]):
                continue
            state = fields[0]
            current = {pid for _, pid in self._HOLDER_RE.findall(line)} & wanted
            if state != "ESTAB":
                note(current, float("inf"))
        return idle

    def _carries_forwarded_traffic(self, local, peer):
        """True for a socket accepted on the forwarded port, or a connection
        to it over loopback (a probe through the tunnel)."""
        port = str(self.remote_port)
        if local.rsplit(":", 1)[-1] == port:
            return True
        host, _, peer_port = peer.rpartition(":")
        return peer_port == port and self._is_loopback(host)

    @staticmethod
    def _is_loopback(host):
        host = host.strip("[]").split("%", 1)[0]
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            return False
        mapped = getattr(ip, "ipv4_mapped", None)
        return ip.is_loopback or bool(mapped and mapped.is_loopback)

    def stale_holders(self, conn):
        """Pids of the sshd sessions holding the port that are stale."""
        holders = self.port_holders(conn)
        if not holders:
            return []
        logger.info("found processes bound to port %s: %s", self.remote_port,
                    ", ".join(f"{name}[{pid}]" for name, pid in holders))
        others = [f"{n}[{p}]" for n, p in holders if n not in self.SSHD_NAMES]
        if others:
            logger.warning("port %s is held by %s, not an ssh session: leaving "
                           "it alone", self.remote_port, ", ".join(others))
        sshd = [p for n, p in holders if n in self.SSHD_NAMES]
        if not sshd:
            return []
        idle = self.idle_ms(conn, sshd)
        if idle is None:
            return []                            # can't tell: never kill blind
        unconnected = [p for p in sshd if p not in idle]
        if unconnected:
            logger.warning("port %s is held by sshd %s with no client connection "
                           "(a daemon?): leaving it alone", self.remote_port,
                           ", ".join(unconnected))
        limit = self.stale_after * 1000
        stale = [p for p in sshd if p in idle and idle[p] >= limit]
        live = [p for p in sshd if p in idle and idle[p] < limit]
        if live:
            logger.warning("port %s is held by a live ssh session %s (data within "
                           "%ss): leaving it alone; this copy's forward will be "
                           "refused until it goes", self.remote_port,
                           ", ".join(live), self.stale_after)
        return stale

    def kill_remote_process(self, conn, pids):
        result = self._run(conn, "kill -9 " + " ".join(sorted(set(pids), key=int)))
        if result.failed:
            logger.warning("kill %s on the remote failed: %s",
                           " ".join(pids), self._why(result))

    def free_port(self, conn):
        """Kill the stale ssh sessions holding ``remote_port``, over ``conn``.
        Stops as soon as a kill changes nothing. Returns the kill rounds."""
        rounds, previous = 0, None
        while (pids := self.stale_holders(conn)):
            if set(pids) == previous:
                logger.warning("killing %s did not free port %s; giving up",
                               ", ".join(pids), self.remote_port)
                break
            previous = set(pids)
            logger.info("killing stale ssh session(s) holding port %s: %s",
                        self.remote_port, ", ".join(pids))
            self.kill_remote_process(conn, pids)
            time.sleep(1)
            rounds += 1
            if rounds >= self.MAX_CLEANUP_ITERATIONS:
                logger.warning("reached max cleanup iterations (%d), giving up",
                               self.MAX_CLEANUP_ITERATIONS)
                break
        if rounds:
            logger.info("freed port %s on the remote after %d kill round(s)",
                        self.remote_port, rounds)
        return rounds


# ---------------------------------------------------------------------------
# One copy per tunnel
# ---------------------------------------------------------------------------

def acquire_instance_lock(mode, remote_host, local_port, remote_port, lock_dir=None):
    """Refuse to run a second copy of the same tunnel on this host.

    Takes an exclusive, non-blocking ``flock`` on a per-tunnel file in
    ``LOCK_DIR`` and returns the open file: keep a reference for the life of
    the process (the kernel drops the lock when the process exits, however it
    exits). Raises SystemExit naming the holder's pid if another copy holds
    it. Where locking is unavailable (e.g. an NFS home without lock support)
    it logs a warning and returns None: run unguarded rather than not at all.
    The file name carries this host's name, so a home shared over NFS by
    many hosts still means one copy per host; copies on different hosts are
    kept apart by the remote cleanup, which never kills a live session."""
    lock_dir = os.path.expanduser(lock_dir or LOCK_DIR)
    name = re.sub(r"[^A-Za-z0-9._-]", "_",
                  f"{socket.gethostname()}-{mode}-{remote_host}-"
                  f"{local_port}-{remote_port}") + ".lock"
    path = os.path.join(lock_dir, name)
    try:
        os.makedirs(lock_dir, exist_ok=True)
        fobj = open(path, "a+")
    except OSError as exc:
        logger.warning("cannot open the instance lock %s (%s); running without "
                       "the duplicate guard", path, exc)
        return None
    try:
        fcntl.flock(fobj, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        fobj.seek(0)
        holder = fobj.read().strip() or "?"
        fobj.close()
        raise SystemExit(f"priestsh: this tunnel is already running "
                         f"(pid {holder}, lock {path})")
    except OSError as exc:
        fobj.close()
        logger.warning("cannot lock %s (%s); running without the duplicate "
                       "guard", path, exc)
        return None
    fobj.seek(0)
    fobj.truncate()
    fobj.write(f"{os.getpid()}\n")
    fobj.flush()
    return fobj


# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

def setup_logging():
    """Configure logging to both stderr (INFO+) and a log file (DEBUG+)."""
    log_format = "%(asctime)s [%(levelname)s] %(name)s: %(message)s"
    log_date_format = "%Y-%m-%d %H:%M:%S"

    console_handler = logging.StreamHandler(sys.stderr)
    console_handler.setLevel(logging.INFO)
    console_handler.setFormatter(logging.Formatter(log_format, datefmt=log_date_format))

    log_dir = os.path.expanduser("~/.local/log")
    os.makedirs(log_dir, exist_ok=True)
    log_file = os.path.join(log_dir, "priestsh.log")
    file_handler = logging.FileHandler(log_file)
    file_handler.setLevel(logging.DEBUG)
    file_handler.setFormatter(logging.Formatter(log_format, datefmt=log_date_format))

    root = logging.getLogger()
    root.setLevel(logging.DEBUG)
    root.handlers.clear()
    root.addHandler(console_handler)
    root.addHandler(file_handler)


# ---------------------------------------------------------------------------
# Version
# ---------------------------------------------------------------------------

def _git(args, cwd):
    """Run a git command anchored at `cwd`; return stripped stdout or None.

    Never raises: a missing git binary, a non-repo directory, or a non-zero
    exit all collapse to None so version resolution can fall back cleanly.
    """
    try:
        result = subprocess.run(
            ["git", "-C", cwd, *args],
            capture_output=True, text=True, timeout=5,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if result.returncode != 0:
        return None
    return result.stdout.strip()


def _file_sha256(path, length=12):
    """Short sha256 of a file's current on-disk contents (or 'unknown')."""
    try:
        with open(path, "rb") as fobj:
            digest = hashlib.sha256(fobj.read()).hexdigest()
    except OSError:
        return "unknown"
    return digest[:length]


def _resolve_version():
    """Derive a version *token* (no program name) from git state.

    The git lookup is anchored to the directory of __file__ (NOT the cwd), so a
    deployed copy run from elsewhere resolves its own repo or falls back to a
    checksum — running it from $HOME won't accidentally describe some unrelated
    repo. "dirty" is FILE-level (is priestsh.py itself modified?), the honest
    signal for a single-file tool, rather than repo-level.

    Precedence — tag/describe -> commit hash -> file checksum:
        v0.1                                  # clean, sitting on a tag
        v0.1-368-g70438e1                     # clean, past the tag
        v0.1-368-g70438e1-dirty (sha256:..)   # local edits to this file
        sha256:cb724366774d                   # copied out of any repo / no git
    """
    here = os.path.dirname(os.path.abspath(__file__))
    script = os.path.abspath(__file__)

    describe = _git(["describe", "--tags", "--always"], here)
    if not describe:
        # No git / not a repo / copied out standalone: checksum is all we have.
        return f"sha256:{_file_sha256(script)}"

    # File-level dirty: is THIS file modified in the working tree?
    if _git(["status", "--porcelain", "--", script], here):
        return f"{describe}-dirty (sha256:{_file_sha256(script)})"
    return describe


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _positive_int(text):
    value = int(text)
    if value < 1:
        raise argparse.ArgumentTypeError(f"must be at least 1, not {value}")
    return value


def parse_cli_args():
    version = _resolve_version()
    parser = argparse.ArgumentParser(
        description="create a persistent SSH tunnel (reverse or forward) and keep it alive.",
        epilog=(
            "examples:\n"
            "  reverse tunnel (default):\n"
            "    python priestsh.py -H my.server.org -u alice -l 22 -r 12345 -i 5 -c 3\n"
            "    equivalent ssh command:\n"
            "      ssh -N -R 12345:localhost:22 alice@my.server.org\n"
            "\n"
            "  forward tunnel:\n"
            "    python priestsh.py -m forward -H my.server.org -u alice -l 8080 -r 80\n"
            "    equivalent ssh command:\n"
            "      ssh -N -L 8080:localhost:80 alice@my.server.org\n"
            "\n"
            f"version: {version}"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("-V", "--version", action="version",
                        version=f"priestsh {version}")
    parser.add_argument("-H", "--remote-host", required=True,
                        help="remote server hostname or IP")
    parser.add_argument("-u", "--remote-user", default=None,
                        help="remote SSH username (default: from SSH config)")
    parser.add_argument("-m", "--mode", choices=["reverse", "forward"], default="reverse",
                        help="tunnel direction: reverse (-R) or forward (-L) (default: %(default)s)")
    parser.add_argument("-l", "--local-port", type=int, required=True,
                        help="local port (in reverse mode: forward target; in forward mode: listener)")
    parser.add_argument("-r", "--remote-port", type=int, required=True,
                        help="remote port (in reverse mode: listener; in forward mode: forward target)")
    parser.add_argument("-i", "--keep-alive-interval", type=_positive_int, default=10,
                        help="seconds between keep-alive pings (default: %(default)s); "
                             "copies of one tunnel should use the same value, since a "
                             "holder silent for 3 intervals counts as stale")
    parser.add_argument("-c", "--keep-alive-count", type=int, default=3,
                        help="consecutive failed pings before reconnecting (default: %(default)s)")
    parser.add_argument("-g", "--gate-time", type=int, default=30,
                        help="min seconds a session must stay up before the "
                             "reconnect backoff resets to 1 (anti fast-flap; "
                             "default: %(default)s)")
    parser.add_argument("--tunnel-check-interval", type=int, default=None,
                        help="seconds between end-to-end tunnel checks "
                             f"(default: every {DEFAULT_TUNNEL_CHECK_EVERY} "
                             f"keep-alive ticks)")
    parser.add_argument("--tunnel-check-retries", type=int,
                        default=DEFAULT_TUNNEL_CHECK_RETRIES,
                        help="consecutive tunnel-check failures before escalating "
                             "to a full reconnect (default: %(default)s). A check "
                             "that gets no answer from the remote at all ends "
                             "the session at once, whatever this says")
    parser.add_argument("--probe-timeout", type=_positive_int,
                        default=PROBE_TIMEOUT,
                        help="timeout (s) for the tunnel-check probe "
                             "(default: %(default)s)")
    return parser.parse_args()


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    setup_logging()
    install_signal_handlers()

    args = parse_cli_args()
    strategy = make_strategy(args.mode, args.local_port, args.remote_port,
                             probe_timeout=args.probe_timeout)
    # Reverse mode frees the remote port of a stale session at the start of
    # every SSH session (PersistentTunnel._free_remote_port), the first too.
    lock = acquire_instance_lock(args.mode, args.remote_host,  # noqa: F841
                                 args.local_port, args.remote_port)  # held until exit

    if args.tunnel_check_interval is not None:
        tunnel_check_every = max(1, round(args.tunnel_check_interval / args.keep_alive_interval))
    else:
        tunnel_check_every = DEFAULT_TUNNEL_CHECK_EVERY

    tunnel = PersistentTunnel(
        remote_host=args.remote_host,
        remote_user=args.remote_user,
        strategy=strategy,
        keep_alive_interval=args.keep_alive_interval,
        keep_alive_count=args.keep_alive_count,
        gate_time=args.gate_time,
        tunnel_check_every=tunnel_check_every,
        tunnel_check_retries=args.tunnel_check_retries)

    try:
        tunnel.create_tunnel()
    except KeyboardInterrupt:
        logger.info("keyboard interrupt received, exiting")


if __name__ == '__main__':
    main()
