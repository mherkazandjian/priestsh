"""Tests for priestsh.py — persistent SSH tunnel (reverse + forward)."""

import contextlib
import os
import warnings
import pathlib
import subprocess
import re
import sys
import time
import socket
import signal
import errno
import logging
import threading
from io import StringIO
from unittest.mock import patch, MagicMock, call, mock_open

from paramiko.ssh_exception import SSHException

import pytest

import priestsh
from priestsh import reverse_forward as real_reverse_forward
from priestsh import (
    parse_cli_args,
    load_ssh_config,
    get_connection_details,
    PersistentTunnel,
    RemoteCleanup,
    TunnelCheckFailed,
    SshConnectionFailed,
    ForwardRefused,
    GuardedForward,
    TransportWatchdog,
    SshConfigResolver,
    BackoffPolicy,
    HealthMonitor,
    ReverseTunnelStrategy,
    ForwardTunnelStrategy,
    make_strategy,
    _handle_signal,
    install_signal_handlers,
    setup_logging,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_tunnel(mode="reverse", **overrides):
    """Create a PersistentTunnel + strategy with sensible defaults."""
    defaults = dict(
        remote_host="myhost",
        remote_user="alice",
        local_port=22,
        remote_port=12345,
        keep_alive_interval=10,
        keep_alive_count=3,
    )
    defaults.update(overrides)
    local_port = defaults.pop("local_port")
    remote_port = defaults.pop("remote_port")
    strategy = make_strategy(mode, local_port, remote_port)
    return PersistentTunnel(strategy=strategy, **defaults)


def _mock_run_result(stdout="", stderr="", return_code=0):
    """Return a mock that looks like an invoke Result."""
    result = MagicMock()
    result.stdout = stdout
    result.stderr = stderr
    result.return_code = return_code
    return result


@pytest.fixture(autouse=True)
def _reverse_forward_via_conn_mock():
    """The orchestration tests drive a mock forward context manager on
    ``conn.forward_remote``; route the reverse strategy's own forward there.
    reverse_forward itself is tested directly (real_reverse_forward)."""
    def via_conn(conn, remote_port, local_port, local_host="localhost"):
        return conn.forward_remote(remote_host="localhost", remote_port=remote_port,
                                   local_host=local_host, local_port=local_port)
    with patch("priestsh.reverse_forward", side_effect=via_conn):
        yield


@pytest.fixture(autouse=True)
def _no_proxy_gateway():
    """Keep unit tests hermetic: never let _open_ssh_connection do a real SSH
    config lookup for ProxyJump. resolve_proxy itself is tested directly."""
    with patch("priestsh.get_proxy_gateway", return_value=None):
        yield


# ===================================================================
# 1. parse_cli_args
# ===================================================================

class TestParseCLIArgs:
    def test_required_args_only(self):
        with patch("sys.argv", ["prog", "-H", "host1", "-l", "22", "-r", "9999"]):
            args = parse_cli_args()
        assert args.remote_host == "host1"
        assert args.local_port == 22
        assert args.remote_port == 9999
        assert args.remote_user is None
        assert args.mode == "reverse"
        assert args.keep_alive_interval == 10
        assert args.keep_alive_count == 3
        assert args.gate_time == 30
        assert args.tunnel_check_interval is None
        assert args.tunnel_check_retries == 3
        assert args.probe_timeout == 2

    def test_all_args_provided(self):
        with patch("sys.argv", [
            "prog",
            "-H", "host2",
            "-u", "bob",
            "-m", "forward",
            "-l", "2222",
            "-r", "8888",
            "-i", "5",
            "-c", "7",
            "-g", "45",
        ]):
            args = parse_cli_args()
        assert args.remote_host == "host2"
        assert args.remote_user == "bob"
        assert args.mode == "forward"
        assert args.local_port == 2222
        assert args.remote_port == 8888
        assert args.keep_alive_interval == 5
        assert args.keep_alive_count == 7
        assert args.gate_time == 45

    def test_missing_required_args(self):
        with patch("sys.argv", ["prog", "-l", "22"]):
            with pytest.raises(SystemExit):
                parse_cli_args()


    def test_keep_alive_interval_below_one_is_rejected(self):
        # -i 0 would make every holder "stale" (stale_after = 0).
        with patch.object(sys, "argv", ["priestsh.py", "-H", "h", "-l", "1", "-r", "2", "-i", "0"]):
            with pytest.raises(SystemExit):
                parse_cli_args()

# ===================================================================
# 2. load_ssh_config
# ===================================================================

class TestLoadSSHConfig:
    @patch("priestsh.glob.glob", return_value=[])
    @patch("priestsh.os.path.exists")
    def test_main_config_parsed(self, mock_exists, mock_glob):
        mock_exists.side_effect = lambda p: p == os.path.expanduser("~/.ssh/config")

        fake_config = StringIO("Host testhost\n  Hostname 1.2.3.4\n  User alice\n")
        with patch("builtins.open", return_value=fake_config):
            result = load_ssh_config("testhost")

        assert result.get("hostname") == "1.2.3.4"
        assert result.get("user") == "alice"

    @patch("priestsh.os.path.isfile", return_value=True)
    @patch("priestsh.glob.glob", return_value=["/home/u/.ssh/config.d/extra.conf"])
    @patch("priestsh.os.path.exists", return_value=True)
    def test_config_d_files_parsed(self, mock_exists, mock_glob, mock_isfile):
        main_config = StringIO("Host mainhost\n  Hostname 10.0.0.1\n")
        extra_config = StringIO("Host extrahost\n  Hostname 10.0.0.2\n  User bob\n")

        open_calls = iter([main_config, extra_config])
        with patch("builtins.open", side_effect=lambda *a, **kw: next(open_calls)):
            result = load_ssh_config("extrahost")

        assert result.get("hostname") == "10.0.0.2"
        assert result.get("user") == "bob"

    @patch("priestsh.glob.glob", return_value=[])
    @patch("priestsh.os.path.exists", return_value=False)
    def test_missing_config_files(self, mock_exists, mock_glob):
        result = load_ssh_config("unknownhost")
        # SSHConfig.lookup returns the host alias itself when no config matches
        assert result.get("hostname") == "unknownhost"

    @patch("priestsh.glob.glob", return_value=[])
    @patch("priestsh.os.path.exists")
    def test_parse_error_logged(self, mock_exists, mock_glob):
        mock_exists.side_effect = lambda p: p == os.path.expanduser("~/.ssh/config")
        with patch("builtins.open", side_effect=Exception("bad parse")):
            result = load_ssh_config("anyhost")
        # Should not crash; falls through to lookup with empty config
        assert result is not None


# ===================================================================
# 3. get_connection_details
# ===================================================================

class TestGetConnectionDetails:
    @patch("priestsh.SshConfigResolver.lookup")
    def test_returns_details_from_config(self, mock_lookup):
        mock_lookup.return_value = {
            "hostname": "10.0.0.1",
            "user": "alice",
            "identityfile": ["~/.ssh/id_rsa"],
        }
        hostname, user, identity_files = get_connection_details("myhost")
        assert hostname == "10.0.0.1"
        assert user == "alice"
        assert identity_files == [os.path.expanduser("~/.ssh/id_rsa")]

    @patch("priestsh.SshConfigResolver.lookup")
    def test_missing_identity_file(self, mock_lookup):
        mock_lookup.return_value = {"hostname": "10.0.0.1", "user": "alice"}
        _, _, identity_files = get_connection_details("myhost")
        assert identity_files is None

    @patch("priestsh.SshConfigResolver.lookup")
    def test_missing_user(self, mock_lookup):
        mock_lookup.return_value = {
            "hostname": "10.0.0.1",
            "identityfile": ["~/.ssh/id_ed25519"],
        }
        _, user, _ = get_connection_details("myhost")
        assert user is None

    @patch("priestsh.SshConfigResolver.lookup")
    def test_identity_files_expanded(self, mock_lookup):
        mock_lookup.return_value = {
            "hostname": "h",
            "user": "u",
            "identityfile": ["~/keys/mykey", "~/keys/backup"],
        }
        _, _, identity_files = get_connection_details("myhost")
        assert identity_files == [
            os.path.expanduser("~/keys/mykey"),
            os.path.expanduser("~/keys/backup"),
        ]
        for path in identity_files:
            assert "~" not in path


# ===================================================================
# 4. PersistentTunnel.keep_alive_check
# ===================================================================

class TestKeepAliveCheck:
    def test_success_uses_transport_not_remote_command(self):
        tunnel = _make_tunnel()
        conn = MagicMock()
        conn.transport.is_active.return_value = True
        assert tunnel.keep_alive_check(conn) is True
        # Liveness is an SSH_MSG_IGNORE on the transport ...
        conn.transport.send_ignore.assert_called_once()
        # ... and must NOT run a remote command (that opens a PAM session on
        # the remote and floods its auth log — the bug this fix addresses).
        conn.run.assert_not_called()

    def test_inactive_transport_returns_false(self):
        tunnel = _make_tunnel()
        conn = MagicMock()
        conn.transport.is_active.return_value = False
        assert tunnel.keep_alive_check(conn) is False
        conn.transport.send_ignore.assert_not_called()

    def test_no_transport_returns_false(self):
        tunnel = _make_tunnel()
        conn = MagicMock()
        conn.transport = None
        assert tunnel.keep_alive_check(conn) is False

    def test_exception_returns_false(self):
        tunnel = _make_tunnel()
        conn = MagicMock()
        conn.transport.is_active.return_value = True
        conn.transport.send_ignore.side_effect = Exception("broken pipe")
        assert tunnel.keep_alive_check(conn) is False


# ===================================================================
# 5. ReverseTunnelStrategy.check_health
# ===================================================================

class TestReverseStrategyCheckHealth:
    def test_healthy_opens_direct_tcpip_to_remote_port(self):
        strategy = ReverseTunnelStrategy(local_port=22, remote_port=12345)
        conn = MagicMock()
        conn.transport.is_active.return_value = True
        chan = MagicMock()
        conn.transport.open_channel.return_value = chan

        assert strategy.check_health(conn) is True
        # End-to-end probe of the actual reverse port, via a forward channel.
        conn.transport.open_channel.assert_called_once_with(
            "direct-tcpip", ("127.0.0.1", 12345), ("127.0.0.1", 0), timeout=2)
        chan.close.assert_called_once()
        # No remote command — the old `nc -zv` probe opened a PAM session on
        # the remote on every check and flooded its auth log.
        conn.run.assert_not_called()

    def test_live_drop_open_channel_fails_returns_false(self):
        # Reverse listener dead (connection up, forward silently broken):
        # sshd refuses the direct-tcpip connect -> paramiko raises.
        strategy = ReverseTunnelStrategy(local_port=22, remote_port=12345)
        conn = MagicMock()
        conn.transport.is_active.return_value = True
        conn.transport.open_channel.side_effect = Exception("ChannelException: refused")
        assert strategy.check_health(conn) is False

    def test_dead_transport_skips_probe(self):
        strategy = ReverseTunnelStrategy(local_port=22, remote_port=12345)
        conn = MagicMock()
        conn.transport.is_active.return_value = False
        assert strategy.check_health(conn) is False
        conn.transport.open_channel.assert_not_called()

    def test_no_transport_returns_false(self):
        strategy = ReverseTunnelStrategy(local_port=22, remote_port=12345)
        conn = MagicMock()
        conn.transport = None
        assert strategy.check_health(conn) is False

    def test_needs_remote_cleanup(self):
        assert ReverseTunnelStrategy(22, 12345).needs_remote_cleanup() is True


# ===================================================================
# 5b. ForwardTunnelStrategy.check_health
# ===================================================================

class TestForwardStrategyCheckHealth:
    def test_success(self):
        strategy = ForwardTunnelStrategy(local_port=8080, remote_port=80)
        mock_sock = MagicMock()
        mock_sock.__enter__ = MagicMock(return_value=mock_sock)
        mock_sock.__exit__ = MagicMock(return_value=False)
        with patch("priestsh.socket.create_connection",
                   return_value=mock_sock) as mock_create:
            assert strategy.check_health(MagicMock()) is True
            mock_create.assert_called_once_with(("127.0.0.1", 8080), timeout=2)

    def test_connection_refused(self):
        strategy = ForwardTunnelStrategy(local_port=8080, remote_port=80)
        with patch("priestsh.socket.create_connection",
                   side_effect=ConnectionRefusedError("refused")):
            assert strategy.check_health(MagicMock()) is False

    def test_timeout(self):
        strategy = ForwardTunnelStrategy(local_port=8080, remote_port=80)
        with patch("priestsh.socket.create_connection",
                   side_effect=TimeoutError("timed out")):
            assert strategy.check_health(MagicMock()) is False

    def test_does_not_need_remote_cleanup(self):
        assert ForwardTunnelStrategy(8080, 80).needs_remote_cleanup() is False


class TestForwardStrategyPreflightBind:
    def test_open_raises_when_port_is_taken(self):
        # Hold a port ourselves so the preflight bind fails.
        import socket as _socket
        holder = _socket.socket(_socket.AF_INET, _socket.SOCK_STREAM)
        holder.bind(("127.0.0.1", 0))
        held_port = holder.getsockname()[1]
        try:
            strategy = ForwardTunnelStrategy(local_port=held_port, remote_port=80)
            with pytest.raises(RuntimeError, match="cannot bind local port"):
                strategy.open(MagicMock())
        finally:
            holder.close()

    def test_the_preflight_binds_over_a_leftover_time_wait_socket(self):
        # The forward's own teardown leaves a socket in TIME-WAIT on its port
        # every time it closes a live client, and the kernel keeps that socket
        # for ~60 s. A preflight that binds without SO_REUSEADDR -- unlike the
        # listener it is checking for -- fails there, and a failed preflight is
        # not a layer-1 recreate but a full reconnect on a growing backoff: an
        # outage for the life of the socket instead of a reopened forward.
        import socket as _socket
        holder = _socket.socket(_socket.AF_INET, _socket.SOCK_STREAM)
        holder.setsockopt(_socket.SOL_SOCKET, _socket.SO_REUSEADDR, 1)
        holder.bind(("127.0.0.1", 0))
        port = holder.getsockname()[1]
        holder.listen(1)
        client = _socket.create_connection(("127.0.0.1", port), timeout=5)
        served, _ = holder.accept()
        served.close()             # we close first ...
        time.sleep(0.2)            # ... and it is acked ...
        client.close()             # ... so the client's FIN puts it in TIME-WAIT
        holder.close()
        try:
            strategy = ForwardTunnelStrategy(local_port=port, remote_port=80)
            conn = MagicMock()
            with patch("priestsh.local_forward") as forward:
                try:
                    strategy.open(conn)
                except (OSError, RuntimeError) as exc:
                    pytest.fail(
                        f"the preflight refused a TIME-WAIT port ({exc!r}): without "
                        f"SO_REUSEADDR a reconnect becomes an outage for the life "
                        f"of the socket")
                else:
                    forward.assert_called_once()
        finally:
            client.close()

    def test_open_uses_local_forward_when_port_is_free(self):
        # Find an actually-free port, then immediately use it.
        import socket as _socket
        probe = _socket.socket(_socket.AF_INET, _socket.SOCK_STREAM)
        probe.bind(("127.0.0.1", 0))
        free_port = probe.getsockname()[1]
        probe.close()

        strategy = ForwardTunnelStrategy(local_port=free_port, remote_port=80)
        conn = MagicMock()
        with patch("priestsh.local_forward") as forward:
            strategy.open(conn)
        forward.assert_called_once_with(conn, local_port=free_port, remote_port=80)
        conn.forward_local.assert_not_called()


# ===================================================================
# 5c. make_strategy
# ===================================================================

class TestMakeStrategy:
    def test_reverse(self):
        s = make_strategy("reverse", 22, 12345)
        assert isinstance(s, ReverseTunnelStrategy)
        assert s.local_port == 22 and s.remote_port == 12345

    def test_forward(self):
        s = make_strategy("forward", 8080, 80)
        assert isinstance(s, ForwardTunnelStrategy)
        assert s.local_port == 8080 and s.remote_port == 80

    def test_unknown_raises(self):
        with pytest.raises(ValueError):
            make_strategy("sideways", 1, 2)


# ===================================================================
# 6. PersistentTunnel.main_loop
# ===================================================================

class TestMainLoop:
    @patch("priestsh.time.sleep")
    def test_keep_alives_succeed_and_tunnel_checks_pass(self, mock_sleep):
        tunnel = _make_tunnel(keep_alive_count=3)
        conn = MagicMock()

        call_count = 0

        def fake_keep_alive(c):
            nonlocal call_count
            call_count += 1
            if call_count > 6:
                raise KeyboardInterrupt
            return True

        tunnel.keep_alive_check = fake_keep_alive
        tunnel.strategy.check_health = MagicMock(return_value=True)

        with pytest.raises(KeyboardInterrupt):
            tunnel.main_loop(conn)

        # tunnel-check called on iterations 3 and 6
        assert tunnel.strategy.check_health.call_count == 2

    @patch("priestsh.time.sleep")
    def test_consecutive_failures_raise_ssh_connection_failed(self, mock_sleep):
        tunnel = _make_tunnel(keep_alive_count=3)
        conn = MagicMock()
        tunnel.keep_alive_check = MagicMock(return_value=False)

        with pytest.raises(SshConnectionFailed, match="3 consecutive"):
            tunnel.main_loop(conn)

        assert tunnel.keep_alive_check.call_count == 3

    @patch("priestsh.time.sleep")
    def test_failure_then_success_resets_counter(self, mock_sleep):
        tunnel = _make_tunnel(keep_alive_count=3)
        conn = MagicMock()

        # Fail twice, succeed once, then fail 3 times → raises
        results = [False, False, True, False, False, False]
        tunnel.keep_alive_check = MagicMock(side_effect=results)
        tunnel.strategy.check_health = MagicMock(return_value=True)

        with pytest.raises(SshConnectionFailed):
            tunnel.main_loop(conn)

        assert tunnel.keep_alive_check.call_count == 6

    @patch("priestsh.time.sleep")
    def test_tunnel_check_failure_raises_tunnel_check_failed(self, mock_sleep):
        tunnel = _make_tunnel(keep_alive_count=5)
        conn = MagicMock()
        tunnel.keep_alive_check = MagicMock(return_value=True)
        tunnel.strategy.check_health = MagicMock(return_value=False)

        with pytest.raises(TunnelCheckFailed):
            tunnel.main_loop(conn)

        # tunnel check called once on iteration 3
        assert tunnel.keep_alive_check.call_count == 3
        assert tunnel.strategy.check_health.call_count == 1


# ===================================================================
# 7. PersistentTunnel.create_tunnel
# ===================================================================

class TestCreateTunnel:
    @patch("priestsh.time.sleep")
    @patch("priestsh.get_connection_details",
           return_value=("10.0.0.1", "alice", ["/home/alice/.ssh/id_rsa"]))
    def test_successful_connection(self, mock_details, mock_sleep):
        tunnel = _make_tunnel()

        mock_conn = MagicMock()
        mock_conn.__enter__ = MagicMock(return_value=mock_conn)
        mock_conn.__exit__ = MagicMock(return_value=False)
        mock_conn.forward_remote = MagicMock()
        mock_conn.forward_remote.return_value.__enter__ = MagicMock()
        mock_conn.forward_remote.return_value.__exit__ = MagicMock(return_value=False)

        tunnel.main_loop = MagicMock(side_effect=KeyboardInterrupt)

        with patch("priestsh.Connection", return_value=mock_conn):
            with pytest.raises(KeyboardInterrupt):
                tunnel.create_tunnel()

        mock_conn.open.assert_called_once()
        mock_conn.transport.set_keepalive.assert_called_once_with(10)

    @patch("priestsh.time.sleep")
    @patch("priestsh.get_connection_details",
           return_value=("10.0.0.1", "alice", ["/home/alice/.ssh/id_rsa"]))
    def test_tunnel_check_failed_recreates_tunnel(self, mock_details, mock_sleep):
        tunnel = _make_tunnel()

        mock_conn = MagicMock()
        mock_conn.__enter__ = MagicMock(return_value=mock_conn)
        mock_conn.__exit__ = MagicMock(return_value=False)
        mock_fwd = MagicMock()
        mock_fwd.__enter__ = MagicMock()
        mock_fwd.__exit__ = MagicMock(return_value=False)
        mock_conn.forward_remote.return_value = mock_fwd

        tunnel.main_loop = MagicMock(
            side_effect=[TunnelCheckFailed, KeyboardInterrupt])

        with patch("priestsh.Connection", return_value=mock_conn):
            with pytest.raises(KeyboardInterrupt):
                tunnel.create_tunnel()

        assert tunnel.main_loop.call_count == 2
        # forward_remote called twice (inner loop recreates tunnel)
        assert mock_conn.forward_remote.call_count == 2

    @patch("priestsh.time.sleep")
    @patch("priestsh.get_connection_details",
           return_value=("10.0.0.1", "alice", ["/home/alice/.ssh/id_rsa"]))
    def test_ssh_connection_failed_reconnects(self, mock_details, mock_sleep):
        tunnel = _make_tunnel()

        mock_conn = MagicMock()
        mock_conn.__enter__ = MagicMock(return_value=mock_conn)
        mock_conn.__exit__ = MagicMock(return_value=False)
        mock_fwd = MagicMock()
        mock_fwd.__enter__ = MagicMock()
        mock_fwd.__exit__ = MagicMock(return_value=False)
        mock_conn.forward_remote.return_value = mock_fwd

        tunnel.main_loop = MagicMock(
            side_effect=[SshConnectionFailed, KeyboardInterrupt])

        with patch("priestsh.Connection", return_value=mock_conn):
            with pytest.raises(KeyboardInterrupt):
                tunnel.create_tunnel()

        assert mock_conn.open.call_count == 2

    @patch("priestsh.time.sleep")
    @patch("priestsh.get_connection_details",
           return_value=("10.0.0.1", "alice", ["/home/alice/.ssh/id_rsa"]))
    def test_generic_exception_reconnects_with_backoff(self, mock_details, mock_sleep):
        tunnel = _make_tunnel()

        call_count = 0
        mock_conn = MagicMock()
        mock_conn.__enter__ = MagicMock(return_value=mock_conn)
        mock_conn.__exit__ = MagicMock(return_value=False)

        def open_side_effect():
            nonlocal call_count
            call_count += 1
            if call_count == 1:
                raise RuntimeError("network down")
            elif call_count == 2:
                raise RuntimeError("still down")
            else:
                raise KeyboardInterrupt

        mock_conn.open.side_effect = open_side_effect

        with patch("priestsh.Connection", return_value=mock_conn):
            with pytest.raises(KeyboardInterrupt):
                tunnel.create_tunnel()

        sleep_calls = [c[0][0] for c in mock_sleep.call_args_list]
        assert sleep_calls == [1, 2]

    @patch("priestsh.time.sleep")
    @patch("priestsh.get_connection_details",
           return_value=("10.0.0.1", "alice", ["/home/alice/.ssh/id_rsa"]))
    def test_cli_user_overrides_config_user(self, mock_details, mock_sleep):
        tunnel = _make_tunnel(remote_user="cliuser")

        mock_conn = MagicMock()
        mock_conn.__enter__ = MagicMock(return_value=mock_conn)
        mock_conn.__exit__ = MagicMock(return_value=False)
        mock_conn.open.side_effect = KeyboardInterrupt

        with patch("priestsh.Connection", return_value=mock_conn) as MockConn:
            with pytest.raises(KeyboardInterrupt):
                tunnel.create_tunnel()

        MockConn.assert_called_once_with(
            host="10.0.0.1",
            user="cliuser",
            gateway=None,
            connect_kwargs={"key_filename": ["/home/alice/.ssh/id_rsa"],
                            "timeout": priestsh.CONNECT_TIMEOUT})


# ===================================================================
# 7a. connect_kwargs_for: no IdentityFile must not break Connection()
# ===================================================================

class TestConnectKwargs:
    """A host with no IdentityFile in the SSH config (e.g. ``-H 1.2.3.4``)
    resolves to identity_files=None. Fabric merges key_filename with
    list.extend(), so passing None raised TypeError inside Connection() and the
    tunnel retried forever without connecting."""

    def test_none_omits_key_filename(self):
        assert priestsh.connect_kwargs_for(None) == {"timeout": priestsh.CONNECT_TIMEOUT}

    def test_empty_list_omits_key_filename(self):
        assert priestsh.connect_kwargs_for([]) == {"timeout": priestsh.CONNECT_TIMEOUT}

    def test_keys_are_passed(self):
        assert priestsh.connect_kwargs_for(["/k"]) == {
            "key_filename": ["/k"], "timeout": priestsh.CONNECT_TIMEOUT}

    @patch("priestsh.get_connection_details", return_value=("10.0.0.1", None, None))
    def test_session_without_identityfile_builds_real_connection(self, mock_details):
        # Real fabric Connection (not mocked): this is where the TypeError was.
        conn = _make_tunnel(remote_user=None)._open_ssh_connection()
        assert isinstance(conn, priestsh.Connection)
        assert conn.connect_kwargs["timeout"] == priestsh.CONNECT_TIMEOUT


# ===================================================================
# 7b. PersistentTunnel backoff gate (anti fast-flap)
# ===================================================================

class TestBackoffGate:
    """Backoff resets only after a session outlives gate_time."""

    def _mock_conn(self):
        mock_conn = MagicMock()
        mock_conn.__enter__ = MagicMock(return_value=mock_conn)
        mock_conn.__exit__ = MagicMock(return_value=False)
        fwd = MagicMock()
        fwd.__enter__ = MagicMock()
        fwd.__exit__ = MagicMock(return_value=False)
        mock_conn.forward_remote.return_value = fwd
        return mock_conn

    @patch("priestsh.time.sleep")
    @patch("priestsh.get_connection_details",
           return_value=("10.0.0.1", "alice", ["/key"]))
    def test_long_session_resets_backoff(self, mock_details, mock_sleep):
        tunnel = _make_tunnel(gate_time=30)
        backoff = BackoffPolicy()
        backoff.current = 8  # had grown from prior failures
        tunnel.main_loop = MagicMock(side_effect=SshConnectionFailed)

        # monotonic calls: session start=0, _serve_tunnel t0, finally end=100
        # → uptime 100 >= gate 30 → reset
        with patch("priestsh.time.monotonic", side_effect=[0.0, 0.0, 100.0]), \
             patch("priestsh.Connection", return_value=self._mock_conn()):
            with pytest.raises(SshConnectionFailed):
                tunnel._run_one_ssh_session(backoff)

        assert backoff.current == 1

    @patch("priestsh.time.sleep")
    @patch("priestsh.get_connection_details",
           return_value=("10.0.0.1", "alice", ["/key"]))
    def test_fast_death_does_not_reset_backoff(self, mock_details, mock_sleep):
        tunnel = _make_tunnel(gate_time=30)
        backoff = BackoffPolicy()
        backoff.current = 8
        tunnel.main_loop = MagicMock(side_effect=SshConnectionFailed)

        # monotonic calls: session start=0, _serve_tunnel t0, finally end=5
        # → uptime 5 < gate 30 → NOT reset
        with patch("priestsh.time.monotonic", side_effect=[0.0, 0.0, 5.0]), \
             patch("priestsh.Connection", return_value=self._mock_conn()):
            with pytest.raises(SshConnectionFailed):
                tunnel._run_one_ssh_session(backoff)

        assert backoff.current == 8

    def test_gate_time_default_is_30(self):
        assert _make_tunnel().gate_time == 30


# ===================================================================
# 7c. _serve_tunnel escalation (permanently-dead forward -> full reconnect)
# ===================================================================

class TestServeTunnelEscalation:
    def _mock_conn(self):
        conn = MagicMock()
        fwd = MagicMock()
        fwd.__enter__ = MagicMock()
        fwd.__exit__ = MagicMock(return_value=False)
        conn.forward_remote.return_value = fwd
        return conn

    @patch("priestsh.time.sleep")
    def test_escalates_after_consecutive_failures(self, mock_sleep):
        # A forward that fails its check on every recreate must not spin
        # forever; after tunnel_check_retries it escalates to a full reconnect.
        tunnel = _make_tunnel(tunnel_check_retries=3)
        tunnel.main_loop = MagicMock(side_effect=TunnelCheckFailed)
        with pytest.raises(SshConnectionFailed, match="tunnel-check"):
            tunnel._serve_tunnel(self._mock_conn())
        assert tunnel.main_loop.call_count == 3

    @patch("priestsh.time.sleep")
    def test_single_failure_recreates_without_escalating(self, mock_sleep):
        tunnel = _make_tunnel(tunnel_check_retries=3)
        tunnel.main_loop = MagicMock(side_effect=[TunnelCheckFailed, KeyboardInterrupt])
        with pytest.raises(KeyboardInterrupt):
            tunnel._serve_tunnel(self._mock_conn())
        assert tunnel.main_loop.call_count == 2


# ===================================================================
# 7d. Reverse mode frees the remote port at the start of EVERY session
# ===================================================================

class TestFreeRemotePortEachSession:
    """After a silent drop the remote sshd keeps the dead session's listener
    (until ~2 h with ClientAliveInterval 0), so cleaning only at process start
    left every reconnect unable to bind the port. Each SSH session now frees it
    on its own, already-open connection, before requesting the forward. Every
    Connection() gets its own mock, so a second login, or a cleanup before
    open(), shows up in the events."""

    def _run(self, tunnel, main_loop_effects, free_effect=None):
        events, conns = [], []

        def new_conn(*args, **kwargs):
            conn = MagicMock(name=f"conn{len(conns) + 1}")
            conn.__enter__ = MagicMock(return_value=conn)
            conn.__exit__ = MagicMock(return_value=False)
            conn.open.side_effect = lambda: events.append(("open", conn))
            fwd = MagicMock()
            fwd.__enter__ = MagicMock()
            fwd.__exit__ = MagicMock(return_value=False)

            def forward_remote(**kw):
                events.append(("forward", conn))
                return fwd
            conn.forward_remote.side_effect = forward_remote
            conns.append(conn)
            return conn

        def fake_free(self_, c):
            events.append(("free", c, self_.remote_port, self_.stale_after))
            if free_effect:
                raise free_effect

        tunnel.main_loop = MagicMock(side_effect=main_loop_effects)
        with patch.object(RemoteCleanup, "free_port", autospec=True,
                          side_effect=fake_free), \
             patch("priestsh.Connection", side_effect=new_conn), \
             patch("priestsh.get_connection_details",
                   return_value=("10.0.0.1", "alice", ["/key"])), \
             patch("priestsh.time.sleep"):
            with pytest.raises(KeyboardInterrupt):
                tunnel.create_tunnel()
        return events, conns

    def test_frees_port_on_session_connection_after_open_before_forward(self):
        events, conns = self._run(_make_tunnel(), KeyboardInterrupt)
        c1 = only(conns, "logins: the cleanup must use the session's own")
        # stale_after = STALE_AFTER_KEEPALIVES (3) x keep_alive_interval (10)
        assert events == [("open", c1), ("free", c1, 12345, 30), ("forward", c1)]

    def test_frees_port_again_on_every_reconnect(self):
        # stale_after follows the keep-alive interval: 3 x 7 s = 21 s
        events, conns = self._run(_make_tunnel(keep_alive_interval=7),
                                  [SshConnectionFailed, KeyboardInterrupt])
        assert len(conns) == 2, (
            f"expected a login per reconnect, got {len(conns)}")
        c1, c2 = conns
        assert events == [("open", c1), ("free", c1, 12345, 21), ("forward", c1),
                          ("open", c2), ("free", c2, 12345, 21), ("forward", c2)]

    def test_not_on_recreate_inside_live_session(self):
        # Layer 1 recreates the forward on the SAME connection: the port's
        # holder may be this session itself, so it must not be touched.
        events, conns = self._run(_make_tunnel(),
                                  [TunnelCheckFailed, KeyboardInterrupt])
        c1 = only(conns, "a layer-1 recreate must not log in again")
        assert events == [("open", c1), ("free", c1, 12345, 30),
                          ("forward", c1), ("forward", c1)]

    def test_cleanup_failure_is_not_fatal(self):
        events, conns = self._run(
            _make_tunnel(), KeyboardInterrupt,
            free_effect=RuntimeError("sudo: a password is required"))
        c1 = only(conns, "a failed cleanup must not log in again")
        assert events == [("open", c1), ("free", c1, 12345, 30), ("forward", c1)]

    def test_lost_connection_during_cleanup_ends_the_session(self):
        # A lost link during the cleanup must not be shrugged off: the forward
        # would then run on a closed transport (fabric re-logs in silently).
        calls = []

        def free(self_, c):
            calls.append(c)
            if len(calls) == 1:
                raise SshConnectionFailed("`sudo -n ss -tlnp` did not finish within 20s")
        tunnel = _make_tunnel()
        tunnel.main_loop = MagicMock(side_effect=KeyboardInterrupt)
        conns = []

        def new_conn(*args, **kwargs):
            conn = MagicMock()
            conn.__enter__ = MagicMock(return_value=conn)
            conn.__exit__ = MagicMock(return_value=False)
            conns.append(conn)
            return conn
        with patch.object(RemoteCleanup, "free_port", autospec=True, side_effect=free), \
             patch("priestsh.Connection", side_effect=new_conn), \
             patch("priestsh.get_connection_details",
                   return_value=("10.0.0.1", "alice", ["/key"])), \
             patch("priestsh.time.sleep"):
            with pytest.raises(KeyboardInterrupt):
                tunnel.create_tunnel()
        assert len(conns) == 2, (
            f"expected a reconnect after the lost link, got {len(conns)} connection(s)")
        c1, c2 = conns
        c1.forward_remote.assert_not_called()
        c2.forward_remote.assert_called_once()

    def test_hung_cleanup_command_is_bounded(self):
        # Opening the channel / starting the command has no time limit of its
        # own (invoke's timeout starts after); the watchdog must cut it.
        closed = threading.Event()
        conn = MagicMock()
        conn.is_connected = True

        def close():
            conn.is_connected = False
            closed.set()
        conn.transport.close.side_effect = close

        def hang(cmd, **kwargs):
            assert closed.wait(5), "the watchdog never closed the transport"
            raise SSHException("Channel closed.")
        conn.run.side_effect = hang
        with patch("priestsh.REMOTE_COMMAND_TIMEOUT", 0.02), patch("priestsh.REPLY_TIMEOUT", 0.03):
            with raises_exactly(SshConnectionFailed, match="did not finish"):
                _cleanup().port_holders(conn)
            with raises_exactly(SshConnectionFailed, match="gone"):
                _cleanup().port_holders(conn)     # never on a closed transport
        conn.run.assert_called_once()

    def test_forward_mode_does_not_clean(self):
        tunnel = _make_tunnel(mode="forward", local_port=8080, remote_port=80)
        conn = MagicMock()
        with patch.object(RemoteCleanup, "free_port") as free:
            tunnel._free_remote_port(conn)
        free.assert_not_called()
        conn.run.assert_not_called()


# ===================================================================
# 7e. TransportWatchdog / GuardedForward: no wait on the remote is unbounded
# ===================================================================

class TestGuardedForward:
    """paramiko's cancel_port_forward waits for the remote's reply with no
    time limit; on a silently dead link none comes. The teardown is simulated
    by the forward's __exit__, which returns only once the transport closes."""

    def _conn(self, exit_effect, enter_effect=None):
        conn = MagicMock()
        conn.is_connected = True
        fwd = MagicMock()
        fwd.__enter__ = MagicMock(side_effect=enter_effect)
        fwd.__exit__ = MagicMock(side_effect=exit_effect, return_value=False)
        conn.forward_remote.return_value = fwd
        return conn

    def _hanging_conn(self):
        closed = threading.Event()

        def hang_until_closed(*exc_info):
            assert closed.wait(5), "the watchdog never closed the transport"
            return False
        conn = self._conn(hang_until_closed)
        conn.transport.close.side_effect = closed.set
        return conn

    @staticmethod
    def _close_marks_disconnected(conn, closed):
        def close():
            conn.is_connected = False
            closed.set()
        conn.transport.close.side_effect = close

    def test_hung_teardown_closes_transport_and_reconnects(self):
        conn = self._hanging_conn()
        tunnel = _make_tunnel()
        tunnel.main_loop = MagicMock(side_effect=TunnelCheckFailed)
        with patch("priestsh.REPLY_TIMEOUT", 0.05), patch("priestsh.time.sleep"):
            with pytest.raises(SshConnectionFailed, match="teardown"):
                tunnel._serve_tunnel(conn)
        conn.transport.close.assert_called_once()
        assert tunnel.main_loop.call_count == 1   # no recreate on a dead link

    def test_prompt_teardown_leaves_transport_alone(self):
        conn = self._conn(lambda *exc_info: False)
        tunnel = _make_tunnel(tunnel_check_retries=3)
        tunnel.main_loop = MagicMock(side_effect=[TunnelCheckFailed, KeyboardInterrupt])
        with patch("priestsh.REPLY_TIMEOUT", 0.05), patch("priestsh.time.sleep"):
            with pytest.raises(KeyboardInterrupt):
                tunnel._serve_tunnel(conn)
        time.sleep(0.2)   # well past the timeout: a timer left armed would fire
        conn.transport.close.assert_not_called()
        assert tunnel.main_loop.call_count == 2   # recreated, as before

    def test_signal_during_hung_teardown_still_exits(self):
        # SIGTERM's handler raises SystemExit inside main_loop; the process
        # must still get out of a hung teardown.
        conn = self._hanging_conn()
        tunnel = _make_tunnel()
        tunnel.main_loop = MagicMock(side_effect=SystemExit(0))
        with patch("priestsh.REPLY_TIMEOUT", 0.05):
            with pytest.raises(SystemExit):
                tunnel._serve_tunnel(conn)
        conn.transport.close.assert_called_once()


    def test_hung_forward_request_is_bounded(self):
        # request_port_forward waits for a reply with no limit; once the
        # transport is closed, paramiko reports the request as denied.
        closed = threading.Event()

        def hang_then_denied(*args):
            assert closed.wait(5), "the watchdog never closed the transport"
            raise SSHException("TCP forwarding request denied")
        conn = self._conn(lambda *exc: False, enter_effect=hang_then_denied)
        self._close_marks_disconnected(conn, closed)
        tunnel = _make_tunnel()
        tunnel.main_loop = MagicMock()
        with patch("priestsh.REPLY_TIMEOUT", 0.05), patch("priestsh.time.sleep"):
            with pytest.raises(SshConnectionFailed, match="the forward request did not finish"):
                tunnel._serve_tunnel(conn)
        tunnel.main_loop.assert_not_called()
        conn.forward_remote.assert_called_once()

    def test_signal_during_pending_forward_request_exits(self):
        # SIGTERM lands while the request waits; fabric then sends a cancel
        # that waits too. The watchdog must free it, and the exit go through.
        closed = threading.Event()

        def hang_then_exit(*args):
            assert closed.wait(5), "the watchdog never closed the transport"
            raise SystemExit(0)
        conn = self._conn(lambda *exc: False, enter_effect=hang_then_exit)
        self._close_marks_disconnected(conn, closed)
        with patch("priestsh.REPLY_TIMEOUT", 0.05):
            with pytest.raises(SystemExit):
                _make_tunnel()._serve_tunnel(conn)
        conn.transport.close.assert_called_once()

    def test_failed_teardown_never_blocks_an_exit(self):
        # forward mode: fabric's teardown can raise (ThreadException) once the
        # transport is closed -- that must not swallow a SIGTERM.
        conn = self._conn(RuntimeError("tunnel thread died"))
        tunnel = _make_tunnel()
        tunnel.main_loop = MagicMock(side_effect=SystemExit(0))
        with raises_exactly(SystemExit):
            tunnel._serve_tunnel(conn)

    def test_recreate_refuses_a_closed_transport(self, caplog):
        # The transport died by itself; the probe failed. Recreating would make
        # fabric's @opens log in again silently, skipping cleanup + keep-alive.
        conn = self._conn(None)
        conn.forward_remote.return_value.__exit__.side_effect = (
            lambda *exc: setattr(conn, "is_connected", False) or False)
        tunnel = _make_tunnel()
        tunnel.main_loop = MagicMock(side_effect=TunnelCheckFailed)
        with patch("priestsh.time.sleep"), caplog.at_level(logging.INFO, logger="priestsh"):
            with pytest.raises(SshConnectionFailed, match="after a failed tunnel check"):
                tunnel._serve_tunnel(conn)
        conn.forward_remote.assert_called_once()
        assert "recreating tunnel" not in caplog.text

    def test_no_forward_on_a_connection_that_is_already_gone(self):
        conn = self._conn(None)
        conn.is_connected = False
        tunnel = _make_tunnel()
        # Not a RuntimeError tripwire: one raised inside the code under test only
        # works while that code does not catch it, and this code is built to catch
        # broadly -- without the tripwire the mutant falls into the run-forever
        # loop and the test hangs. KeyboardInterrupt is the exception this code
        # promises not to catch, so it gets out and the recorded call says what
        # happened.
        ran = []

        def loop(*args, **kwargs):
            ran.append(1)
            raise KeyboardInterrupt     # the one exception this code must not catch

        tunnel.main_loop = MagicMock(side_effect=loop)
        with raises_exactly(SshConnectionFailed, match="before the forward request"):
            tunnel._serve_tunnel(conn)
        assert not ran, f"the forward ran on a connection that was already gone: {ran}"
        conn.forward_remote.assert_not_called()

    def test_refused_on_a_live_connection_is_forward_refused(self):
        conn = self._conn(None, enter_effect=SSHException("TCP forwarding request denied"))
        with raises_exactly(ForwardRefused, match="refused to listen on port 12345"):
            with GuardedForward(conn, _make_tunnel().strategy):
                pass

    def test_refused_because_the_connection_died_is_a_reconnect(self):
        # paramiko says "denied" too when the transport dies mid-request.
        conn = self._conn(None)

        def die(*args):
            conn.is_connected = False
            raise SSHException("TCP forwarding request denied")
        conn.forward_remote.return_value.__enter__.side_effect = die
        with raises_exactly(SshConnectionFailed,
                            match="died during the forward request"):
            with GuardedForward(conn, _make_tunnel().strategy):
                pass

    def test_cancelled_watchdog_never_fires(self):
        conn = MagicMock()
        guard = TransportWatchdog(conn, 0.05, "a step")
        guard.cancel()
        time.sleep(0.15)
        assert guard.fired is False
        conn.transport.close.assert_not_called()


# ===================================================================
# 7e2. reverse_forward: the local service being down must not kill the session
# ===================================================================

def _refusing_port():
    """A local port that *refuses* connections, rather than resetting them.

    A port still carrying a TIME-WAIT socket from an earlier test resets a new
    connection instead of refusing it. The client's connect then raises
    ConnectionResetError, which reads as a failure of the code under test and
    cost a mutant its clean kill: n2's accept loop is dead, so the test never
    gets as far as the assertion it was written to make."""
    for _ in range(50):
        s_ = socket.socket()
        s_.bind(("127.0.0.1", 0))
        port = s_.getsockname()[1]
        s_.close()
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
        except ConnectionRefusedError:
            return port                      # nothing listening, and it refuses
        except OSError:
            continue                         # TIME-WAIT: try another port
        continue                             # something is listening
    raise RuntimeError("no port that refuses connections was found")


class _EchoServer:
    """A local TCP service: echoes what it gets; counts its connections."""

    def __init__(self):
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self.accepted = 0
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            self.accepted += 1
            threading.Thread(target=self._echo, args=(c,), daemon=True).start()

    @staticmethod
    def _echo(c):
        with c:
            while (data := c.recv(1024)):
                c.sendall(data)

    def close(self):
        self.sock.close()


def _wait_for(predicate, timeout=3.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if predicate():
            return True
        time.sleep(0.02)
    return False


class TestReverseForward:
    """fabric's forward_remote connected to the local service inside
    paramiko's transport thread without error handling: with the service
    down, every forwarded connection killed the SSH transport. The handler
    is driven here as paramiko would; a socketpair end stands in for the SSH
    channel (Tunnel only needs fileno/recv/sendall/close)."""

    def _open(self, local_port, **kw):
        conn = MagicMock()
        cm = real_reverse_forward(conn, 8000, local_port, local_host="127.0.0.1", **kw)
        cm.__enter__()
        handler = conn.transport.request_port_forward.call_args.kwargs["handler"]
        return conn, cm, handler

    def test_registers_then_cancels_the_forward(self):
        conn, cm, handler = self._open(_refusing_port())
        conn.transport.request_port_forward.assert_called_once_with(
            address="localhost", port=8000, handler=handler)
        cm.__exit__(None, None, None)
        conn.transport.cancel_port_forward.assert_called_once_with(address="localhost", port=8000)

    def test_a_burst_is_reported_when_the_forward_goes_away(self, caplog):
        # The same hole as in local_forward: the count left with the limiter.
        port = _refusing_port()
        conn, cm, handler = self._open(port)
        with patch("priestsh.UNREACHABLE_WARN_EVERY", 60.0), \
                caplog.at_level(logging.WARNING, logger="priestsh"):
            for _ in range(3):
                # The local service is down (a refused port), so each of these
                # connections fails the way a burst of them would. The wait for
                # the close is what makes the handler's thread run to the point
                # where it would warn.
                channel, client = socket.socketpair()
                handler(channel, ("127.0.0.1", 40000), ("127.0.0.1", port))
                assert _closed_within(client, "the refused connection") == b""
                client.close()
            cm.__exit__(None, None, None)

        flushed = [r.getMessage() for r in caplog.records if "were dropped" in r.getMessage()]
        assert len(flushed) == 1, flushed
        assert "2 more forwarded connections (the local service is unreachable) were dropped" in flushed[0], flushed[0]

    def test_refused_local_connect_closes_only_that_connection(self, caplog):
        conn, cm, handler = self._open(_refusing_port())
        channel, client = socket.socketpair()
        with caplog.at_level(logging.WARNING, logger="priestsh"):
            handler(channel, ("127.0.0.1", 40000), ("127.0.0.1", 8000))   # must not raise
            client.settimeout(3)
            assert _closed_within(client, "that connection") == b""
        assert "cannot reach the local service" in caplog.text
        assert "the tunnel stays up" in caplog.text
        conn.transport.close.assert_not_called()
        cm.__exit__(None, None, None)

    def test_unreachable_warning_is_rate_limited(self, caplog):
        conn, cm, handler = self._open(_refusing_port())
        with caplog.at_level(logging.WARNING, logger="priestsh"):
            for _ in range(3):
                channel, client = socket.socketpair()
                handler(channel, ("127.0.0.1", 40000), ("127.0.0.1", 8000))
                client.settimeout(3)
                assert _closed_within(client, "the forwarded connection") == b""
        warnings = [r for r in caplog.records if "cannot reach" in r.getMessage()]
        assert len(warnings) == 1
        cm.__exit__(None, None, None)

    def test_handler_never_blocks_the_transport_thread(self):
        # A slow local connect must happen off paramiko's transport thread.
        release = threading.Event()

        class SlowSocket:
            def settimeout(self, t): pass
            def connect(self, addr): release.wait(5); raise ConnectionRefusedError
            def close(self): pass
        conn, cm, handler = self._open(_refusing_port())
        with patch("priestsh.socket.socket", SlowSocket):
            t0 = time.monotonic()
            handler(MagicMock(), ("127.0.0.1", 40000), ("127.0.0.1", 8000))
            took = time.monotonic() - t0
        release.set()
        assert took < 0.5, f"the handler blocked for {took:.1f}s"
        cm.__exit__(None, None, None)

    def test_connection_is_relayed_to_the_local_service(self):
        server = _EchoServer()
        conn, cm, handler = self._open(server.port)
        channel, client = socket.socketpair()
        handler(channel, ("127.0.0.1", 40000), ("127.0.0.1", 8000))
        client.settimeout(3)
        client.sendall(b"ping")
        assert client.recv(10) == b"ping"
        cm.__exit__(None, None, None)
        server.close()

    def test_teardown_stops_all_relays_together(self):
        # Each idle relay notices its stop flag within 1 s; stopped one by one
        # (fabric) 8 idle relays take ~4 s, together ~1 s.
        server = _EchoServer()
        conn, cm, handler = self._open(server.port)
        clients = []
        for _ in range(8):
            channel, client = socket.socketpair()
            handler(channel, ("127.0.0.1", 40000), ("127.0.0.1", 8000))
            clients.append(client)
        assert _wait_for(lambda: server.accepted == 8)
        time.sleep(0.3)
        t0 = time.monotonic()
        cm.__exit__(None, None, None)
        took = time.monotonic() - t0
        assert took < 2.5, f"teardown took {took:.1f}s"
        server.close()

    def test_connection_finishing_after_teardown_is_closed(self):
        server = _EchoServer()
        conn, cm, handler = self._open(server.port)
        cm.__exit__(None, None, None)
        channel, client = socket.socketpair()
        handler(channel, ("127.0.0.1", 40000), ("127.0.0.1", 8000))
        assert _closed_within(client, "the relayed connection") == b""
        server.close()

    def test_reverse_strategy_uses_it_not_fabrics_forward_remote(self):
        conn = MagicMock()
        with patch("priestsh.reverse_forward") as forward:
            _make_tunnel().strategy.open(conn)
        forward.assert_called_once_with(conn, 12345, 22)
        conn.forward_remote.assert_not_called()

    def test_denied_request_registers_nothing(self):
        conn = MagicMock()
        conn.transport.request_port_forward.side_effect = SSHException("TCP forwarding request denied")
        with pytest.raises(SSHException):
            with real_reverse_forward(conn, 8000, 1):
                pass
        conn.transport.cancel_port_forward.assert_not_called()


# ===================================================================
# 7e3. local_forward: a dead or slow remote target must not kill the forward
# ===================================================================

def _listens(port, timeout=2):
    """True if something accepts a connection on 127.0.0.1:<port>."""
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=timeout):
            return True
    except OSError:
        return False


class _FakeTransport:
    """A paramiko Transport stand-in for local_forward: ``open_channel`` hands
    back a socket whose far end is a local test service -- fabric's ``Tunnel``
    only needs fileno/recv/sendall/close, so a socket passes for a channel --
    and records how it was asked to open one."""

    def __init__(self, target=None, refuse=False, slow_first=False, channel=None,
                 refuse_flag=False):
        self.target = target            # where a channel is connected to
        self.refuse = refuse            # the remote refuses (target down)
        self.refuse_flag = refuse_flag  # the test flips this mid-forward
        self.slow_first = slow_first    # the first open waits for ``gate``
        self.channel = channel          # a channel object of the test's own
        self.gate = None
        self.calls = []

    def is_active(self):
        return not self.closed

    closed = False

    def open_channel(self, kind, dest_addr=None, src_addr=None, timeout=None):
        self.calls.append((kind, dest_addr, src_addr, timeout))
        if self.slow_first and len(self.calls) == 1:
            assert self.gate.wait(5), "the test never released the open"
        if self.refuse or self.refuse_flag:
            raise SSHException("channel open failure: connect failed")
        if self.channel is not None:
            return self.channel
        return socket.create_connection(self.target, timeout=5)


class TestLocalForward:
    """fabric's forward_local opened each forwarded connection's channel inline
    in its accept loop, with no error handling: a refused remote target ended
    the TunnelManager thread -- leaving the port bound with nobody accepting --
    and the forward's exit then re-raised the stored exception. One slow open
    blocked every other new connection, and the teardown stopped the relays one
    at a time. The clients are driven as real local sockets here; a fake
    transport stands in for paramiko."""

    @staticmethod
    def _client(port):
        client = socket.create_connection(("127.0.0.1", port), timeout=5)
        client.settimeout(5)
        return client

    def _open(self, port, target=None, refuse=False, slow_first=False):
        transport = _FakeTransport(target=target, refuse=refuse, slow_first=slow_first)
        conn = MagicMock()
        conn.transport = transport
        cm = priestsh.local_forward(conn, port, 8000)
        cm.__enter__()
        return transport, cm

    def test_listens_until_torn_down_and_frees_the_port(self):
        # A layer-1 recreate rebinds the same port, so teardown must close the
        # listener, not just stop accepting on it.
        port = _refusing_port()
        _, cm = self._open(port)
        assert _listens(port)
        cm.__exit__(None, None, None)
        assert not _listens(port)
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        probe.bind(("127.0.0.1", port))       # EADDRINUSE if a listener outlived us
        probe.close()

    def test_a_connection_is_relayed_to_the_remote_target(self):
        server = _EchoServer()
        port = _refusing_port()
        transport, cm = self._open(port, target=("127.0.0.1", server.port))
        client = self._client(port)
        client.sendall(b"ping")
        assert client.recv(10) == b"ping"
        cm.__exit__(None, None, None)
        server.close()
        kind, dest, src, timeout = transport.calls[0]
        assert kind == "direct-tcpip"
        assert dest == ("localhost", 8000)
        assert src[0] == "127.0.0.1"           # the client's own address
        # No client-facing deadline on the open: it runs in its own thread, and a
        # bound drops connections a busy link would have served -- while paramiko
        # sends no CLOSE for an abandoned one, leaving the channel open on the
        # remote. paramiko's own channel_timeout still bounds the wait.
        assert timeout is None

    def test_a_refused_remote_target_closes_only_that_connection(self, caplog):
        port = _refusing_port()
        _, cm = self._open(port, refuse=True)
        with caplog.at_level(logging.WARNING, logger="priestsh"):
            for _ in range(2):
                client = self._client(port)
                assert _closed_within(client) == b"", "the client was left hanging"
                assert _listens(port), "the listener stopped accepting"
        warnings = [r for r in caplog.records
                    if "cannot reach the remote" in r.getMessage()]
        assert len(warnings) == 1
        assert "the tunnel stays up" in caplog.text
        cm.__exit__(None, None, None)

    def test_a_slow_remote_open_does_not_block_other_clients(self):
        # fabric opened the channel in the accept loop, so one stalled peer
        # stalled every new connection behind it.
        server = _EchoServer()
        gate = threading.Event()
        port = _refusing_port()
        transport, cm = self._open(port, target=("127.0.0.1", server.port),
                                   slow_first=True)
        transport.gate = gate
        stuck = self._client(port)             # its open is held
        assert _wait_for(lambda: transport.calls)
        client = self._client(port)            # this one must still be served
        client.sendall(b"ping")
        assert client.recv(10) == b"ping"
        gate.set()
        stuck.sendall(b"pong")                 # and the stalled one is served
        assert stuck.recv(10) == b"pong", "the held-open connection was dropped"
        cm.__exit__(None, None, None)
        server.close()

    def test_a_teardown_while_the_accept_loop_is_idle_is_prompt(self):
        # The accept loop must never sleep in accept(): the teardown joins it, so
        # a thread it cannot wake turns a clean stop into a killed process. Run
        # the teardown in a thread of its own, so the bug fails here instead of
        # hanging the suite.
        port = _refusing_port()
        transport = _FakeTransport()
        conn = MagicMock()
        conn.transport = transport
        with patch("priestsh.ACCEPT_POLL", 0.05):
            cm = priestsh.local_forward(conn, port, 8000)
            cm.__enter__()
            client = self._client(port)
            try:
                assert _wait_for(lambda: transport.calls)
                time.sleep(0.3)         # its select has timed out several times
                done = threading.Event()
                threading.Thread(target=lambda: (cm.__exit__(None, None, None),
                                                 done.set()), daemon=True).start()
                assert done.wait(3), ("the teardown never finished: the accept "
                                      "loop is asleep in accept()")
            finally:
                client.close()

    def test_teardown_stops_all_relays_together(self):
        # Each idle relay notices its stop flag within 1 s; stopped one by one
        # (fabric) 8 idle relays take ~4 s, together ~1 s.
        server = _EchoServer()
        port = _refusing_port()
        _, cm = self._open(port, target=("127.0.0.1", server.port))
        clients = [self._client(port) for _ in range(8)]
        assert _wait_for(lambda: server.accepted == 8)
        time.sleep(0.3)
        t0 = time.monotonic()
        cm.__exit__(None, None, None)
        took = time.monotonic() - t0
        assert took < 2.5, f"teardown took {took:.1f}s"
        for client in clients:
            client.close()
        server.close()

    def test_a_connection_finishing_after_teardown_is_closed(self):
        server = _EchoServer()
        gate = threading.Event()
        port = _refusing_port()
        transport, cm = self._open(port, target=("127.0.0.1", server.port),
                                   slow_first=True)
        transport.gate = gate
        stuck = self._client(port)
        assert _wait_for(lambda: transport.calls)
        cm.__exit__(None, None, None)          # torn down while it is opening
        gate.set()
        assert _closed_within(stuck, "a relay started after the teardown") == b""
        server.close()

    def test_a_client_arriving_after_an_idle_poll_is_served(self):
        # The listener is non-blocking, so an idle accept loop wakes from select()
        # every ACCEPT_POLL second with nothing to accept. Reading that as "the
        # listener went away" would end the loop and stop the forward for good.
        server = _EchoServer()
        port = _refusing_port()
        with patch("priestsh.ACCEPT_POLL", 0.05):
            _, cm = self._open(port, target=("127.0.0.1", server.port))
            try:
                time.sleep(0.5)                # ~10 idle polls
                assert _listens(port), "the accept loop ended on an idle poll"
                client = self._client(port)
                client.sendall(b"ping")
                assert client.recv(10) == b"ping", "the client was never served"
                client.close()
            finally:
                cm.__exit__(None, None, None)
        server.close()

    def test_teardown_does_not_wait_for_the_accept_poll(self):
        # The accept loop waits in select(), which a teardown cannot interrupt:
        # it is woken by a byte on a socketpair. Without it every teardown pays a
        # full poll -- and with a slow recreate cadence, more than one.
        port = _refusing_port()
        conn = MagicMock()
        conn.transport = _FakeTransport()
        with patch("priestsh.ACCEPT_POLL", 30):
            cm = priestsh.local_forward(conn, port, 8000)
            cm.__enter__()
            t0 = time.monotonic()
            cm.__exit__(None, None, None)
        took = time.monotonic() - t0
        assert took < 1, f"the teardown waited {took:.1f}s for the accept poll"

    def test_a_burst_is_reported_when_the_forward_goes_away(self, caplog):
        # R3-6: a burst then a teardown lost the count entirely -- the limiter
        # leaves with the forward, and the next loud warning is about something
        # else, or never comes. The flush says how many and over what span, in
        # wall-clock time, because "in the last 60s" is a lie when the teardown
        # comes later than that.
        port = _refusing_port()
        with patch("priestsh.UNREACHABLE_WARN_EVERY", 60.0), \
                caplog.at_level(logging.WARNING, logger="priestsh"):
            _, cm = self._open(port, refuse=True)
            for _ in range(4):
                client = self._client(port)
                assert _closed_within(client, "the forwarded connection") == b""
                client.close()
            cm.__exit__(None, None, None)

        loud = [r.getMessage() for r in caplog.records
                if "cannot reach the remote service" in r.getMessage()]
        flushed = [r.getMessage() for r in caplog.records if "were dropped" in r.getMessage()]
        assert len(loud) == 1, loud            # the rate limiter did its job
        assert len(flushed) == 1, flushed
        # "3 more", not a total: the loud line already counted one of them.
        assert "3 more forwarded connections (the remote refused) were dropped" in flushed[0], flushed[0]

    def test_two_causes_are_not_one_silenced_warning(self, caplog):
        # One limiter shared by both causes would let a thread-exhaustion
        # warning silence a target-down warning for 60 s, and nothing would say
        # so. Each cause gets its own limiter and its own word in the flush.
        port = _refusing_port()
        server = _EchoServer()
        conn = MagicMock()
        conn.transport = _FakeTransport(target=("127.0.0.1", server.port))
        with caplog.at_level(logging.WARNING, logger="priestsh"), \
                patch("priestsh.UNREACHABLE_WARN_EVERY", 60.0):
            cm = priestsh.local_forward(conn, port, 8000)
            cm.__enter__()
            try:
                with patch.object(priestsh.Tunnel, "start",
                                  side_effect=RuntimeError("no thread")):
                    for _ in range(2):              # one loud, one swallowed
                        first = self._client(port)
                        assert _closed_within(first, "the connection with no worker") == b""
                        first.close()
                conn.transport.refuse_flag = True   # the remote refuses now
                for _ in range(2):
                    second = self._client(port)
                    assert _closed_within(second, "the refused connection") == b""
                    second.close()
            finally:
                cm.__exit__(None, None, None)
        server.close()
        loud = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
        assert any("cannot reach the remote service" in m for m in loud), loud
        assert any("cannot serve a forwarded connection" in m for m in loud), loud
        # ... and the flush names which was which.
        dropped = [m for m in loud if "were dropped" in m]
        assert len(dropped) == 2, dropped
        assert len({m.split("were dropped")[0] for m in dropped}) == 2, dropped

    def test_a_healthy_forward_flushes_nothing(self, caplog):
        # Nothing was dropped, so the teardown has nothing to say.
        port = _refusing_port()
        with caplog.at_level(logging.WARNING, logger="priestsh"):
            _, cm = self._open(port)
            cm.__exit__(None, None, None)
        assert not [r for r in caplog.records if "were dropped" in r.getMessage()], caplog.text

    def test_the_next_warning_counts_the_quiet_ones(self, caplog):
        # The warning is rate limited, so without the counter an operator watching
        # a flapping target sees one line an hour and no idea how much failed.
        port = _refusing_port()

        def warnings():
            return [r.getMessage() for r in caplog.records
                    if "cannot reach the remote" in r.getMessage()]

        with patch("priestsh.UNREACHABLE_WARN_EVERY", 0.5), \
                caplog.at_level(logging.WARNING, logger="priestsh"):
            _, cm = self._open(port, refuse=True)
            try:
                for _ in range(3):
                    client = self._client(port)
                    assert _closed_within(client, "the forwarded connection") == b""
                    client.close()
                time.sleep(0.6)                # let the rate limiter open again
                client = self._client(port)
                assert _closed_within(client, "the forwarded connection") == b""
                client.close()
                assert _wait_for(lambda: len(warnings()) == 2), warnings()
            finally:
                cm.__exit__(None, None, None)
        assert "2 more failures since the last warning" in warnings()[1], warnings()

    def test_a_connection_failing_as_the_forward_closes_is_not_a_warning(self, caplog):
        # A recreate closes connections that are mid-open. That is the recreate
        # talking, not a target that went down, and the log must not say so.
        server = _EchoServer()
        gate = threading.Event()
        port = _refusing_port()
        transport, cm = self._open(port, target=("127.0.0.1", server.port),
                                   slow_first=True)
        transport.gate = gate
        client = self._client(port)
        assert _wait_for(lambda: transport.calls)
        cm.__exit__(None, None, None)
        gate.set()
        with caplog.at_level(logging.WARNING, logger="priestsh"):
            time.sleep(0.2)
            assert not [r for r in caplog.records
                        if "cannot reach the remote" in r.getMessage()], caplog.text
        client.close()
        server.close()


class TestRelayLifecycle:
    """The relays a forward owns: one per forwarded connection, started by a
    worker, stopped by the teardown. Their three failure modes are the ones that
    outlive the forward itself -- a relay that will not stop, a list that keeps
    every relay that ever was, and a thread the OS refuses to start."""

    class _StuckRelay:
        """A relay asleep in a blocking send to a client that stopped reading.

        fabric's Tunnel relays with ``sendall``, and no stop flag reaches it from
        there: only closing the socket ends it, which is what the teardown does
        after its first bounded join. The peer end stays open, so the recv really
        does block instead of seeing EOF.
        """

        def __init__(self):
            self.finished = threading.Event()
            self.sock, self.peer = socket.socketpair()
            self.channel = MagicMock()
            self.thread = threading.Thread(target=self._run, daemon=True)

        def _run(self):
            try:
                while not self.finished.is_set():
                    self.sock.recv(1)          # blocks until the socket is shut
            except OSError:
                pass

        def start(self):
            self.thread.start()

        def join(self, timeout=None):
            self.thread.join(timeout)

        def is_alive(self):
            return self.thread.is_alive()

        def close(self):
            self.peer.close()
            self.sock.close()

    def test_a_relay_that_will_not_stop_does_not_hold_up_the_teardown(self, caplog):
        stuck = self._StuckRelay()
        stuck.start()
        idle = self._StuckRelay()
        idle.finished.set()
        idle.start()
        idle.join(2)
        # In a thread of its own, because the thing under test is a wait that
        # must not be unbounded: called here directly, a mutant that unbounds it
        # hangs this test instead of failing it, and a hang is the one verdict
        # the runner cannot read.
        done = threading.Event()

        def stop():
            try:
                priestsh._stop_relays([idle, stuck])
            finally:
                done.set()

        t0 = time.monotonic()
        with caplog.at_level(logging.WARNING, logger="priestsh"):
            threading.Thread(target=stop, daemon=True).start()
            returned = done.wait(2 * priestsh.RELAY_STOP_TIMEOUT + 2)
        took = time.monotonic() - t0
        assert returned, ("the teardown never returned: an unbounded join held it "
                          "on a relay that will not stop")
        assert not stuck.is_alive(), "the stuck relay was left running"
        assert took < 2 * priestsh.RELAY_STOP_TIMEOUT + 2, f"took {took:.1f}s"
        assert "did not stop" in caplog.text, caplog.text
        stuck.close()
        idle.close()

    def test_finished_relays_are_dropped(self):
        # The health check opens one relay every few seconds, and a finished
        # Tunnel holds its channel, both sockets and its buffers (~10 KB measured):
        # an idle healthy forward would otherwise grow by tens of MB a day.
        relays = []
        since_prune = [0]
        for _ in range(5):
            channel, sock = socket.socketpair()
            relay = priestsh._add_relay(relays, channel, sock, since_prune)
            relay.finished.set()
            assert _wait_for(lambda: not relay.is_alive())
        # The scan is amortised: a new connection must not pay for it every time.
        assert len(relays) == 5, "the list was scanned before PRUNE_EVERY connections"
        since_prune[0] = priestsh.PRUNE_EVERY - 1
        channel, sock = socket.socketpair()
        priestsh._add_relay(relays, channel, sock, since_prune)
        assert len(relays) == 1, f"{len(relays)} relays kept after 5 finished"
        channel.close()
        sock.close()

    def test_a_relay_the_os_will_not_start_does_not_break_the_teardown(self, caplog):
        # "cannot start new thread" is what a connection flood gets instead of a
        # relay. Appending the unstarted Thread would make the teardown raise
        # RuntimeError("cannot join thread before it is started") in place of the
        # error it was handling -- and would skip every relay after it.
        server = _EchoServer()
        port = _refusing_port()
        conn = MagicMock()
        conn.transport = _FakeTransport(target=("127.0.0.1", server.port))
        with patch.object(priestsh.Tunnel, "start",
                          side_effect=RuntimeError("cannot start new thread")), \
                caplog.at_level(logging.WARNING, logger="priestsh"):
            cm = priestsh.local_forward(conn, port, 8000)
            cm.__enter__()
            try:
                client = socket.create_connection(("127.0.0.1", port), timeout=5)
                client.settimeout(5)
                assert _closed_within(client, "the client was left hanging") == b""
                client.close()
                assert _listens(port), "the listener stopped accepting"
            finally:
                cm.__exit__(None, None, None)   # must not raise
        assert "cannot start new thread" in caplog.text, caplog.text
        server.close()


@contextlib.contextmanager
def raises_exactly(exc_type, match=None):
    """pytest.raises(T) re-raises anything that is not a T, so the report shows
    the wrong exception and the runner cannot tell a kill from a crash. This
    reports the type that actually came out."""
    try:
        yield
    except BaseException as exc:                    # noqa: BLE001 -- that is the point
        assert type(exc) is exc_type, f"expected {exc_type.__name__}, got {exc!r}"
        if match:
            assert re.search(match, str(exc)), f"{exc!r} does not match {match!r}"
    else:
        pytest.fail(f"{exc_type.__name__} was not raised")


def _must_not_exit(call, what):
    """Call something that must not refuse to start. A SystemExit from the code
    under test is a failure to report, not a crash."""
    try:
        return call()
    except SystemExit as exc:
        pytest.fail(f"{what} refused to start: {exc}")


def only(seq, what):
    """The one element of ``seq``. Written as an unpack it fails with ValueError,
    which says nothing about what the code did."""
    assert len(seq) == 1, f"{what}: expected exactly one, got {len(seq)}: {seq!r}"
    return seq[0]


def _served(sock, expect=b"ping", what="the connection"):
    """Send, read the echo, and say what a failure means.

    The reset in an fd-exhaustion test arrives on the *send* -- the peer is
    already gone by then -- so wrapping only the connect left the failure to
    report as a bare ConnectionResetError."""
    try:
        sock.sendall(b"ping")
        assert sock.recv(10) == expect, "the forward stopped accepting"
    except OSError as exc:
        pytest.fail(f"{what} was not served: {exc!r}")


def _connect(port, what="the forward"):
    """Connect, and say what a refusal means.

    A refused connection here is not the test's problem: the listener is up, so
    a refusal means the accept loop ended and closed it. Surfaced bare, it reads
    as a socket error and the runner has to guess."""
    try:
        return socket.create_connection(("127.0.0.1", port), timeout=5)
    except OSError as exc:
        pytest.fail(f"{what} stopped accepting: {exc!r}")


def _closed_within(sock, what="the connection", within=5):
    """Read to the end of a connection that must already be closed.

    A bare TimeoutError from the socket's own deadline says the test timed out;
    this says what was left open, which is the thing the code should have closed."""
    sock.settimeout(within)
    try:
        return sock.recv(16)
    except ConnectionResetError:
        # The peer closed it, abortively. That is a close: reporting it as "left
        # open" would make the message false exactly when a mutant turns a clean
        # close into an RST -- which is a different bug, and one this should not
        # hide by mislabelling.
        return b""
    except (TimeoutError, OSError) as exc:
        pytest.fail(f"{what} was left open: nothing closed it within {within}s "
                    f"({exc!r})")


class _FlakyListener(socket.socket):
    """A listener whose first ``accept()`` calls fail with ``code``.

    The failures are simulated -- nothing is actually reset -- so the pending
    connections stay queued and the loop can be seen serving them afterwards.
    """

    def __init__(self, *args, code=errno.ECONNABORTED, fail_times=1, **kwargs):
        super().__init__(*args, **kwargs)
        self.code = code
        self.fail_times = fail_times
        self.failures = 0

    def accept(self):
        if self.failures < self.fail_times:
            self.failures += 1
            raise OSError(self.code, os.strerror(self.code))
        return super().accept()


class _TwoEpisodeListener(_FlakyListener):
    """Two shortages in one rate-limit window, each ending before the next
    begins: fail, serve, fail, serve, then normal. That is what a flapping
    descriptor limit looks like from the accept loop."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, fail_times=0, **kwargs)
        self.round = 0

    def accept(self):
        self.round += 1
        if self.round in (1, 3):
            raise OSError(self.code, os.strerror(self.code))
        return super().accept()


class _HeldEmfileListener(_FlakyListener):
    """Every accept fails until the test releases it, so an episode has a
    duration the recovery line can report."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, fail_times=0, **kwargs)
        self.release = threading.Event()

    def accept(self):
        if not self.release.is_set():
            raise OSError(self.code, os.strerror(self.code))
        return super().accept()


class _FlakySocketModule:
    """The ``socket`` module as ``priestsh`` sees it, handing out one listener
    class instead of plain sockets. Everything else is passed through, and every
    socket it makes is recorded so a test can look at what was left behind."""

    def __init__(self, listener_class, **kwargs):
        self.listener_class = listener_class
        self.kwargs = kwargs
        self.made = []

    def __getattr__(self, name):
        return getattr(socket, name)

    def socket(self, *args, **kwargs):
        kwargs.update(self.kwargs)
        made = self.listener_class(*args, **kwargs)
        self.made.append(made)
        return made

    def socketpair(self, *args, **kwargs):
        left, right = socket.socketpair(*args, **kwargs)
        self.made.extend((left, right))
        return left, right


class TestAcceptLoopResilience:
    """An ``accept()`` error is not always "the listener went away": Linux
    documents a set of errnos to treat like EAGAIN, and a process that runs out
    of file descriptors -- a couple of fds per relay -- recovers on its own. The
    accept loop owns the listener, so ending it there stops the forward until the
    next tunnel check, at most ``tunnel_check_every`` intervals later."""

    @staticmethod
    def _client(port):
        client = socket.create_connection(("127.0.0.1", port), timeout=5)
        client.settimeout(3)
        return client

    def _served(self, port, errors, code, caplog=None):
        """Connect through the failing accepts, then check a later one is served."""
        server = _EchoServer()
        conn = MagicMock()
        conn.transport = _FakeTransport(target=("127.0.0.1", server.port))
        module = _FlakySocketModule(_FlakyListener, code=code)
        with patch("priestsh.socket", module):
            cm = priestsh.local_forward(conn, port, 8000)
            cm.__enter__()
            try:
                for _ in range(errors):     # each of these fails to be accepted
                    _connect(port).close()
                client = _connect(port)
                client.sendall(b"ping")
                try:
                    assert client.recv(10) == b"ping", "the forward stopped accepting"
                except OSError as exc:
                    pytest.fail(f"the forward stopped accepting: {exc!r}")
                finally:
                    client.close()
            finally:
                cm.__exit__(None, None, None)
        server.close()

    def test_a_transient_accept_error_does_not_end_the_accept_loop(self):
        # ECONNABORTED and friends are about the connection, not the listener.
        self._served(_refusing_port(), errors=1, code=errno.ECONNABORTED)

    def test_running_out_of_file_descriptors_does_not_end_the_accept_loop(self, caplog):
        # EMFILE clears as soon as a relay finishes; the loop must back off and
        # say so once, not close the forward in silence.
        port = _refusing_port()
        server = _EchoServer()
        conn = MagicMock()
        conn.transport = _FakeTransport(target=("127.0.0.1", server.port))
        # INFO: the recovery line an operator needs is not a warning.
        with caplog.at_level(logging.INFO, logger="priestsh"), \
                patch("priestsh.socket", _FlakySocketModule(_FlakyListener,
                                                            code=errno.EMFILE)):
            cm = priestsh.local_forward(conn, port, 8000)
            cm.__enter__()
            try:
                _connect(port).close()
                client = _connect(port)
                client.sendall(b"ping")
                assert client.recv(10) == b"ping", "the forward stopped accepting"
                client.close()
            finally:
                cm.__exit__(None, None, None)
        server.close()
        warnings = [r.getMessage() for r in caplog.records
                    if "out of file descriptors" in r.getMessage()]
        assert len(warnings) == 1, warnings
        # R4-3: nothing was dropped here -- the backlog was served as soon as
        # the descriptors came back -- so the line an operator needs is the
        # recovery, not a count of failures.
        recovered = [r.getMessage() for r in caplog.records
                     if "accepting forwarded connections again" in r.getMessage()]
        assert len(recovered) == 1, recovered
        assert "accepting forwarded connections again after" in caplog.text, caplog.text

    def test_the_recovery_line_says_how_long_the_descriptors_were_gone(self, caplog):
        # A shortage that ends says so once, with the time it lasted. Without the
        # re-arm every accepted connection afterwards would log the line with a
        # growing N; without the clock it would report the last back-off round.
        port = _refusing_port()
        server = _EchoServer()
        conn = MagicMock()
        conn.transport = _FakeTransport(target=("127.0.0.1", server.port))
        module = _FlakySocketModule(_HeldEmfileListener, code=errno.EMFILE)
        with caplog.at_level(logging.INFO, logger="priestsh"), \
                patch("priestsh.socket", module):
            cm = priestsh.local_forward(conn, port, 8000)
            cm.__enter__()
            try:
                held = module.made[0]
                client = _connect(port)
                time.sleep(2.5)            # two back-off rounds, descriptors gone
                held.release.set()
                _served(client, what="the connection after the shortage")
                client.close()
                second = _connect(port)
                _served(second, what="the second connection after the shortage")
                second.close()
            finally:
                cm.__exit__(None, None, None)
        server.close()
        recovered = [r.getMessage() for r in caplog.records
                     if "accepting forwarded connections again" in r.getMessage()]
        assert len(recovered) == 1, recovered        # the second client adds none
        held = float(re.search(r"after (\d+)s", recovered[0]).group(1))
        assert held >= 2, f"the recovery reported {held}s: the clock did not cover the episode"

    def test_a_shortage_that_was_not_reported_says_nothing_on_stderr(self, caplog):
        # R5-3: INFO is on stderr too. Eight short shortages under a connection
        # storm would otherwise be eight lines, against one warning.
        port = _refusing_port()
        server = _EchoServer()
        conn = MagicMock()
        conn.transport = _FakeTransport(target=("127.0.0.1", server.port))
        with caplog.at_level(logging.DEBUG, logger="priestsh"), \
                patch("priestsh.UNREACHABLE_WARN_EVERY", 60.0), \
                patch("priestsh.socket", _FlakySocketModule(
                    _TwoEpisodeListener, code=errno.EMFILE)):
            cm = priestsh.local_forward(conn, port, 8000)
            cm.__enter__()
            try:
                for _ in range(2):
                    client = _connect(port)
                    _served(client, what="the connection during a shortage")
                    client.close()
            finally:
                cm.__exit__(None, None, None)
        server.close()
        loud = [r for r in caplog.records
                if "out of file descriptors" in r.getMessage() and r.levelno == logging.WARNING]
        recovered = [r for r in caplog.records
                     if "accepting forwarded connections again" in r.getMessage()
                     and r.levelno >= logging.INFO]
        assert len(loud) == 1, [r.getMessage() for r in caplog.records]
        assert len(recovered) == 1, recovered     # the second episode is quiet

    def test_a_set_up_that_fails_leaves_nothing_bound(self):
        # A half-open forward is worse than none: the port stays bound with the
        # wake socketpair held open, and the caller has no forward to tear down.
        class UnlistenableListener(_FlakyListener):
            def listen(self, *args):
                raise OSError(errno.EACCES, "Permission denied")

        port = _refusing_port()
        conn = MagicMock()
        conn.transport = _FakeTransport()
        module = _FlakySocketModule(UnlistenableListener)
        with pytest.raises(OSError), patch("priestsh.socket", module):
            cm = priestsh.local_forward(conn, port, 8000)
            cm.__enter__()
        assert module.made, "no socket was even created"
        for made in module.made:
            assert made.fileno() == -1, "a socket outlived the failed set-up"
        assert not _listens(port), "the port is still bound"


# ===================================================================
# 7f. A ProxyJump gateway is closed when its session ends
# ===================================================================

class TestCloseGateway:
    def test_each_sessions_gateway_is_closed(self):
        # fabric's Connection.close() leaves conn.gateway open, and every
        # session builds a new one: without this, one socket leaks per reconnect.
        gateways = []

        def new_gateway(host):
            gw = MagicMock(name=f"gateway{len(gateways) + 1}")
            gateways.append(gw)
            return gw

        def new_conn(*args, **kwargs):
            conn = MagicMock()
            conn.__enter__ = MagicMock(return_value=conn)
            conn.__exit__ = MagicMock(return_value=False)
            conn.gateway = kwargs["gateway"]
            conn.open.side_effect = RuntimeError("network down")
            return conn

        with patch("priestsh.get_proxy_gateway", side_effect=new_gateway), \
             patch("priestsh.Connection", side_effect=new_conn), \
             patch("priestsh.get_connection_details",
                   return_value=("10.0.0.1", "alice", ["/key"])), \
             patch("priestsh.time.sleep", side_effect=[None, KeyboardInterrupt]):
            with pytest.raises(KeyboardInterrupt):
                _make_tunnel().create_tunnel()

        assert len(gateways) == 2
        for gw in gateways:
            gw.close.assert_called_once()

    def test_proxycommand_string_is_left_alone(self):
        conn = MagicMock()
        conn.gateway = "ssh -W %h:%p bastion"
        PersistentTunnel._close_gateway(conn)   # must not raise

    def test_close_error_is_swallowed(self):
        conn = MagicMock()
        conn.gateway.close.side_effect = OSError("already closed")
        PersistentTunnel._close_gateway(conn)   # must not raise


# ===================================================================
# 8. RemoteCleanup: reading the remote's listeners and ssh connections
# ===================================================================

# Modelled on real `ss` output (iproute2 6.14, Rocky 9 / OpenSSH 9.9, and the
# older column layout); addresses are documentation ranges. On OpenSSH 9.9 an
# SSH connection's socket is shared by the root monitor and the user's child
# (pid 499/500); the forward's listener is held by the child alone.
SS_LISTEN = (
    "State  Recv-Q Send-Q Local Address:Port Peer Address:PortProcess\n"
    'LISTEN 0      128        127.0.0.1:12345      0.0.0.0:*    users:(("sshd-session",pid=500,fd=10))\n'
    'LISTEN 0      128            [::1]:12345         [::]:*    users:(("sshd-session",pid=500,fd=9))\n'
)
SS_LISTEN_MIXED = (
    "State      Recv-Q Send-Q Local Address:Port    Peer Address:Port\n"
    'LISTEN     0      128    127.0.0.1:12345       *:*    users:(("sshd-session",pid=500,fd=10),("sshd",pid=700,fd=7))\n'
    'LISTEN     0      128    [::1]:12345           [::]:*    users:(("nc",pid=800))\n'
)
SS_ESTAB = (
    "State Recv-Q Send-Q Local Address:Port    Peer Address:Port Process\n"
    # pid 500: SSH connection silent for 95 s -- stale
    'ESTAB 0      0      192.0.2.10:22   198.51.100.7:57592 users:(("sshd-session",pid=500,fd=4),("sshd-session",pid=499,fd=4))\n'
    "\t cubic wscale:6,7 rto:277 lastsnd:4000 lastrcv:95000 lastack:4000 pmtu:1500\n"
    # pid 600: lastrcv omitted = 0 ms -- live
    'ESTAB 0      0      192.0.2.10:22   198.51.100.8:45657 users:(("sshd-session",pid=600,fd=4),("sshd-session",pid=599,fd=4))\n'
    "\t cubic wscale:10,7 rto:667 lastsnd:56 lastack:56\n"
    # guest traffic on the forwarded port: must not make pid 500 look live
    'ESTAB 0      0      127.0.0.1:12345   127.0.0.1:40000 users:(("sshd-session",pid=500,fd=9))\n'
    "\t cubic rto:204 lastsnd:10 lastrcv:10 lastack:10\n"
    # a probe connecting to the forwarded port
    'ESTAB 0      0      127.0.0.1:41000   127.0.0.1:12345 users:(("sshd-session",pid=500,fd=11))\n'
    "\t cubic rto:204 lastsnd:10 lastrcv:20 lastack:10\n"
)


def _cleanup(stale_after=30):
    return RemoteCleanup(remote_port=12345, stale_after=stale_after)


def _remote(outputs, fail=()):
    """A conn whose run() answers by command: outputs maps a command prefix
    to stdout; prefixes in `fail` return a failed result."""
    conn = MagicMock()

    def run(cmd, **kwargs):
        for prefix in fail:
            if cmd.startswith(prefix):
                r = _mock_run_result(stderr="sudo: a password is required", return_code=1)
                r.failed = True
                return r
        for prefix, out in outputs.items():
            if cmd.startswith(prefix):
                r = _mock_run_result(stdout=out)
                r.failed = False
                return r
        r = _mock_run_result()
        r.failed = False
        return r
    conn.run.side_effect = run
    return conn


def _commands(conn):
    return [c.args[0] for c in conn.run.call_args_list]


class TestPortHolders:
    def test_listener_on_both_families_counts_once(self):
        assert _cleanup().port_holders(_remote({"sudo -n ss -tlnp": SS_LISTEN})) == [
            ("sshd-session", "500")]

    def test_several_holders_and_pid_without_fd(self):
        # The pid may end the tuple: pid=N) as well as pid=N,fd=M.
        assert _cleanup().port_holders(_remote({"sudo -n ss -tlnp": SS_LISTEN_MIXED})) == [
            ("sshd-session", "500"), ("sshd", "700"), ("nc", "800")]

    def test_command_is_bounded_quiet_and_never_prompts(self):
        conn = _remote({"sudo -n ss -tlnp": SS_LISTEN})
        _cleanup().port_holders(conn)
        conn.run.assert_called_once_with(
            "sudo -n ss -tlnp '( sport = :12345 )'", warn=True, hide=True,
            in_stream=False, timeout=priestsh.REMOTE_COMMAND_TIMEOUT)

    def test_listener_without_a_process_is_reported(self, caplog):
        # ss -p names no process when it lacks ptrace rights over the holder.
        unnamed = ("State  Recv-Q Send-Q Local Address:Port Peer Address:PortProcess\n"
                   "LISTEN 0      128          0.0.0.0:12345      0.0.0.0:*\n")
        with caplog.at_level(logging.WARNING, logger="priestsh"):
            assert _cleanup().port_holders(_remote({"sudo -n ss -tlnp": unnamed})) == []
        assert "names no process" in caplog.text

    def test_failure_is_reported_not_guessed(self, caplog):
        with caplog.at_level(logging.WARNING, logger="priestsh"):
            assert _cleanup().port_holders(_remote({}, fail=("sudo -n ss",))) == []
        assert "a password is required" in caplog.text


class TestIdleMs:
    def test_uses_the_ssh_connection_not_forwarded_traffic(self):
        idle = _cleanup().idle_ms(_remote({"sudo -n ss -tnpi": SS_ESTAB}),
                                  ["500", "600", "700"])
        # 500: 95 s on its SSH connection (its guest/probe sockets ignored);
        # 600: lastrcv omitted = 0; 700: no connection at all -> absent.
        assert idle == {"500": 95000, "600": 0}

    def test_unreadable_returns_none(self):
        assert _cleanup().idle_ms(_remote({}, fail=("sudo -n ss",)), ["500"]) is None

    def _idle(self, text, pids, port=12345):
        return RemoteCleanup(remote_port=port, stale_after=30).idle_ms(
            _remote({"sudo -n ss -tnpi": text}), pids)

    def test_client_port_equal_to_the_forwarded_port_is_still_the_ssh_connection(self):
        # The client's (or its NAT's) source port happens to be the forwarded
        # port: that socket is still the SSH connection, not guest traffic.
        text = ('ESTAB 0 0 192.0.2.10:22 198.51.100.8:12345 users:(("sshd-session",pid=600,fd=4))\n'
                "\t cubic rto:204 lastsnd:56 lastack:56\n")
        assert self._idle(text, ["600"]) == {"600": 0}

    def test_probe_over_ipv6_loopback_is_guest_traffic(self):
        text = ('ESTAB 0 0 [::1]:41000 [::1]:12345 users:(("sshd-session",pid=600,fd=11))\n'
                "\t cubic rto:204 lastsnd:10 lastack:10\n")
        assert self._idle(text, ["600"]) == {}

    def test_closing_connection_is_infinitely_idle(self):
        text = ('CLOSE-WAIT 1 0 192.0.2.10:22 198.51.100.7:57592 users:(("sshd",pid=500,fd=4))\n'
                "\t cubic rto:204 lastsnd:10 lastrcv:20 lastack:10\n")
        assert self._idle(text, ["500"]) == {"500": float("inf")}

    def test_most_recent_activity_wins(self):
        # one session, two connections: one silent 95 s, one active now -> live
        text = ('ESTAB 0 0 192.0.2.10:22 198.51.100.7:57592 users:(("sshd",pid=670,fd=4))\n'
                "\t cubic lastsnd:4000 lastrcv:95000 lastack:4000\n"
                'ESTAB 0 0 192.0.2.10:22 198.51.100.7:57600 users:(("sshd",pid=670,fd=5))\n'
                "\t cubic lastsnd:5 lastack:5\n")
        assert self._idle(text, ["670"]) == {"670": 0}

    def test_other_states_are_ignored(self):
        text = ('SYN-SENT 0 1 192.0.2.10:40000 203.0.113.5:80 users:(("sshd",pid=670,fd=9))\n'
                "\t cubic rto:1000\n")
        assert self._idle(text, ["670"]) == {}


# ===================================================================
# 9. RemoteCleanup: deciding what is stale, and killing it
# ===================================================================

class TestStaleHolders:
    def test_only_silent_ssh_sessions_are_stale(self, caplog):
        conn = _remote({"sudo -n ss -tlnp": SS_LISTEN_MIXED + SS_LISTEN.splitlines(True)[1].replace("500", "600"),
                        "sudo -n ss -tnpi": SS_ESTAB})
        with caplog.at_level(logging.WARNING, logger="priestsh"):
            stale = _cleanup(stale_after=30).stale_holders(conn)
        # 500 silent 95 s >= 30 s; 600 is live; 700 has no client connection
        # (a daemon?); nc is not ssh. Only 500 may be killed.
        assert stale == ["500"]
        assert "nc[800], not an ssh session" in caplog.text
        assert "live ssh session 600" in caplog.text
        assert "sshd 700 with no client connection" in caplog.text

    def test_threshold_is_respected(self):
        conn = _remote({"sudo -n ss -tlnp": SS_LISTEN, "sudo -n ss -tnpi": SS_ESTAB})
        assert _cleanup(stale_after=120).stale_holders(conn) == []   # 95 s < 120 s
        assert _cleanup(stale_after=95).stale_holders(conn) == ["500"]

    def test_never_kills_blind_when_connections_unreadable(self):
        conn = _remote({"sudo -n ss -tlnp": SS_LISTEN}, fail=("sudo -n ss -tnpi",))
        assert _cleanup().stale_holders(conn) == []

    def test_free_port_runs_one_command(self):
        conn = _remote({"sudo -n ss -tlnp": "State Recv-Q\n"})
        assert _cleanup().free_port(conn) == 0
        assert _commands(conn) == ["sudo -n ss -tlnp '( sport = :12345 )'"]


class TestKillRemoteProcess:
    def test_kill_is_deduplicated_sorted_and_bounded(self):
        conn = _remote({})
        _cleanup().kill_remote_process(conn, ["12", "5", "12"])
        conn.run.assert_called_once_with(
            "kill -9 5 12", warn=True, hide=True, in_stream=False,
            timeout=priestsh.REMOTE_COMMAND_TIMEOUT)

    def test_kill_failure_is_logged(self, caplog):
        conn = _remote({}, fail=("kill",))
        with caplog.at_level(logging.WARNING, logger="priestsh"):
            _cleanup().kill_remote_process(conn, ["5"])
        assert "kill 5 on the remote failed" in caplog.text


# ===================================================================
# 10. RemoteCleanup.free_port
# ===================================================================

class TestFreePort:
    @patch("priestsh.time.sleep")
    def test_kills_stale_session_then_stops(self, mock_sleep):
        cleanup = _cleanup()
        cleanup.stale_holders = MagicMock(side_effect=[["500"], []])
        cleanup.kill_remote_process = MagicMock()
        conn = MagicMock()
        assert cleanup.free_port(conn) == 1
        cleanup.kill_remote_process.assert_called_once_with(conn, ["500"])

    @patch("priestsh.time.sleep")
    def test_gives_up_when_a_kill_changes_nothing(self, mock_sleep, caplog):
        # e.g. another user's session: the kill fails, the same pid stays.
        cleanup = _cleanup()
        cleanup.stale_holders = MagicMock(return_value=["500"])
        cleanup.kill_remote_process = MagicMock()
        with caplog.at_level(logging.WARNING, logger="priestsh"):
            assert cleanup.free_port(MagicMock()) == 1
        cleanup.kill_remote_process.assert_called_once()
        assert "did not free port 12345" in caplog.text

    @patch("priestsh.time.sleep")
    def test_max_iterations_stops(self, mock_sleep):
        cleanup = _cleanup()
        cleanup.stale_holders = MagicMock(side_effect=[[str(i)] for i in range(1, 50)])
        cleanup.kill_remote_process = MagicMock()
        assert cleanup.free_port(MagicMock()) == RemoteCleanup.MAX_CLEANUP_ITERATIONS
        assert cleanup.kill_remote_process.call_count == RemoteCleanup.MAX_CLEANUP_ITERATIONS

    @patch("priestsh.time.sleep")
    def test_live_holder_is_never_killed(self, mock_sleep):
        # Two copies of the tunnel: the other copy's session is live, so this
        # copy must leave it alone (and be refused) instead of killing it.
        conn = _remote({"sudo -n ss -tlnp": SS_LISTEN.replace("500", "600"),
                        "sudo -n ss -tnpi": SS_ESTAB})
        assert _cleanup().free_port(conn) == 0
        assert not [c for c in _commands(conn) if c.startswith("kill")]

    @patch("priestsh.time.sleep")
    def test_non_ssh_holder_is_never_killed(self, mock_sleep):
        conn = _remote({"sudo -n ss -tlnp": 'LISTEN 0 128 127.0.0.1:12345 *:* users:(("nc",pid=800))\n'})
        assert _cleanup().free_port(conn) == 0
        assert not [c for c in _commands(conn) if c.startswith("kill")]

    @patch("priestsh.time.sleep")
    def test_stale_session_is_killed_end_to_end(self, mock_sleep):
        listen = iter([SS_LISTEN, "State Recv-Q\n"])   # held, then free
        conn = _remote({"sudo -n ss -tnpi": SS_ESTAB})
        base = conn.run.side_effect

        def run(cmd, **kwargs):
            if cmd.startswith("sudo -n ss -tlnp"):
                r = _mock_run_result(stdout=next(listen))
                r.failed = False
                return r
            return base(cmd, **kwargs)
        conn.run.side_effect = run
        assert _cleanup().free_port(conn) == 1
        assert "kill -9 500" in _commands(conn)


# ===================================================================
# 10b. One copy per tunnel per host
# ===================================================================

class TestInstanceLock:
    def test_second_copy_is_refused(self, tmp_path):
        first = priestsh.acquire_instance_lock("reverse", "relay", 8000, 8000, lock_dir=str(tmp_path))
        assert first is not None
        try:
            with pytest.raises(SystemExit, match=f"already running \\(pid {os.getpid()}"):
                priestsh.acquire_instance_lock("reverse", "relay", 8000, 8000, lock_dir=str(tmp_path))
        finally:
            first.close()

    def test_lock_is_released_with_its_holder(self, tmp_path):
        priestsh.acquire_instance_lock("reverse", "relay", 8000, 8000, lock_dir=str(tmp_path)).close()
        again = priestsh.acquire_instance_lock("reverse", "relay", 8000, 8000, lock_dir=str(tmp_path))
        assert again is not None
        again.close()

    def test_different_tunnels_do_not_conflict(self, tmp_path):
        a = priestsh.acquire_instance_lock("reverse", "relay", 8000, 8000, lock_dir=str(tmp_path))
        b = priestsh.acquire_instance_lock("reverse", "relay", 8001, 8001, lock_dir=str(tmp_path))
        assert a is not None and b is not None
        a.close()
        b.close()

    def test_other_hosts_on_a_shared_home_do_not_conflict(self, tmp_path):
        # An NFS home is shared by many hosts: the lock is per host.
        with patch("priestsh.socket.gethostname", return_value="node-a"):
            a = priestsh.acquire_instance_lock("reverse", "relay", 8000, 8000, lock_dir=str(tmp_path))
        with patch("priestsh.socket.gethostname", return_value="node-b"):
            b = _must_not_exit(
                lambda: priestsh.acquire_instance_lock("reverse", "relay", 8000, 8000,
                                                       lock_dir=str(tmp_path)),
                "a second host on a shared home")
        assert a is not None and b is not None
        a.close()
        b.close()

    def test_no_lock_support_runs_unguarded(self, tmp_path):
        with patch("priestsh.fcntl.flock", side_effect=OSError(37, "No locks available")):
            assert priestsh.acquire_instance_lock("reverse", "relay", 8000, 8000,
                                                 lock_dir=str(tmp_path)) is None

    def test_unusable_lock_dir_runs_unguarded(self, tmp_path):
        blocker = tmp_path / "not-a-dir"
        blocker.write_text("")
        assert priestsh.acquire_instance_lock("reverse", "relay", 8000, 8000,
                                             lock_dir=str(blocker)) is None


class TestMainTakesTheLock:
    def test_main_refuses_a_second_copy_before_connecting(self, tmp_path):
        argv = ["priestsh.py", "-H", "relay", "-l", "8000", "-r", "8000"]
        with patch("priestsh.LOCK_DIR", str(tmp_path)), \
             patch("priestsh.setup_logging"), \
             patch("priestsh.install_signal_handlers"), \
             patch.object(sys, "argv", argv), \
             patch.object(PersistentTunnel, "create_tunnel") as create:
            held = priestsh.acquire_instance_lock("reverse", "relay", 8000, 8000)
            try:
                with pytest.raises(SystemExit, match="already running"):
                    priestsh.main()
            finally:
                held.close()
            create.assert_not_called()
            priestsh.main()            # the lock is free again: it runs
            create.assert_called_once()


class TestForwardRefusedIsAStandby:
    """A live session elsewhere holds the remote port: the forward is refused
    and this copy retries as a standby -- a warning, not a traceback."""

    def test_refusal_logs_one_warning_line(self, caplog):
        tunnel = _make_tunnel()
        with patch.object(tunnel, "_run_one_ssh_session",
                          side_effect=[ForwardRefused("the remote refused to listen on port 1"),
                                       KeyboardInterrupt]), \
             patch("priestsh.time.sleep"), \
             caplog.at_level(logging.INFO, logger="priestsh"):
            with pytest.raises(KeyboardInterrupt):
                tunnel.create_tunnel()
        assert "refused to listen on port 1; retrying" in caplog.text
        assert not [r for r in caplog.records if r.levelno >= logging.ERROR]

    def test_other_ssh_errors_stay_errors(self, caplog):
        from paramiko.ssh_exception import SSHException
        tunnel = _make_tunnel()
        with patch.object(tunnel, "_run_one_ssh_session",
                          side_effect=[SSHException("Error reading SSH protocol banner"),
                                       KeyboardInterrupt]), \
             patch("priestsh.time.sleep"), \
             caplog.at_level(logging.INFO, logger="priestsh"):
            with pytest.raises(KeyboardInterrupt):
                tunnel.create_tunnel()
        assert [r for r in caplog.records if r.levelno >= logging.ERROR]


# ===================================================================
# 11. _handle_signal + install_signal_handlers
# ===================================================================

class TestHandleSignal:
    def test_raises_system_exit(self):
        with pytest.raises(SystemExit):
            _handle_signal(signal.SIGTERM, None)

    def test_install_signal_handlers_installs_both(self):
        """The tests above prove the handler works and is not installed by
        importing; nothing proved that main()'s call actually installs it. A
        missing signal.signal() line survives both -- the default action kills
        the process at once, so the Docker teardown tests would pass *faster*,
        without running the teardown they exist to bound."""
        before = {sig: signal.getsignal(sig) for sig in (signal.SIGTERM, signal.SIGHUP)}
        try:
            install_signal_handlers()
            for sig in (signal.SIGTERM, signal.SIGHUP):
                assert signal.getsignal(sig) is _handle_signal, (
                    f"{sig!r} is still {signal.getsignal(sig)!r}: main() would let "
                    f"the default action kill the process without unwinding")
        finally:
            for sig, handler in before.items():
                signal.signal(sig, handler)

    def test_not_installed_at_import_time(self):
        # B1: signal handlers must NOT be installed just by importing priestsh.
        for sig in (signal.SIGTERM, signal.SIGHUP):
            assert signal.getsignal(sig) is not _handle_signal, (
                f"_handle_signal must not be installed for {sig!r} at import time")


# ===================================================================
# 12. setup_logging
# ===================================================================

class TestSetupLogging:
    @patch("priestsh.os.makedirs")
    @patch("priestsh.logging.FileHandler")
    def test_creates_log_dir_and_handlers(self, mock_fh_cls, mock_makedirs):
        mock_fh = MagicMock()
        mock_fh_cls.return_value = mock_fh

        setup_logging()

        log_dir = os.path.expanduser("~/.local/log")
        mock_makedirs.assert_called_once_with(log_dir, exist_ok=True)

        root = logging.getLogger()
        handler_types = [type(h).__name__ for h in root.handlers]
        assert "StreamHandler" in handler_types

        root.handlers.clear()


# ===================================================================
# 13. BackoffPolicy
# ===================================================================

class TestBackoffPolicy:
    @patch("priestsh.time.sleep")
    def test_progression(self, mock_sleep):
        bp = BackoffPolicy(initial=1, maximum=60)
        assert bp.current == 1
        bp.sleep_and_advance()
        assert bp.current == 2
        bp.sleep_and_advance()
        assert bp.current == 4
        sleep_calls = [c[0][0] for c in mock_sleep.call_args_list]
        assert sleep_calls == [1, 2]

    @patch("priestsh.time.sleep")
    def test_caps_at_maximum(self, mock_sleep):
        bp = BackoffPolicy(initial=10, maximum=15)
        bp.sleep_and_advance()  # 10 -> 15 (capped)
        assert bp.current == 15
        bp.sleep_and_advance()  # 15 -> 15
        assert bp.current == 15

    @patch("priestsh.time.sleep")
    def test_reset(self, mock_sleep):
        bp = BackoffPolicy(initial=1, maximum=60)
        bp.sleep_and_advance()
        bp.sleep_and_advance()
        assert bp.current == 4
        bp.reset()
        assert bp.current == 1

    def test_reset_if_session_outlived(self):
        bp = BackoffPolicy(initial=1, maximum=60, gate_time=30)
        bp.current = 8
        assert bp.reset_if_session_outlived(100) is True   # >= gate -> reset
        assert bp.current == 1
        bp.current = 8
        assert bp.reset_if_session_outlived(5) is False     # < gate -> kept
        assert bp.current == 8


# ===================================================================
# 14. HealthMonitor
# ===================================================================

class TestHealthMonitor:
    def test_counter_advances_on_each_keepalive(self):
        m = HealthMonitor()
        assert m.counter == 0
        m.note_keepalive(True)
        m.note_keepalive(False)
        assert m.counter == 2

    def test_consecutive_failures(self):
        m = HealthMonitor()
        m.note_keepalive(False)
        m.note_keepalive(False)
        assert m.consecutive_failures == 2
        m.note_keepalive(True)
        assert m.consecutive_failures == 0
        m.note_keepalive(False)
        assert m.consecutive_failures == 1

    def test_should_check_tunnel_every_3rd(self):
        m = HealthMonitor()
        m.note_keepalive(True)
        assert not m.should_check_tunnel()
        m.note_keepalive(True)
        assert not m.should_check_tunnel()
        m.note_keepalive(True)
        assert m.should_check_tunnel()
        m.note_keepalive(True)
        assert not m.should_check_tunnel()

    def test_custom_tunnel_check_every(self):
        m = HealthMonitor(tunnel_check_every=2)
        m.note_keepalive(True)
        assert not m.should_check_tunnel()
        m.note_keepalive(True)
        assert m.should_check_tunnel()


# ===================================================================
# 15. SshConfigResolver (custom paths)
# ===================================================================

class TestSshConfigResolver:
    @patch("priestsh.os.path.exists", return_value=False)
    def test_custom_paths_are_expanded(self, _):
        r = SshConfigResolver(config_path="~/custom/cfg", config_d_path="~/custom/d")
        assert r.config_path == os.path.expanduser("~/custom/cfg")
        assert r.config_d_path == os.path.expanduser("~/custom/d")

    @patch("priestsh.os.path.exists", return_value=False)
    def test_lookup_with_no_files_returns_default(self, _):
        r = SshConfigResolver()
        result = r.lookup("unknownhost")
        assert result.get("hostname") == "unknownhost"


# ===================================================================
# 16. Version resolution (_git / _file_sha256 / _resolve_version) + --version
# ===================================================================

class TestGitHelper:
    def test_returns_stripped_stdout_on_success(self):
        with patch("priestsh.subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0, stdout="v0.1\n")
            assert priestsh._git(["describe"], "/repo") == "v0.1"

    def test_returns_none_on_nonzero_exit(self):
        with patch("priestsh.subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=128, stdout="")
            assert priestsh._git(["describe"], "/repo") is None

    def test_returns_none_when_git_missing(self):
        with patch("priestsh.subprocess.run", side_effect=FileNotFoundError):
            assert priestsh._git(["describe"], "/repo") is None

    def test_returns_none_on_timeout(self):
        with patch("priestsh.subprocess.run",
                   side_effect=priestsh.subprocess.TimeoutExpired("git", 5)):
            assert priestsh._git(["describe"], "/repo") is None

    def test_anchors_lookup_with_dash_C(self):
        with patch("priestsh.subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0, stdout="x")
            priestsh._git(["describe", "--tags"], "/some/dir")
            argv = mock_run.call_args[0][0]
            assert argv[:3] == ["git", "-C", "/some/dir"]


class TestFileSha256:
    def test_hashes_file_contents(self):
        import hashlib as _h
        with patch("builtins.open", mock_open(read_data=b"hello")):
            expected = _h.sha256(b"hello").hexdigest()[:12]
            assert priestsh._file_sha256("/x") == expected

    def test_missing_file_returns_unknown(self):
        with patch("builtins.open", side_effect=OSError("nope")):
            assert priestsh._file_sha256("/x") == "unknown"


class TestResolveVersion:
    """Precedence: tag/describe -> commit hash -> checksum; file-level dirty."""

    def _sha(self):
        return patch("priestsh._file_sha256", return_value="cb724366774d")

    def test_clean_on_tag(self):
        # describe -> "v0.1", file-level status -> "" (clean)
        with patch("priestsh._git", side_effect=["v0.1", ""]), self._sha():
            assert priestsh._resolve_version() == "v0.1"

    def test_clean_past_tag(self):
        with patch("priestsh._git",
                   side_effect=["v0.1-368-g70438e1", ""]), self._sha():
            assert priestsh._resolve_version() == "v0.1-368-g70438e1"

    def test_dirty_file_appends_sha(self):
        # describe ok, status reports THIS file modified -> dirty + checksum
        with patch("priestsh._git",
                   side_effect=["v0.1-368-g70438e1", " M priestsh.py"]), self._sha():
            assert priestsh._resolve_version() == (
                "v0.1-368-g70438e1-dirty (sha256:cb724366774d)")

    def test_no_git_falls_back_to_checksum(self):
        # describe -> None (no git / not a repo): checksum only, no status probe
        with patch("priestsh._git", return_value=None) as mock_git, self._sha():
            assert priestsh._resolve_version() == "sha256:cb724366774d"
            mock_git.assert_called_once()


class TestVersionFlag:
    def test_version_flag_prints_and_exits(self, capsys):
        with patch("priestsh._resolve_version", return_value="v9.9"):
            with patch("sys.argv", ["prog", "--version"]):
                with pytest.raises(SystemExit) as exc:
                    parse_cli_args()
        assert exc.value.code == 0
        assert "priestsh v9.9" in capsys.readouterr().out

    def test_short_flag_works_without_required_args(self, capsys):
        # -V must short-circuit before the required -H/-l/-r are enforced.
        with patch("priestsh._resolve_version", return_value="v9.9"):
            with patch("sys.argv", ["prog", "-V"]):
                with pytest.raises(SystemExit) as exc:
                    parse_cli_args()
        assert exc.value.code == 0
        assert "priestsh v9.9" in capsys.readouterr().out


class TestPackaging:
    """pyproject.toml is the installer. It must install both commands, and only the module; and its
    dependencies must be requirements.txt's -- the Docker image installs from requirements.txt and
    pip from pyproject.toml, so two lists that drift apart would test one set and ship the other.

    Skipped where pyproject.toml is not beside priestsh.py: the mutation runner copies only the
    module, the tests and conftest.py into its scratch trees."""

    @staticmethod
    def _read(name):
        path = pathlib.Path(priestsh.__file__).with_name(name)
        if not path.exists():
            pytest.skip(f"no {name} beside priestsh.py")
        return path

    def _pyproject(self):
        tomllib = pytest.importorskip("tomllib")       # 3.11+; one interpreter is enough here
        with open(self._read("pyproject.toml"), "rb") as f:
            return tomllib.load(f)

    def test_both_commands_run_main(self):
        scripts = self._pyproject()["project"]["scripts"]
        assert scripts == {"priestsh": "priestsh:main", "autossh-ng": "priestsh:main"}, (
            f"the installed commands are {scripts}")
        for target in scripts.values():
            module, attr = target.split(":")
            assert callable(getattr(sys.modules[module], attr, None)), (
                f"{target} names nothing callable: the command would fail on start")

    def test_dependencies_are_requirements_txt(self):
        lines = self._read("requirements.txt").read_text().splitlines()
        wanted = sorted(line.strip() for line in lines
                        if line.strip() and not line.lstrip().startswith("#"))
        shipped = sorted(self._pyproject()["project"]["dependencies"])
        assert shipped == wanted, (
            f"pyproject.toml installs {shipped}, requirements.txt (the image) installs {wanted}")

    def test_only_the_module_is_installed(self):
        modules = self._pyproject()["tool"]["setuptools"]["py-modules"]
        assert modules == ["priestsh"], f"the install would also ship {modules}"


# ===================================================================
# 17. SshConfigResolver.resolve_proxy (ProxyJump / ProxyCommand)
# ===================================================================

class TestAbandonedForwardExitsTheProcess:
    """A forward a test never exits is finalised by the interpreter's shutdown
    GC. Daemon threads are frozen by then, so an unguarded join in the teardown
    never returns: the process never exits, and a hang looks like a slow machine
    rather than a failure. Nothing needs freeing at that point -- the OS does."""

    _SCRIPT = """
import sys
sys.path.insert(0, {tree!r})
from unittest.mock import MagicMock
import priestsh

conn = MagicMock()
conn.transport.is_active.return_value = True
cm = priestsh.local_forward(conn, {port}, 8000)
cm.__enter__()
# Deliberately never exited: the generator is abandoned.
print("forward open", flush=True)
"""

    def _run_abandoned(self, tmp_path):
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()
        script = self._SCRIPT.format(tree=str(tmp_path), port=port)
        return subprocess.run([sys.executable, "-c", script], capture_output=True,
                              text=True, timeout=30)

    _REVERSE_SCRIPT = """
import sys, threading
sys.path.insert(0, {tree!r})
from unittest.mock import MagicMock
import priestsh

conn = MagicMock()
conn.transport.is_active.return_value = True
# What paramiko does when the peer is gone: the request is sent, and the wait
# runs until the transport goes inactive -- which a frozen thread never does.
conn.transport.cancel_port_forward.side_effect = lambda **k: threading.Event().wait()
cm = priestsh.reverse_forward(conn, 8000, {port}, local_host="127.0.0.1")
cm.__enter__()
print("reverse forward open", flush=True)
"""

    def test_a_reverse_forward_left_open_does_not_stop_the_process_either(
            self, tmp_path):
        # Same hang, other direction: the reverse teardown cancels the forward,
        # and that cancel waits for a reply. No *other* test can catch this
        # guard's removal, because their transports are mocks that return at once
        # -- this one fakes the block, which is why it exists.
        (tmp_path / "priestsh.py").write_text(
            pathlib.Path(priestsh.__file__).read_text())
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()
        try:
            result = subprocess.run(
                [sys.executable, "-c", self._REVERSE_SCRIPT.format(
                    tree=str(tmp_path), port=port)],
                capture_output=True, text=True, timeout=30)
        except subprocess.TimeoutExpired:
            pytest.fail("the process never exited: the reverse teardown is waiting "
                        "for a reply from a transport the shutdown has frozen")
        assert result.returncode == 0, (
            f"the process did not exit cleanly (rc {result.returncode}):\n"
            f"{result.stdout[-500:]}{result.stderr[-1500:]}")
        assert result.stderr == "", f"the teardown failed at shutdown:\n{result.stderr}"

    def test_the_process_exits_even_though_the_forward_was_never_torn_down(
            self, tmp_path):
        # priestsh.py has to sit next to the test's import path.
        (tmp_path / "priestsh.py").write_text(
            pathlib.Path(priestsh.__file__).read_text())
        try:
            result = self._run_abandoned(tmp_path)
        except subprocess.TimeoutExpired:
            pytest.fail("the process never exited: the abandoned forward's teardown "
                        "is waiting on a thread the shutdown has frozen")
        assert result.returncode == 0, (
            f"the process did not exit cleanly (rc {result.returncode}):\n"
            f"{result.stdout[-500:]}{result.stderr[-1500:]}")
        assert "forward open" in result.stdout, result.stdout
        # The exit code says the process exited, not that the teardown finished:
        # an "Exception ignored while closing generator" during finalisation does
        # not change it. A teardown that dies part-way -- leaving the relays
        # running and the bursts unreported -- has to show up here.
        assert result.stderr == "", f"the teardown failed at shutdown:\n{result.stderr}"


class TestRateLimitedWarnings:
    """The limiter behind every per-connection warning. R3-6 added the flush
    because a burst then a teardown lost the count: the limiter leaves with the
    forward, and the next loud warning is about something else, or never comes.
    These pin the flush itself; the two forwards' tests above pin that their
    teardowns actually call it."""

    def test_a_burst_is_one_warning_and_a_flush(self, caplog):
        limiter = priestsh.RateLimitedWarnings(60.0)
        with caplog.at_level(logging.WARNING, logger="priestsh"):
            limiter.warn("first")
            for _ in range(4):
                limiter.warn("suppressed")
            limiter.flush("forwarded connections")
        warnings = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
        assert warnings[0] == "first", warnings
        # "4 more", not a total: the loud line already counted one of them.
        assert any("4 more forwarded connections were dropped" in w for w in warnings[1:]), warnings

    def test_a_flush_reports_each_count_once(self, caplog):
        # The count leaves with the flush. A second call must say nothing --
        # reporting it again reads as a second, longer burst.
        limiter = priestsh.RateLimitedWarnings(60.0)
        with caplog.at_level(logging.WARNING, logger="priestsh"):
            limiter.warn("first")
            limiter.warn("suppressed")
            limiter.flush("things")
            limiter.flush("things")
            limiter.flush("things")
        dropped = [r.getMessage() for r in caplog.records if "were dropped" in r.getMessage()]
        assert len(dropped) == 1, dropped

    def test_a_quiet_run_flushes_nothing(self, caplog):
        # A teardown after a healthy hour must not report a burst.
        limiter = priestsh.RateLimitedWarnings(60.0)
        with caplog.at_level(logging.WARNING, logger="priestsh"):
            limiter.warn("first")
            limiter.flush("things")
        assert not [r for r in caplog.records if "were dropped" in r.getMessage()], caplog.text

    def test_a_second_burst_is_not_reported_with_the_first_span(self, caplog):
        # The loud warning has to clear the span, or the next flush reports a
        # range that starts at the *previous* burst: "between 09:00:03 and
        # 12:00:40" for a burst that ran 12:00:05-12:00:40. That is exactly the
        # misattribution the span was added to stop.
        # 0.5 s, so the third warning is loud again after the sleep; at 60 s it
        # would just be swallowed and there would be no reset to test.
        limiter = priestsh.RateLimitedWarnings(0.5)
        with caplog.at_level(logging.WARNING, logger="priestsh"):
            limiter.warn("first")
            limiter.warn("suppressed")          # burst one, at T1
            time.sleep(1.2)
            limiter.warn("loud again")          # a new window; must clear the span
            limiter.warn("suppressed")          # one event: no span to show
            limiter.flush("things")
        dropped = [r.getMessage() for r in caplog.records if "were dropped" in r.getMessage()]
        assert len(dropped) == 1, dropped
        # A span left over from burst one would read "between T1 and now" -- 1.2 s
        # apart, a range that belongs to a burst which ended before the last
        # warning. One event has no span; that absence is what the reset buys.
        assert " between " not in dropped[0], dropped[0]

    def test_the_span_anchors_the_burst_in_wall_clock_time(self, caplog):
        # "in the last 60s" is a lie whenever the teardown comes later than the
        # burst -- a clean exit at 17:00 would report a 09:00 burst as if it had
        # just happened. A span nobody can tie to the exit is the honest line.
        limiter = priestsh.RateLimitedWarnings(60.0)
        with caplog.at_level(logging.WARNING, logger="priestsh"):
            limiter.warn("first")
            limiter.warn("suppressed")
            time.sleep(1.1)
            limiter.warn("suppressed")
            limiter.flush("things")
        dropped = [r.getMessage() for r in caplog.records if "were dropped" in r.getMessage()]
        assert len(dropped) == 1, dropped
        assert " between " in dropped[0], dropped[0]
        # The date is part of it: this tool's sessions live for days, and a burst
        # on Monday flushed at Friday's teardown must not read as a Friday burst.
        assert re.search(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d", dropped[0]), dropped[0]

    def test_an_immediate_burst_needs_no_span(self, caplog):
        limiter = priestsh.RateLimitedWarnings(60.0)
        with caplog.at_level(logging.WARNING, logger="priestsh"):
            limiter.warn("first")
            limiter.warn("suppressed")
            limiter.flush("things")
        dropped = [r.getMessage() for r in caplog.records if "were dropped" in r.getMessage()]
        assert len(dropped) == 1 and " between " not in dropped[0], dropped


class TestResolveProxy:
    @patch("priestsh.SshConfigResolver.resolve",
           return_value=("bastion.example", "bob", ["/k"]))
    @patch("priestsh.SshConfigResolver.lookup",
           return_value={"proxyjump": "bastion"})
    def test_proxyjump_returns_gateway_connection(self, mock_lookup, mock_resolve):
        gw = SshConfigResolver().resolve_proxy("target")
        assert isinstance(gw, priestsh.Connection)
        assert gw.host == "bastion.example"

    @patch("priestsh.SshConfigResolver.resolve",
           return_value=("bastion.example", "bob", None))
    @patch("priestsh.SshConfigResolver.lookup",
           return_value={"proxyjump": "bastion"})
    def test_proxyjump_without_identityfile(self, mock_lookup, mock_resolve):
        # Real fabric Connection: a jump host with no IdentityFile used to
        # raise TypeError here.
        gw = SshConfigResolver().resolve_proxy("target")
        assert isinstance(gw, priestsh.Connection)
        assert gw.connect_kwargs["timeout"] == priestsh.CONNECT_TIMEOUT

    @patch("priestsh.SshConfigResolver.lookup",
           return_value={"proxycommand": "ssh -W %h:%p bastion"})
    def test_proxycommand_returns_command_string(self, mock_lookup):
        assert SshConfigResolver().resolve_proxy("t") == "ssh -W %h:%p bastion"

    @patch("priestsh.SshConfigResolver.lookup", return_value={"hostname": "x"})
    def test_no_proxy_returns_none(self, mock_lookup):
        assert SshConfigResolver().resolve_proxy("t") is None

    @patch("priestsh.SshConfigResolver.lookup", return_value={"proxyjump": "none"})
    def test_proxyjump_none_returns_none(self, mock_lookup):
        assert SshConfigResolver().resolve_proxy("t") is None


# ===================================================================
# 18. Probe timeout is configurable
# ===================================================================

class TestProbeTimeout:
    def test_make_strategy_passes_probe_timeout(self):
        assert make_strategy("reverse", 22, 12345, probe_timeout=7).probe_timeout == 7
        assert make_strategy("forward", 8080, 80, probe_timeout=7).probe_timeout == 7

    def test_reverse_check_uses_probe_timeout(self):
        s = ReverseTunnelStrategy(22, 12345, probe_timeout=9)
        conn = MagicMock()
        conn.transport.is_active.return_value = True
        conn.transport.open_channel.return_value = MagicMock()
        s.check_health(conn)
        assert conn.transport.open_channel.call_args.kwargs["timeout"] == 9


# ===================================================================
# 7i. What the second review round asked for
# ===================================================================

class TestForwardProbeIsEndToEnd:
    """The forward's health check used to be a connect to 127.0.0.1, which
    proves the listener exists and nothing else. A remote that stopped answering
    -- a NAT timeout, a wedged sshd, a link that went silent -- leaves the
    listener up and the TCP connection looking fine, while every new client pins
    a worker thread and an fd waiting for a channel open that never completes."""

    class _Transport:
        def __init__(self, answer=True, hang=False):
            self.answer = answer
            self.hang = hang
            self.active = True
            self.closed = False
            self.requests = []
            self.gate = threading.Event()

        def global_request(self, kind, data=None, wait=True):
            self.requests.append((kind, wait))
            if self.hang:
                # A remote whose TCP is up but which never replies. It polls
                # ``active`` while it waits, as paramiko's does, so the only
                # thing that can end this wait is the watchdog closing us --
                # bounded at 3 s so a missing guard costs seconds, not the suite.
                for _ in range(30):
                    if self.gate.wait(0.1):
                        raise SSHException("Socket is closed")
                    if not self.is_active():
                        return None
                raise SSHException("Socket is closed")
            return None if not self.answer else MagicMock()

        def is_active(self):
            return self.active and not self.closed

        def close(self):
            self.closed = True
            self.active = False

    def test_a_remote_that_never_answers_is_not_reported_as_slow(self, caplog):
        # paramiko's global_request(wait=True) *returns None* when the transport
        # goes away; it does not raise. Without the is_active() term the log says
        # "did not finish within 3s" and then, on the next line, "took 3.0s".
        port = self._listening_port()

        class Silent(self._Transport):
            def global_request(self, kind, data=None, wait=True):
                # What paramiko does when the peer stops answering: return None
                # once the transport is gone, after the bound expires.
                for _ in range(10):
                    if not self.is_active():
                        return None
                    time.sleep(0.05)
                self.close()
                return None

        conn = MagicMock()
        conn.transport = Silent()
        strategy = ForwardTunnelStrategy(local_port=port, remote_port=80,
                                         probe_timeout=0.2)
        with patch("priestsh.REPLY_TIMEOUT", 0.5), \
                caplog.at_level(logging.INFO, logger="priestsh"):
            assert strategy.check_health(conn) is False
        assert "took" not in caplog.text, caplog.text

    def test_an_answer_within_the_probe_timeout_is_not_reported(self, caplog):
        # The negative partner: a healthy link must not print the line at all.
        # Reporting every answer would be one INFO line per check forever -- at
        # the defaults, 2,880 a day -- and it would make the integration test's
        # "a slow answer was seen" true of an inert link.
        port = self._listening_port()
        conn = MagicMock()
        conn.transport = self._Transport()
        strategy = ForwardTunnelStrategy(local_port=port, remote_port=80,
                                         probe_timeout=30)
        with caplog.at_level(logging.INFO, logger="priestsh"):
            assert strategy.check_health(conn) is True
        assert "took" not in caplog.text, caplog.text

    def test_a_slow_answer_is_reported_at_info(self, caplog):
        # The bound decides whether a busy link looks dead. An answer that took
        # longer than --probe-timeout is the only warning an operator gets that
        # the link is nearing it, and it is how the integration test proves a
        # green run was a throttled one.
        port = self._listening_port()

        class SlowAnswer(self._Transport):
            """A remote that replies -- late. That is the busy link."""
            def global_request(self, kind, data=None, wait=True):
                time.sleep(0.3)
                return super().global_request(kind, data, wait)

        conn = MagicMock()
        conn.transport = SlowAnswer()
        strategy = ForwardTunnelStrategy(local_port=port, remote_port=80,
                                         probe_timeout=0.05)
        with caplog.at_level(logging.INFO, logger="priestsh"):
            assert strategy.check_health(conn) is True
        assert "took 0." in caplog.text and "--probe-timeout is" in caplog.text, caplog.text

    @staticmethod
    def _listening_port():
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        sock.listen(1)
        port = sock.getsockname()[1]
        TestForwardProbeIsEndToEnd._sockets.append(sock)
        return port

    _sockets = []

    def test_the_check_asks_the_remote_to_answer(self):
        port = self._listening_port()
        transport = self._Transport()
        conn = MagicMock()
        conn.transport = transport
        strategy = ForwardTunnelStrategy(local_port=port, remote_port=80)
        assert strategy.check_health(conn) is True
        assert transport.requests == [("keepalive@openssh.com", True)], transport.requests

    def test_a_remote_that_does_not_answer_fails_the_check_and_is_closed(self):
        # The watchdog is the point: without it the check would sit in
        # global_request for as long as the remote stays silent.
        port = self._listening_port()
        transport = self._Transport(hang=True)
        conn = MagicMock()
        conn.transport = transport
        strategy = ForwardTunnelStrategy(local_port=port, remote_port=80,
                                         probe_timeout=0.2)
        # The bound is REPLY_TIMEOUT on purpose (a busy link answers late), so
        # the test shortens that rather than pretending the probe is quick.
        with patch("priestsh.REPLY_TIMEOUT", 0.3):
            t0 = time.monotonic()
            assert strategy.check_health(conn) is False
            took = time.monotonic() - t0
        assert transport.closed, "a silent remote was left connected"
        assert took < 2, f"the check took {took:.1f}s: no watchdog"
        transport.gate.set()

    def test_a_slow_answer_is_still_an_answer(self):
        # The bound a busy link has to fit under: the request queues behind the
        # forward's own data, so a 2 s bound cut every upload on an uplink below
        # about 7 Mbit/s. What the check waits for is REPLY_TIMEOUT, like every
        # other wait on the remote's reply in this file.
        port = self._listening_port()
        transport = self._Transport()
        conn = MagicMock()
        conn.transport = transport

        def slow_answer(*args, **kwargs):
            time.sleep(0.4)                   # longer than probe_timeout
            return None                       # sshd answers REQUEST_FAILURE

        transport.global_request = slow_answer
        strategy = ForwardTunnelStrategy(local_port=port, remote_port=80,
                                         probe_timeout=0.1)
        assert strategy.check_health(conn) is True
        assert not transport.closed, "a slow answer closed a working transport"

    def test_a_dead_listener_fails_before_asking(self):
        # No listener: nothing to probe, and no request to waste.
        strategy = ForwardTunnelStrategy(local_port=_refusing_port(), remote_port=80)
        conn = MagicMock()
        conn.transport = self._Transport()
        assert strategy.check_health(conn) is False
        assert conn.transport.requests == []

    def teardown_method(self):
        for sock in self._sockets:
            sock.close()
        self._sockets.clear()


class TestRound2Gaps:
    """Guards whose absence CPython hides: a socket closed by refcounting looks
    exactly like one closed on purpose, until something holds a reference or
    watches for the warning."""

    @staticmethod
    def _open(port, **kwargs):
        conn = MagicMock()
        conn.transport = _FakeTransport(**kwargs)
        cm = priestsh.local_forward(conn, port, 8000)
        cm.__enter__()
        return conn.transport, cm

    def test_an_open_failing_after_the_teardown_is_not_a_warning(self, caplog):
        # A held open that *succeeds* after the teardown never reaches the
        # warning at all; this one fails, as a refused target does.
        gate = threading.Event()
        port = _refusing_port()
        transport = _FakeTransport(refuse=True, slow_first=True)
        transport.gate = gate
        conn = MagicMock()
        conn.transport = transport
        cm = priestsh.local_forward(conn, port, 8000)
        cm.__enter__()
        client = socket.create_connection(("127.0.0.1", port), timeout=5)
        client.settimeout(5)
        assert _wait_for(lambda: transport.calls)
        cm.__exit__(None, None, None)
        with caplog.at_level(logging.DEBUG, logger="priestsh"):
            gate.set()
            assert _closed_within(client, "the forwarded connection") == b""
            assert _wait_for(lambda: "while the transport" in caplog.text), caplog.text
        assert "cannot reach the remote" not in caplog.text, caplog.text
        client.close()

    def test_a_gone_transport_is_not_a_warning_either(self, caplog):
        # Layer 2 in progress: the connection failed because the transport is
        # gone, not because the target refused it.
        port = _refusing_port()
        transport, cm = self._open(port, refuse=True)
        transport.closed = True
        with caplog.at_level(logging.WARNING, logger="priestsh"):
            for _ in range(2):
                client = socket.create_connection(("127.0.0.1", port), timeout=5)
                client.settimeout(5)
                assert _closed_within(client, "the forwarded connection") == b""
                client.close()
            time.sleep(0.2)
        cm.__exit__(None, None, None)
        assert "cannot reach the remote" not in caplog.text, caplog.text

    def test_the_shutdown_round_closes_the_channel_of_a_stuck_relay(self):
        # A relay asleep in Channel.sendall (the remote stopped granting window)
        # is woken only by closing the channel: shutting the local socket does
        # not reach a paramiko wait.
        woken = threading.Event()

        class WindowStuckRelay:
            def __init__(self):
                self.finished = threading.Event()
                self.sock = socket.socket()      # unconnected: shutdown() raises
                self.channel = MagicMock()
                self.channel.close.side_effect = woken.set
                self.thread = threading.Thread(target=woken.wait, daemon=True)

            def start(self):
                self.thread.start()

            def join(self, timeout=None):
                self.thread.join(timeout)

            def is_alive(self):
                return self.thread.is_alive()

        relay = WindowStuckRelay()
        relay.start()
        # In a thread, for the same reason as its sibling: under a mutant that
        # unbounds the join this test would block forever rather than fail.
        done = threading.Event()
        threading.Thread(target=lambda: (priestsh._stop_relays([relay]), done.set()),
                         daemon=True).start()
        try:
            assert done.wait(2 * priestsh.RELAY_STOP_TIMEOUT + 2), (
                "the teardown never returned: an unbounded join held it")
            assert not relay.is_alive(), "the channel of a stuck relay was never closed"
        finally:
            relay.sock.close()

    def test_out_of_fds_backs_off_and_warns_once(self, caplog):
        class AlwaysEmfile(_FlakyListener):
            def accept(self):
                self.failures += 1
                raise OSError(errno.EMFILE, os.strerror(errno.EMFILE))

        port = _refusing_port()
        conn = MagicMock()
        conn.transport = _FakeTransport()
        module = _FlakySocketModule(AlwaysEmfile)
        with caplog.at_level(logging.WARNING, logger="priestsh"), \
                patch("priestsh.socket", module):
            cm = priestsh.local_forward(conn, port, 8000)
            cm.__enter__()
            client = socket.create_connection(("127.0.0.1", port), timeout=5)
            try:
                time.sleep(2.5)
                tries = module.made[0].failures
                assert tries <= 4, f"{tries} accept() calls in 2.5 s: no back-off"
            finally:
                cm.__exit__(None, None, None)
                client.close()
        warnings = [r.getMessage() for r in caplog.records
                    if "file descriptors" in r.getMessage()]
        assert len(warnings) == 1, warnings

    def test_an_unexpected_accept_error_ends_the_loop_with_one_warning(self, caplog):
        class Broken(_FlakyListener):
            def accept(self):
                self.failures += 1
                raise OSError(errno.EINVAL, os.strerror(errno.EINVAL))

        port = _refusing_port()
        conn = MagicMock()
        conn.transport = _FakeTransport()
        module = _FlakySocketModule(Broken)
        with caplog.at_level(logging.WARNING, logger="priestsh"), \
                patch("priestsh.socket", module):
            cm = priestsh.local_forward(conn, port, 8000)
            cm.__enter__()
            client = socket.create_connection(("127.0.0.1", port), timeout=5)
            try:
                time.sleep(0.5)
                assert module.made[0].failures == 1, f"{module.made[0].failures} retries"
            finally:
                cm.__exit__(None, None, None)
                client.close()
        assert caplog.text.count("cannot accept forwarded connections") == 1

    def test_the_teardown_closes_the_listener_itself(self):
        # Hold a reference, so CPython's refcounting cannot close it for us.
        port = _refusing_port()
        conn = MagicMock()
        conn.transport = _FakeTransport()
        module = _FlakySocketModule(_FlakyListener)
        with patch("priestsh.socket", module):
            cm = priestsh.local_forward(conn, port, 8000)
            cm.__enter__()
            listener = module.made[0]
            assert listener.fileno() != -1
            cm.__exit__(None, None, None)
        assert listener.fileno() == -1, "the listener was left for the GC to close"

    def test_a_late_client_is_closed_not_left_to_the_gc(self):
        import gc
        import warnings as warnings_module
        server = _EchoServer()
        gate = threading.Event()
        port = _refusing_port()
        transport = _FakeTransport(target=("127.0.0.1", server.port), slow_first=True)
        transport.gate = gate
        conn = MagicMock()
        conn.transport = transport
        cm = priestsh.local_forward(conn, port, 8000)
        cm.__enter__()
        stuck = socket.create_connection(("127.0.0.1", port), timeout=5)
        stuck.settimeout(5)
        assert _wait_for(lambda: transport.calls)
        cm.__exit__(None, None, None)
        with warnings_module.catch_warnings(record=True) as caught:
            warnings_module.simplefilter("always", ResourceWarning)
            gate.set()
            assert _closed_within(stuck, "the late client socket") == b""
            time.sleep(0.5)
            gc.collect()
        leaked = [str(w.message) for w in caught
                  if issubclass(w.category, ResourceWarning)
                  and f"laddr=('127.0.0.1', {port})" in str(w.message)]
        assert not leaked, leaked
        stuck.close()
        server.close()

    def test_reverse_a_gone_transport_is_not_a_warning_either(self, caplog):
        # The counterpart of the forward's test of the same name: layer 2 in
        # progress. The connection failed because the transport is gone, not
        # because the target refused it, so a warning would name the wrong end.
        conn = MagicMock()
        conn.transport.is_active.return_value = False
        cm = real_reverse_forward(conn, 8000, _refusing_port(), local_host="127.0.0.1")
        cm.__enter__()
        handler = conn.transport.request_port_forward.call_args.kwargs["handler"]
        channel, client = socket.socketpair()
        with caplog.at_level(logging.WARNING, logger="priestsh"):
            handler(channel, ("127.0.0.1", 40000), ("127.0.0.1", 8000))
            client.settimeout(3)
            assert _closed_within(client, "the forwarded connection") == b""
            client.close()
        cm.__exit__(None, None, None)
        assert "cannot reach the local service" not in caplog.text, caplog.text

    def test_reverse_a_connect_failing_after_the_teardown_is_not_a_warning(self, caplog):
        conn = MagicMock()
        cm = real_reverse_forward(conn, 8000, _refusing_port(), local_host="127.0.0.1")
        cm.__enter__()
        handler = conn.transport.request_port_forward.call_args.kwargs["handler"]
        cm.__exit__(None, None, None)
        channel, client = socket.socketpair()
        with caplog.at_level(logging.DEBUG, logger="priestsh"):
            handler(channel, ("127.0.0.1", 40000), ("127.0.0.1", 8000))
            client.settimeout(3)
            assert _closed_within(client, "the forwarded connection") == b""
        assert "cannot reach the local service" not in caplog.text, caplog.text
        client.close()

    def test_a_teardown_is_not_queued_behind_a_close_that_waits(self):
        # Channel.close sends EOF and CLOSE, and on a stalled link that can wait
        # for window. It runs outside the forward's lock, so a recreate is not
        # queued behind a connection that is already on its way out.
        port = _refusing_port()
        closing = threading.Event()
        release = threading.Event()
        channel = MagicMock(name="stalled-channel")
        channel.close.side_effect = lambda: (closing.set(), release.wait(5))
        conn = MagicMock()
        conn.transport = _FakeTransport(channel=channel)

        with patch.object(priestsh.Tunnel, "start",
                          side_effect=RuntimeError("cannot start new thread")):
            cm = priestsh.local_forward(conn, port, 8000)
            cm.__enter__()
            client = socket.create_connection(("127.0.0.1", port), timeout=5)
            client.settimeout(5)
            assert closing.wait(5), "the channel was never closed"
            done = threading.Event()
            teardown = threading.Thread(
                target=lambda: (cm.__exit__(None, None, None), done.set()), daemon=True)
            teardown.start()
            try:
                assert done.wait(2), ("the teardown waited for a close that was "
                                      "still waiting: it runs under the lock")
            finally:
                # Release the stalled close and let the teardown finish before
                # anything else touches the generator: a second __exit__ on a
                # contextmanager that is still running raises ValueError, and
                # that would bury the assertion above it.
                release.set()
                client.close()
                teardown.join(5)


class TestReviewRound3Gaps:
    """Round-3 review: guards on the forward's keep-alive probe, the descriptor
    back-off and the rate-limited warnings that no test held. A mutant of each
    guard survived the suite before these."""

    class _Transport(TestForwardProbeIsEndToEnd._Transport):
        """The probe's fake, with a reply that takes ``delay`` seconds (polling
        ``active`` while it waits, as paramiko does) or a remote that closes the
        connection while the request is out."""

        def __init__(self, delay=0.0, dies=False, **kwargs):
            super().__init__(**kwargs)
            self.delay = delay
            self.dies = dies

        def global_request(self, kind, data=None, wait=True):
            self.requests.append((kind, wait))
            if self.dies:
                self.active = False
                return None
            deadline = time.monotonic() + self.delay
            while time.monotonic() < deadline:
                if not self.is_active():
                    return None
                time.sleep(0.02)
            return None if not self.answer else MagicMock()

    def setup_method(self):
        self._listener = socket.socket()
        self._listener.bind(("127.0.0.1", 0))
        self._listener.listen(8)

    def teardown_method(self):
        self._listener.close()

    def _check(self, transport, **kwargs):
        conn = MagicMock()
        conn.transport = transport
        strategy = ForwardTunnelStrategy(local_port=self._listener.getsockname()[1],
                                         remote_port=80, **kwargs)
        return strategy.check_health(conn)

    def test_the_reply_sshd_actually_sends_passes_the_check(self):
        # OpenSSH's sshd answers keepalive@openssh.com with REQUEST_FAILURE, which
        # paramiko hands back as None. The round trip is the point, not the answer.
        transport = self._Transport(answer=False)
        assert self._check(transport) is True
        assert not transport.closed

    def test_a_transport_that_dies_during_the_probe_fails_the_check(self):
        # Closed by the remote, not by the watchdog: guard.fired stays False, and
        # only the is_active() check stands between this and a True.
        transport = self._Transport(dies=True)
        assert self._check(transport) is False

    def test_a_slow_answer_is_an_answer(self):
        # Slow but working: on a loaded uplink the request queues behind the
        # forward's own data (measured: 3.4 s behind one upload at 4 Mbit/s). A
        # fired watchdog closes the transport -- a reconnect that also cuts that
        # upload -- so its bound is the "the link is dead" one, not the probe's.
        transport = self._Transport(delay=0.6)
        with patch("priestsh.REPLY_TIMEOUT", 2):
            assert self._check(transport, probe_timeout=0.2) is True
        assert not transport.closed, "a slow but working link was disconnected"

    def test_the_next_warning_says_how_many_were_swallowed(self, caplog):
        limiter = priestsh.RateLimitedWarnings(0.3)
        with caplog.at_level(logging.WARNING, logger="priestsh"):
            for _ in range(3):
                limiter.warn("cannot handle a forwarded connection: x")
            time.sleep(0.35)
            limiter.warn("cannot handle a forwarded connection: x")
        lines = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
        assert len(lines) == 2, lines
        assert "2 more failures since the last warning" in lines[1], lines

    def test_relays_the_os_will_not_start_warn_once(self, caplog):
        server = _EchoServer()
        port = _refusing_port()
        conn = MagicMock()
        conn.transport = _FakeTransport(target=("127.0.0.1", server.port))
        with patch.object(priestsh.Tunnel, "start",
                          side_effect=RuntimeError("cannot start new thread")), \
                caplog.at_level(logging.WARNING, logger="priestsh"):
            cm = priestsh.local_forward(conn, port, 8000)
            cm.__enter__()
            try:
                for _ in range(3):
                    client = socket.create_connection(("127.0.0.1", port), timeout=5)
                    client.settimeout(5)
                    assert _closed_within(client, "the forwarded connection") == b""
                    client.close()
            finally:
                cm.__exit__(None, None, None)
        server.close()
        assert caplog.text.count("cannot serve a forwarded connection") == 1, caplog.text

    def test_workers_the_os_will_not_start_warn_once(self, caplog):
        port = _refusing_port()
        conn = MagicMock()
        conn.transport = _FakeTransport(refuse=True)
        cm = priestsh.local_forward(conn, port, 8000)
        cm.__enter__()
        try:
            with patch.object(priestsh.threading, "Thread",
                              side_effect=RuntimeError("cannot start new thread")), \
                    caplog.at_level(logging.WARNING, logger="priestsh"):
                for _ in range(3):
                    client = socket.create_connection(("127.0.0.1", port), timeout=5)
                    client.settimeout(5)
                    assert _closed_within(client, "the forwarded connection") == b""
                    client.close()
        finally:
            cm.__exit__(None, None, None)
        assert caplog.text.count("cannot handle a forwarded connection") == 1, caplog.text

    def test_reverse_connect_threads_the_os_will_not_start_warn_once(self, caplog):
        conn = MagicMock()
        cm = real_reverse_forward(conn, 8000, _refusing_port(), local_host="127.0.0.1")
        cm.__enter__()
        handler = conn.transport.request_port_forward.call_args.kwargs["handler"]
        pairs = [socket.socketpair() for _ in range(3)]
        try:
            with patch.object(priestsh.threading, "Thread",
                              side_effect=RuntimeError("cannot start new thread")), \
                    caplog.at_level(logging.WARNING, logger="priestsh"):
                for channel, _ in pairs:
                    handler(channel, ("127.0.0.1", 40000), ("127.0.0.1", 8000))
        finally:
            cm.__exit__(None, None, None)
            for left, right in pairs:
                left.close()
                right.close()
        assert caplog.text.count("cannot handle a forwarded connection") == 1, caplog.text

    def test_reverse_relays_the_os_will_not_start_warn_once(self, caplog):
        server = _EchoServer()
        conn = MagicMock()
        cm = real_reverse_forward(conn, 8000, server.port, local_host="127.0.0.1")
        cm.__enter__()
        handler = conn.transport.request_port_forward.call_args.kwargs["handler"]
        pairs = [socket.socketpair() for _ in range(3)]
        try:
            with patch.object(priestsh.Tunnel, "start",
                              side_effect=RuntimeError("cannot start new thread")), \
                    caplog.at_level(logging.WARNING, logger="priestsh"):
                for channel, far in pairs:
                    handler(channel, ("127.0.0.1", 40000), ("127.0.0.1", 8000))
                    far.settimeout(5)
                    assert _closed_within(far, "the far end of the relay") == b""      # connect() closed that channel
        finally:
            cm.__exit__(None, None, None)
            server.close()
            for left, right in pairs:
                left.close()
                right.close()
        assert caplog.text.count("cannot handle a forwarded connection") == 1, caplog.text

    def test_an_accepted_socket_is_blocking_even_if_accept_passed_on_o_nonblock(self):
        # BSD and macOS pass the listener's O_NONBLOCK on to accept()'s socket,
        # CPython leaves it there for a listener with timeout 0, and a relay's
        # blocking sendall would then fail on the first client that reads slowly.
        class _BsdListener(socket.socket):
            accepted = []

            def accept(self):
                client, addr = super().accept()
                os.set_blocking(client.fileno(), False)
                type(self).accepted.append(client)
                return client, addr

        server = _EchoServer()
        port = _refusing_port()
        conn = MagicMock()
        conn.transport = _FakeTransport(target=("127.0.0.1", server.port))
        with patch("priestsh.socket", _FlakySocketModule(_BsdListener)):
            cm = priestsh.local_forward(conn, port, 8000)
            cm.__enter__()
            try:
                client = socket.create_connection(("127.0.0.1", port), timeout=5)
                client.settimeout(5)
                client.sendall(b"ping")
                assert client.recv(10) == b"ping"
                assert _BsdListener.accepted, "nothing was accepted"
                assert os.get_blocking(_BsdListener.accepted[0].fileno()), \
                    "the accepted socket kept O_NONBLOCK: a relay's sendall can fail"
                client.close()
            finally:
                cm.__exit__(None, None, None)
        server.close()

    def test_the_fd_back_off_waits_on_a_descriptor_above_1023(self):
        # The accept loop moved to poll() because select() raises for fds >= 1024;
        # the EMFILE back-off waits on the same wake socket, so it must too.
        # select() read the ValueError as "the teardown is here" and ended the
        # accept loop without a word.
        import fcntl
        import resource
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        if hard != resource.RLIM_INFINITY and hard < 1200:
            pytest.skip(f"the hard fd limit ({hard}) is below 1200")
        resource.setrlimit(resource.RLIMIT_NOFILE, (max(soft, 1200), hard))
        wake_r, wake_w = socket.socketpair()
        high = None
        try:
            high = socket.socket(fileno=fcntl.fcntl(wake_r.fileno(), fcntl.F_DUPFD, 1100))
            t0 = time.monotonic()
            assert priestsh._wait_for_wake(high, 0.3) is False, (
                "no wake byte came, yet the back-off reported a teardown")
            assert time.monotonic() - t0 >= 0.25
            wake_w.sendall(b"\0")
            assert priestsh._wait_for_wake(high, 0.3) is True
        finally:
            for sock in (high, wake_r, wake_w):
                if sock is not None:
                    sock.close()
            resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))

    def test_a_wake_up_with_nothing_to_accept_does_not_end_the_accept_loop(self):
        # poll() can report the listener readable with nothing left to accept (the
        # client gave up in between): accept() raises BlockingIOError (EAGAIN).
        # Kills g10, which the "is the listener in the events" check hides on an
        # idle forward.
        TestAcceptLoopResilience()._served(_refusing_port(), errors=1, code=errno.EAGAIN)

    def test_an_idle_forward_does_not_call_accept(self):
        # accept() only when poll() said the listener is readable (kills h11, which
        # the BlockingIOError branch otherwise hides).
        class _CountingListener(socket.socket):
            calls = 0

            def accept(self):
                type(self).calls += 1
                return super().accept()

        conn = MagicMock()
        conn.transport = _FakeTransport(refuse=True)
        with patch("priestsh.socket", _FlakySocketModule(_CountingListener)), \
                patch("priestsh.ACCEPT_POLL", 0.1):
            cm = priestsh.local_forward(conn, _refusing_port(), 8000)
            cm.__enter__()
            try:
                time.sleep(0.5)
            finally:
                cm.__exit__(None, None, None)
        assert _CountingListener.calls == 0, f"accept() called {_CountingListener.calls}x while idle"

    def test_the_listener_is_non_blocking(self):
        # accept() must never sleep: the teardown joins the accept thread. poll()
        # now keeps accept() off an idle listener, so only a spurious wake-up
        # reaches a blocking accept -- which hides f7 from every other test.
        module = _FlakySocketModule(socket.socket)
        conn = MagicMock()
        conn.transport = _FakeTransport(refuse=True)
        with patch("priestsh.socket", module):
            cm = priestsh.local_forward(conn, _refusing_port(), 8000)
            cm.__enter__()
            try:
                listener = module.made[0]
                assert listener.gettimeout() == 0.0, "the listener blocks: accept() can sleep"
            finally:
                cm.__exit__(None, None, None)
