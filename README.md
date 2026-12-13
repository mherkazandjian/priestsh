# priestsh

A Python script that creates and maintains a persistent SSH tunnel —
**reverse by default, or forward with `-m forward`**. It survives network
drops, SSH disconnects, and transient failures through automatic reconnection
with exponential backoff.

## How it works

1. Parses CLI arguments and reads `~/.ssh/config` (including `~/.ssh/config.d/*`).
2. Takes a per-tunnel lock in `~/.local/state/priestsh/`, so a second copy of the
   same tunnel on the same host is refused (it exits naming the first's pid).
3. Opens an SSH connection via [Fabric](https://www.fabfile.org/).
4. Reverse mode, on that connection and before asking for the forward: frees
   the remote port of a *stale* ssh session — typically this tool's own previous
   session after a silent network drop, which the remote otherwise keeps for
   ~2 hours. Stale means its SSH connection has received nothing for 3
   keep-alive intervals (30 s by default) or is closing. A live session holding
   the port (e.g. another copy of this tool, on another host), an sshd with no
   client connection (a daemon) and any process that is not an ssh session are
   left alone: the forward is then refused and this copy retries with backoff,
   as a standby. Done on every (re)connect.
5. Establishes the port-forward. Reverse: traffic arriving at `<remote_port>`
   on the remote host is forwarded to `<local_port>` on the local machine.
   Forward: traffic arriving at `<local_port>` here is forwarded to
   `<remote_port>` on the remote host. In both directions a connection whose
   other end is down (a restarting local service, a stopped remote target)
   is closed on its own — the tunnel itself stays up.
6. Sends a periodic transport-level keep-alive (an `SSH_MSG_IGNORE` — no remote
   command, so it never opens a PAM session on the remote) to keep the link
   warm and surface a dead connection.
7. Every 3rd keep-alive cycle, verifies the tunnel end-to-end without running a
   remote command: reverse mode opens a `direct-tcpip` channel to the remote
   reverse port (PAM-silent); forward mode connects to the local listener.
8. If N consecutive keep-alive pings fail, the SSH connection is torn down and
   re-established.
9. If the reverse-tunnel check fails, only the tunnel is recycled (SSH stays up).
   Every wait on the remote's reply — each cleanup command, the forward request,
   tearing a forward down — is bounded (10 s; 20 s for a command). If no reply
   comes, the link is treated as dead and the SSH connection is re-established,
   so a silent drop is recovered in about a minute, and a stop signal is obeyed
   within ~10 s.
10. Any unexpected exception triggers a full reconnect with exponential backoff
    (1 s → 2 s → 4 s … capped at 60 s).

## Prerequisites

- Python 3.9+ on Linux/Unix (current paramiko requires 3.9; **3.12** is the
  tested baseline)
- `pip install -r requirements.txt`
- Reverse mode's stale-session cleanup needs passwordless `sudo` for `ss` on the
  remote (it runs `sudo -n`, which never prompts). Without it the cleanup is
  skipped with a warning, and a reconnect after a silent drop waits until the
  remote drops the dead session itself. The kill runs as the remote user, so it
  can only end that user's own sessions.
- A session that sends nothing for 3 of this copy's keep-alive intervals looks
  stale to the cleanup and is killed. Run copies of one tunnel with the same
  `-i` (it must be at least 1). A plain `ssh -R` holding the same port is at
  risk when idle if its `ServerAliveInterval` is unset or longer than 3 × `-i`
  (e.g. 60 s against the default `-i 10`).

## Installation

```bash
pipx install git+https://github.com/mherkazandjian/priestsh
# or into a virtualenv of your own
python3 -m pip install git+https://github.com/mherkazandjian/priestsh
```

This installs two commands that run the same program: `priestsh`, and `autossh-ng` for anyone
coming from `autossh.py` (see [Upgrading from `autossh.py`](#upgrading-from-autosshpy)). An
installed copy is outside its git repository, so `--version` reports the file's checksum
(`sha256:…`) instead of a git description.

Without installing, run the file from a clone: `python priestsh.py …`, after
`pip install -r requirements.txt`. For development, `make install` installs the runtime and the
test dependencies; it does not put a command on your `PATH`.

## Usage

Installed, the examples below are `priestsh …` or `autossh-ng …` instead of `python priestsh.py …`.

```bash
# minimal (reverse)
python priestsh.py -H my.server.org -l 22 -r 12345

# all options (reverse)
python priestsh.py -H my.server.org -u alice -l 22 -r 12345 -i 5 -c 3 -g 30

# forward tunnel (ssh -L)
python priestsh.py -m forward -H my.server.org -l 8080 -r 80

# print version and exit
python priestsh.py --version
```

| Flag | Long form | Default | Description |
|------|-----------|---------|-------------|
| `-H` | `--remote-host` | *(required)* | Remote server hostname or IP |
| `-u` | `--remote-user` | SSH config | Remote SSH username |
| `-m` | `--mode` | `reverse` | Tunnel direction: `reverse` (`-R`) or `forward` (`-L`) |
| `-l` | `--local-port` | *(required)* | Local port (reverse: forward target; forward: listener) |
| `-r` | `--remote-port` | *(required)* | Remote port (reverse: listener; forward: forward target) |
| `-i` | `--keep-alive-interval` | `10` | Seconds between keep-alive pings |
| `-c` | `--keep-alive-count` | `3` | Consecutive failures before reconnect |
| `-g` | `--gate-time` | `30` | Min seconds a session must stay up before the backoff resets (anti fast-flap) |
| `-V` | `--version` | | Print version (git describe / `sha256`) and exit |

Logs are written to `~/.local/log/priestsh.log` (DEBUG) and stderr (INFO).

### Upgrading from `autossh.py`

The tool was renamed, and with it the paths it writes to:

| | before | now |
|---|---|---|
| script | `autossh.py` | `priestsh.py` |
| lock dir | `~/.local/state/autossh/` | `~/.local/state/priestsh/` |
| log file | `~/.local/log/autossh.log` | `~/.local/log/priestsh.log` |
| command, installed | | `priestsh`, or `autossh-ng` |

`autossh-ng` is only a second name for the same program: it takes the same lock and writes the same
log as `priestsh`, never the old `autossh` paths.

Stop and disable the old unit before starting the new one: the lock is named per
tunnel, so two copies of the *same* tunnel exclude each other only while they run
the same code. In reverse mode a mismatched pair is harmless (the second waits as
a standby), but in forward mode the second copy cannot bind the port and retries
on its backoff. The old lock dir and log can be deleted once nothing writes them;
anything tailing `autossh.log` must be pointed at the new file.

## Running tests

### Unit tests

```bash
make test
```

Runs `test_priestsh.py` with pytest. No SSH connection required — all network
calls are mocked.

### Integration tests (Docker)

The integration suite spins up three containers:

| Container | Role |
|-----------|------|
| `sshd` | OpenSSH server (Alpine) — generates a fresh keypair on first start |
| `toxiproxy` | Network fault injector (Shopify toxiproxy) |
| `priestsh` | Runs `test_integration.py` against the other two |

```bash
# build images and run the full integration suite
make docker-test

# build only (no run)
make docker-build

# tear down containers and volumes
make docker-clean
```

The priestsh container connects through toxiproxy so that the tests can
inject latency, connection resets, and bandwidth limits to verify reconnection
behaviour.

## Project structure

```
priestsh.py             # main script
pyproject.toml          # installer: the priestsh and autossh-ng commands
conftest.py             # shared test fixture (forwards are torn down either way)
requirements.txt        # runtime dependencies
requirements-dev.txt    # test dependencies
test_priestsh.py        # unit tests (mocked)
test_integration.py     # integration tests (Docker only)
Dockerfile.priestsh     # image that runs the integration tests
Dockerfile.sshd         # OpenSSH server image
docker-compose.yml      # wires up sshd + toxiproxy + priestsh
Makefile                # install / test / docker-test targets
```

## License

MIT — see [LICENSE](LICENSE).
