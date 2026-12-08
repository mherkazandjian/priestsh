# TODOs

Open work on priestsh, most important first.

## 1. Forward mode: replace fabric's `forward_local` (next)

Reverse mode already runs its own forward (`reverse_forward`, built on paramiko's public API plus
fabric's `Tunnel` relay). Forward mode still uses fabric's `Connection.forward_local`, whose
`TunnelManager` (fabric 3.2, `fabric/tunnels.py`) has these problems:

- **Sequential teardown (known, observed).** On exit it sets each relay's stop flag and joins it,
  one at a time; an idle relay notices within its 1 s `select` timeout. With ~10+ idle forwarded
  connections the teardown exceeds `REPLY_TIMEOUT` (10 s) on a healthy link, `GuardedForward`'s
  watchdog closes the transport, and a layer-1 tunnel recreate becomes a layer-2 full reconnect
  (logged as "the tunnel teardown did not finish within 10s").
- **A refused remote target ends the forward (read from the code; verify with a test).** The
  accept loop calls `transport.open_channel("direct-tcpip", ...)` inline, with no error handling.
  A `ChannelException` (target down) ends the `TunnelManager` thread. invoke's thread wrapper keeps
  the exception, and with it the frame that owns the listening socket, so the port most likely
  stays bound with nobody accepting. Expected effect: local clients hang; the forward health check
  (a local connect) can still pass while the listen backlog has room, so detection is late; the
  forward's exit then re-raises the stored exception (layer 3, with backoff). This is the
  forward-mode twin of the reverse-mode bug that `reverse_forward` fixed.
- **One slow channel open blocks every new connection.** The open runs in the accept loop with
  paramiko's default channel timeout (`Transport.channel_timeout`, 1 hour).
- **Small things:** `listen(1)` (a burst of connections overflows the backlog) and a 10 ms
  busy-poll accept loop (non-blocking `accept` plus `sleep(0.01)`).

Plan sketch, mirroring `reverse_forward`:

1. A module-level `local_forward(conn, local_port, remote_port, remote_host="localhost",
   local_host="localhost")` context manager, returned by `ForwardTunnelStrategy.open`.
2. Its own listening socket (`SO_REUSEADDR`, a real backlog) and an accept thread that waits in
   `select` with a timeout instead of busy-polling.
3. Per accepted client, a worker thread opens the `direct-tcpip` channel with an explicit timeout
   (a new constant, like `LOCAL_CONNECT_TIMEOUT`), then starts a fabric `Tunnel`. On failure it
   closes just that client and warns at most once per `UNREACHABLE_WARN_EVERY` ("cannot reach
   <host>:<port> on the remote ...; the tunnel stays up").
4. A channel that finishes opening after teardown started is closed, not relayed.
5. Teardown: stop accepting, close the listener, set every relay's stop flag, then join them all
   (about 1 s in total, not 1 s each).
6. Use `conn.transport` directly, never a fabric `@opens` method, so it never logs in again by
   itself. `GuardedForward` already checks the transport first and bounds set-up and teardown.

Tests (show each new one failing on the current code first):

- Unit, mirroring `TestReverseForward`: a refused remote open closes only that client and leaves
  the transport alone; the warning is rate-limited; a slow open doesn't block other clients;
  relaying works end to end; 8+ idle relays tear down in under ~2.5 s; a late open after teardown
  is closed; the strategy uses `local_forward`, not `conn.forward_local`.
- A mutant per guard (the reverse-mode work used 7 for `reverse_forward`, all caught).
- Integration: forward mode with ~12 idle connections recreates without a reconnect (one
  "connecting to host" in the log, no "did not finish"); forward mode with the remote target down
  keeps the SSH session up.
- Docs: drop the "Known issue" paragraph in `CLAUDE.md`; update the README's "How it works".

Once both modes are native, fabric is used only for `Connection` and `Tunnel`. Consider plain
paramiko: fabric's `@opens` silently logs in again on a closed transport, which is why
`require_connection` exists.

## 2. Before publishing

- **Recreate the history.** Done: `.git` was rebuilt at the code directory, so the unsanitized import
  is gone and `main` holds a single clean commit.
- Re-run a sanitization pass over the tree and every commit message: host names, user names, home
  paths, IP addresses, e-mail addresses. (Clean as of the rebuild; re-check after each change.)
- Commit author e-mail: the configured address, or GitHub's noreply address.
- `LICENSE` (none yet): public without one means "all rights reserved".
- The repo root *is* the code directory now, so `README.md` is at the root GitHub renders.
- The agent guide (`CLAUDE.md`, `AGENTS.md`) lives outside the repo, so it is not published; `.gitignore`
  no longer needs to re-include it. Decide whether it should move in.

## 3. Rename to priestsh (done)

Everything said priestsh now: `priestsh.py`, `test_priestsh.py`, the logger, `priestsh.log`, the lock
dir `~/.local/state/priestsh`, the compose service, `Dockerfile.priestsh`, `priestsh.service.example`,
the README and `--version`'s output. The references to the C tool `autossh` and its `AUTOSSH_GATETIME`
are kept: they name another program.

Behaviour that moved with the names: the lock dir and the log file. An old copy of the tool
(`autossh.py`) and a new one on the same host no longer share a lock or a log, so they can run side by
side; the stale-only cleanup still keeps them from fighting over the remote port.

## 4. Packaging

- `pyproject.toml` with a console entry point; dependencies `fabric`, `paramiko`, `invoke` with
  lower bounds set to versions actually tested.
- The layout is already right for a single-module distribution: `priestsh.py` sits at the repo root,
  which is what the guide's "keep it one file" asks for.
- `--version` derives from git (tag/describe/commit, else the file's sha256). Add tags once there
  is a release.

## 5. CI

- Unit tests on every supported Python (3.9 and up). Only running the suite under the floor
  interpreter proves the floor; a parse check (`ast.parse`) catches syntax only.
- The Docker integration suite (needs `cap_add: SYS_PTRACE` on the sshd service; about 5 minutes).
- A mutation-test harness: copy the tree per mutant, run pytest with `PYTHONDONTWRITEBYTECODE=1
  -p no:cacheprovider`, count a timeout as killed. Every guard added so far was proven this way.

## 6. Known limits and ideas

- The stale-session cleanup needs passwordless `sudo -n ss` on the remote. Without it the cleanup
  is skipped, and a reconnect after a silent drop waits for the remote's own dead-peer detection
  (~2 h with OpenSSH defaults). Document `ClientAliveInterval`/`ClientAliveCountMax` on the remote
  as the complement.
- A holder that sends nothing for 3 of this copy's keep-alive intervals looks stale and is killed
  (e.g. a plain `ssh -R` without `ServerAliveInterval`). Consider a flag for the multiplier
  (`STALE_AFTER_KEEPALIVES`).
- `ss` is Linux-only: on another remote OS the cleanup finds nothing. Detect that and log once.
- OpenSSH renamed its per-session process (`sshd` to `sshd-session` in 9.8). Keep
  `RemoteCleanup.SSHD_NAMES` current.
- The instance lock is a `flock`. Where the filesystem has no lock support (`ENOLCK`, some NFS
  homes) the tool runs unguarded with a warning; a pid-file fallback is possible.
