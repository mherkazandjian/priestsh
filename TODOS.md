# TODOs

Open work on priestsh, most important first.

## 1. Forward mode: native `local_forward` (done)

`ForwardTunnelStrategy.open` returns the module's own `local_forward` instead of fabric's
`Connection.forward_local`. What fabric's `TunnelManager` (fabric 3.2, `fabric/tunnels.py`) did instead,
each with the measurement that showed it:

- It opened each forwarded connection's `direct-tcpip` channel inline in the accept loop, with no error
  handling, so a refused remote target ended the manager thread -- and invoke's thread wrapper keeps the
  dead thread's frame, and with it the listening socket. A client was accepted and then hung forever
  (integration test). Every client now gets a worker thread, and a failed open closes just that client,
  with one warning per `UNREACHABLE_WARN_EVERY`: what `ssh -L` does with a dead target.
- That inline open ran with paramiko's default channel timeout (`Transport.channel_timeout`, 1 h), so one
  stalled peer blocked every new connection behind it. The open now happens in a worker thread per client,
  and it is deliberately left without a client-facing deadline: `ssh -L` waits for the open too, and a
  bound drops a connection a busy link would have served — while paramiko sends no CLOSE for an abandoned
  open, so the abandoned channel stays open on the remote for the life of the session.
- Teardown stopped its relays one at a time and joined each, an idle one noticing within its 1 s `select`
  timeout: with 32 idle connections SIGTERM took ~10 s, overrunning `REPLY_TIMEOUT`, so the watchdog
  closed the transport and a layer-1 recreate became a layer-2 reconnect. All relays are stopped first and
  then joined: ~1 s. A join is bounded (`RELAY_STOP_TIMEOUT`) and the sockets of any relay still up are
  shut: fabric's `Tunnel` relays with a blocking `sendall`, and a client that stopped reading leaves the
  relay asleep there, where neither the stop flag nor the transport watchdog reaches it.
- Every finished relay stayed in the list holding its channel, sockets and buffers (~10 KB measured), and
  the health check opens one every few seconds: tens of MB a day. Finished relays are dropped as new ones
  arrive.
- The preflight bind that fails fast on a taken port did not set `SO_REUSEADDR`, so it also failed against
  a TIME-WAIT socket left by the forward's own teardown — turning a layer-1 recreate into a full reconnect
  for the ~60 s the kernel keeps the socket.
- `listen(1)` (a burst overflows the backlog) and a 10 ms busy-poll accept loop are now a real backlog and
  a `poll` with a timeout -- `poll`, not `select`, because `select` raises for any descriptor at or above
  1024, which is where an operator who raised the fd limit ends up.
- Writing it turned up a bug of its own: the accept loop called `accept()` whatever `select` had reported,
  so on a timed-out select -- an idle forward -- it slept forever and the teardown's join never returned.
  The listener is non-blocking now; the integration test found it, the unit test pins it.

A review of the branch (13 findings, each with a repro) then found four more things in this code and in
`reverse_forward`: the unbounded relay join above, the relay list above, the preflight bind above, and the
client-facing open deadline. All four are fixed here; the review's other findings are the accept loop's
errno handling, relays the OS refuses to start, and warnings logged for connections the teardown itself
closed. A second review of the fixes (11 findings) found that the forward's health check was a local
connect and so blind to a remote that had stopped answering -- every new client then pins a worker thread
and an fd on a channel open that never completes. The check now ends with the request OpenSSH's
`ServerAliveInterval` sends, under the same watchdog as everything else that waits on the remote.

Once both modes are native, fabric is used only for `Connection` and `Tunnel`. Consider plain paramiko:
fabric's `@opens` silently logs in again on a closed transport, which is why `require_connection` exists.

## 2. Before publishing

- **Recreate the history.** Done: `.git` was rebuilt at the code directory, so the unsanitized import
  is gone and `main` holds a single clean commit.
- Re-run a sanitization pass over the tree and every commit message: host names, user names, home
  paths, IP addresses, e-mail addresses. (Clean as of the rebuild; re-check after each change.)
- Commit author e-mail: **open**. Every commit is the configured address. GitHub's noreply
  address hides it, but changing it rewrites the whole history — `main`'s commit included — and
  needs a force-push, so it has to happen before the repo goes public rather than after.
- **`LICENSE`: MIT**, added. Public without one means "all rights reserved"; changing it is one
  commit as long as nothing has been published under it.
- The repo root *is* the code directory now, so `README.md` is at the root GitHub renders.
- The agent guide (`CLAUDE.md`, `AGENTS.md`) lives outside the repo and **stays out**: it is a
  working record for whoever edits this code, not documentation for whoever uses it. It is a
  symlink to `CLAUDE.md` beside the code directory, so every agent reads the same file.

## 3. Rename to priestsh (done)

Everything said priestsh now: `priestsh.py`, `test_priestsh.py`, the logger, `priestsh.log`, the lock
dir `~/.local/state/priestsh`, the compose service, `Dockerfile.priestsh`, `priestsh.service.example`,
the README and `--version`'s output. The references to the C tool `autossh` and its `AUTOSSH_GATETIME`
are kept: they name another program.

Behaviour that moved with the names: the lock dir and the log file. An old copy of the tool
(`autossh.py`) and a new one on the same host no longer share a lock or a log, so they can run side by
side; the stale-only cleanup still keeps them from fighting over the remote port.

## 4. Packaging

- `pyproject.toml`: **done**. `pip`/`pipx install` installs the module alone and two commands,
  `priestsh` and `autossh-ng` (the old name), both `priestsh:main`. Its dependencies are
  `requirements.txt`'s, and `TestPackaging` fails if the two drift apart. The package version
  comes from git through setuptools-scm, so there is no second, hand-written version.
- The layout is already right for a single-module distribution: `priestsh.py` sits at the repo root,
  which is what the guide's "keep it one file" asks for.
- `--version` derives from git (tag/describe/commit, else the file's sha256). Add tags once there
  is a release.
- **Open: `--version` of an installed copy inside an unrelated repository.** `_resolve_version` runs
  `git describe` in the directory of `__file__`. An installed copy lives in a virtualenv, and when
  that lies inside some other repository (a dotfiles repository in `$HOME`, with the virtualenv
  ignored) it reports that repository's commit as a clean version. Fix: take the version from git
  only when the repository tracks `priestsh.py` (`git ls-files -- <file>` non-empty), else the
  checksum.

## 5. CI

- Unit tests on every supported Python (3.9 and up). Only running the suite under the floor
  interpreter proves the floor; a parse check (`ast.parse`) catches syntax only.
- The Docker integration suite (needs `cap_add: SYS_PTRACE` on the sshd service; about 5 minutes).
- A mutation-test harness: copy the tree per mutant, run pytest with `PYTHONDONTWRITEBYTECODE=1
  -p no:cacheprovider`. Every guard added so far was proven this way, and the harness learned
  most of its rules the hard way:
  - **A timeout is not a kill, and neither is an exception.** The mutant's own `TypeError` or an
    `AttributeError` fails a test just as loudly as an assertion, and five "kills" across four
    rounds were really that — one of them hid a guard with no test for two rounds. The report is
    read, not the exit status: `AssertionError`, `Failed` and a rewritten `assert …` (which carries
    no exception name) are kills; anything else is a suspect that fails the run.
  - **The baseline must be clean *and* produce a readable report.** A passing baseline reads
    nothing, so it cannot catch a report path that never resolves.
  - **Record which tests kill which mutants, and diff every run.** Weakening a test that shares
    its mutants with others changes no verdict and is invisible until the mutant survives; a
    recorded-killer check catches it on the next run. The record and the runner live outside the
    repo (`~/.local/state/claude-handoff/priestsh/`), so a renamed test here is not noticed there
    until the next run — moving them in is the open part of this item.
  - `--quick` runs each mutant's recorded killers by node id, which is the fast check; the full
    matrix (90 mutants × the suite, 6 workers) is about 10 minutes.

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
- **The reverse probe fails the same way on a busy link, and that one is on `main`.** Its
  `direct-tcpip` open is bounded by `probe_timeout` (2 s), and the open queues behind the tunnel's own
  data: measured at 512 KiB/s, three checks in a row returned False in 2.17-2.19 s each, each leaving a
  `Success for unrequested channel! [??]` orphan, and each followed by a layer-1 recreate whose teardown
  cuts every relay -- including the transfer that caused the delay. Same fix family as the forward's:
  a `REPLY_TIMEOUT`-sized bound, or the counting model below.
- A reverse probe that times out also leaks a channel on the remote: paramiko sends no CLOSE for an
  abandoned open and hands back no handle when it times out, so there is nothing to close when the
  confirmation arrives late. It is bounded -- three failed checks escalate to a reconnect, which ends the
  session and every orphan with it -- but it is not rare: with a bulk transfer running, every check
  leaks one (see the bullet above). Fixing it means tracking pending probes ourselves.
- The forward's health check opens a channel on the remote too -- one per check, because the local
  connect is served like any client and the remote then connects to the target. When the target is an
  sshd, every check leaves a pre-auth "connection closed" line in that sshd's log. Fabric did the same,
  so it is not new, but this project otherwise guards the auth log.
- The forward probe's bound is a threshold, not a cure. At `REPLY_TIMEOUT` (10 s) a link survives until
  its keep-alive round trip exceeds that -- about 128 KiB/s of busy uplink. OpenSSH's model does not
  have the threshold: `ServerAliveCountMax` counts keep-alives sent "without receiving any messages
  back", so a busy link never trips it. paramiko exposes no "last packet received"; the closest
  equivalent is one outstanding request in a helper thread, declared dead only after
  `STALE_AFTER_KEEPALIVES * keep_alive_interval` -- the horizon the remote-side cleanup already uses to
  call our session stale.
- Relays above fd 1023: fabric's `Tunnel` waits with `select`, which raises `ValueError` for a descriptor
  at or above 1024, so a process that raises its fd limit and then passes that many can have forwarded
  connections reset under it. The accept loop moved to `poll` for this reason; the relay is fabric's, and
  replacing it is part of the plain-paramiko idea above.
- The instance lock is a `flock`. Where the filesystem has no lock support (`ENOLCK`, some NFS
  homes) the tool runs unguarded with a warning; a pid-file fallback is possible.
