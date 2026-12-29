# ProcessAftercare

**Did those explicitly nominated helper processes survive the session you closed?**

Agent and MCP process accumulation can be difficult to demonstrate without
collecting sensitive process lists. ProcessAftercare records the *observed
lifetimes* of user-selected, same-user PIDs on Apple silicon macOS and checks
the same identities after a session closes. No automatic process discovery,
command-line arguments, environment inspection, agent configuration or
transcript scanning, network requests, signals, termination or cleanup.

This is narrow evidence for diagnostics and bug reports, not an orphan
detector, process manager, session-aware scanner, resource cleaner or
assertion that a surviving process is unused. See
[research and related tools](docs/RESEARCH.md).

## Requirements and installation

Python 3.10+ on Apple silicon macOS (arm64), unprivileged current user.
The native XNU combined BSD/unique-ID metadata flavor is validated for
its expected layout and exact returned byte count. It is not a promised
permanent public SDK interface; unknown or unavailable native metadata
fails closed. Only macOS 27.3.1 arm64 was verified locally initially.
The package has no runtime dependencies.

From a trusted checkout:

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --no-deps .
processaftercare --version
```

Source installation may fetch the setuptools build dependency. A
reviewed built wheel may instead be installed with
`python -m pip install --no-index --no-deps /path/to/wheel.whl`.
No package-registry publication is assumed. Without installation, run
`python3 processaftercare.py` from the checkout.

Try the complete synthetic demonstration; it starts exactly one harmless
self-expiring child, observes its explicitly known PID and waits for natural
exit. It never inspects the machine's other processes:

```sh
python3 examples/demo.py
```

## Workflow

1. Independently select the exact helper PIDs you have authorization to
   observe, e.g. from Activity Monitor or an existing consented diagnostic.
   A PID nomination is a candidate, not proof of previous ownership,
   session membership or MCP identity. ProcessAftercare does not find them
   for you. Do not select system/other-user processes or run as root.
2. Create a private local workspace outside Git, using its **physical**
   absolute path (no symlinks); keep the receipt private. Example:

   ```sh
   umask 077
   DIR="$(mktemp -d)"
   DIR="$(cd "$DIR" && pwd -P)"
   ```

   These next PIDs are placeholders: replace them with your specific
   nominated live process IDs.

   ```sh
   processaftercare capture --pid 12345 --pid 12346 \
     --receipt "$DIR/aftercare.receipt.json"
   ```

   Capture fails closed if any nominated lifetime is unavailable,
   changing, not a same-user live instance or unsupported.
3. Close the desired agent/session by its normal documented means. This
   tool does not close, signal, restart or kill anything.
4. Verify from the same account, on the same boot:

   ```sh
   processaftercare verify --receipt "$DIR/aftercare.receipt.json"
   ```

   Review the redacted JSON summary before sharing. Keep the private receipt
   and nominated PID list local. If you rerun verify, the original receipt
   remains unchanged.

## What the evidence means

Each explicit PID is sampled using the kernel's combined process-unique ID,
start seconds/microseconds, PID, and same-account identity, bracketed around
optional resident-memory metadata. The boot session UUID distinguishes
observations across reboots. The checker never infers ownership from a
process name or PPID alone. If the same PID is reused, only a newly observed,
stable same-user lifetime with a different kernel unique ID is classified as
reused; ambiguous metadata/permissions are unknown. An exec can change
the executable while the process lifetime continues.

| Outcome | Interpretation |
|---|---|
| `same-live` | Same nominated process lifetime was observed as running, sleeping or stopped. |
| `same-exiting` / `same-zombie` | Same visible instance was reported exiting or zombie; not evidence of active use or resident memory. |
| `pid-reused` | A different stable same-user kernel unique ID was observed at the old PID, within the same boot. |
| `not-live-observed` | Both native live-process queries returned the explicit ESRCH result. **Not** proof the parent reaped a zombie, or of exit status. |
| `unknown` | Access, native identity or observation consistency was insufficient. |

The local native API can return ESRCH even for an unreaped synthetic zombie;
this was reproduced. Never equate `not-live-observed` with a verified
reap or a system-wide absence. No process table scan or signal-zero test is
used to disambiguate. A surviving process may be intentionally reused,
serving another session, or performing unrelated work. A changed parent
or observed PPID 1 is evidence of parent metadata only, not proof of
orphanhood or safety to terminate.

RSS is optional **resident bytes** at a moment in the sample, not unique
physical memory or memory pressure, energy, CPU utilization or an inferred
leak. Shared pages can be counted in multiple processes. Missing RSS is null.
The report does not sum RSS or assign it to an application.

Each PID is an individually observed interval, not a simultaneous whole-
machine snapshot. Process identities can change after sampling; no
atomic lifecycle guarantee, process handle or authorization is created.

### Exit codes

- Capture exit 0: a new private receipt was written; verify exit 0:
  every nominated original lifetime was either not-live-observed or
  replaced by a verified different lifetime.
- Verify exit 1: at least one same-instance observation was returned.
- Exit 2: unsupported platform, wrong boot/account, invalid receipt,
  unknown observation, permission/resource/IO failure or other incomplete
  evidence. Never interpret this as successful cleanup.

All normal inspection command output is one JSON object. Standalone help/version requests (including command-specific help) are informational only; mixing them with inspection flags is an invalid command, not proof of a check. CLI PID arguments are decimal digits and the receipt option is singular. Capture emits status, count
and static findings; verify emits status, count, ordinal, outcome, optional
RSS and parent-change / PPID-one booleans. Reports intentionally omit PID,
owner ID, process identity, timestamps, boot UUID, paths, raw commands and
executable names. Counts, ordinal, parent flags and RSS still disclose
limited operational metadata; review before sharing.

## Receipt and security

The bounded versioned private receipt stores numerical lifetime identity,
parent identity, optional RSS, boot UUID, current user ID and capture time.
It has a SHA-256 checksum to detect accidental modification, **not a
signature, authentication, encryption or externally trusted attestation**.
A user with write access can forge a receipt; independently trust its origin.
Never commit or share a real receipt publicly.

The receipt parent must be an existing local current-user private directory
(mode 0700 or 0500) with no extended ACL, reached through a physical absolute
path without symlinks. Receipt files must be owner-only ordinary singly
linked files (0600/0400), no extended ACL. Unknown ACL inspection is denied.
New output is written to an exclusive private temp file, fsynced, read back,
then linked into the requested filename **without overwrite** and rechecked.
It never replaces prior evidence. After an error or interrupted write,
a temporary file or output may remain; do not trust an operation that did
not return success. These operations do not guarantee hardware crash
durability or defend against a malicious equivalent-privilege concurrent
writer. Use a trusted local workspace; outer directory ACLs and network
filesystems are out of scope.

Limits: max 128 unique nominated PIDs, positive PIDs 2–2^31−1, 128 KiB receipt,
64 physical path components and 1023 path bytes. Strict JSON validation applies before both reading and writing receipts and rejects malformed
schema, duplicate keys, unexpected fields, floats, self-parent fields and duplicate kernel process identities within a boot.
The only native process query inputs are explicitly nominated PIDs; no
enumeration or collection of arbitrary processes occurs.

See [SECURITY.md](SECURITY.md). No claims of adoption, universal novelty or
production security certification. MIT licensed.

## Development

```sh
python -m unittest discover -s tests -v
python examples/demo.py
```

Tests use only original synthetic records and an explicitly self-started,
self-expiring controlled process. Do not point tests at actual agent PIDs.
