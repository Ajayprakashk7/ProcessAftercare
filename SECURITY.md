# Security and privacy boundaries

ProcessAftercare is not process control software. It never sends signals,
terminates processes, executes inspected program code, scans a process
table, reads agent configurations, transcripts, argv, environment, paths
or open files, or requests root. Tests alone launch a harmless self-expiring
child and wait for its normal exit.

The native XNU combined BSD/unique-ID metadata structure includes fixed
short process-name fields and executable UUID as part of the ABI. Those
fields are never extracted, retained, logged or emitted; only the documented
numeric identity/parent/status fields are used. No argument or environment
flavor is queried. Optional resident bytes come from task-info, bracketed
with identity queries. A same-lifetime observation is not proof of the same
executable image. The initial PID selection is a human-supplied candidate,
not trusted session attribution.

The combined flavor is defined in XNU's private header (not the public
SDK); exact-size native results and identity field validation are required,
with explicit supported architecture. This is not a guarantee across all
future macOS versions. ESRCH from native live metadata is distinguished
from permission, short reads and unknown failure; two consecutive ESRCH
results mean not-live-observed, not reaping or verified exit. The adapter
was observed to omit unreaped zombies too. There is no signal-based probe
or arbitrary fallback scan. User identity changes/partial observations
are unknown; same-boot process unique ID and timestamp distinguish
observations but not all concurrent races.

A receipt is sensitive local metadata: boot UUID, PID, owner ID, start,
parent IDs, RSS, capture time. It is not anonymous. The checksum detects
accidental changes but does not authenticate provenance; edited/forged
receipts can manufacture claims. Protect the original. Private parent
and receipt modes, single-link check, no-follow physical path traversal,
extended ACL rejection, exact-size bounds, strict receipt schema/identity validation before publication, exclusive publication and
readback protect against ordinary errors, not malicious same-user writers,
outer directory ACLs, other ACL systems, backup copies or arbitrary
network filesystem semantics. No raw path or native error is printed.
Duplicate process unique IDs across distinct nominated PIDs or self-parent fields are inconsistent metadata and fail closed; informational CLI flags cannot mask a requested inspection. A failed atomic publication can leave a private temp file or a complete
but unaccepted path; never use evidence from a failed command.

Reports contain only static findings, ordinals, outcomes, optional RSS and
parent indicators. Review them for operational sensitivity before sharing.
Do not publish actual PID lists or receipts, credentials, process configs,
screenshots, command lines or logs. Use the included synthetic demo and
fixtures for bug reports. A surviving process may be valid or shared;
do not use the report alone as authority to terminate it.

To report a vulnerability, use private repository reporting if available,
or request a private contact method without exposing actual sensitive
records. No bounty or response SLA implied.
