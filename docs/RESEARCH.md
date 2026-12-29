# Evidence and differentiation

## Verified public problem reports

- [OpenAI Codex #30408](https://github.com/openai/codex/issues/30408):
  a reporter observed accumulation of per-thread MCP processes and high
  summed RSS and suggested testing process counts after thread archival.
- [OpenAI Codex #32339](https://github.com/openai/codex/issues/32339):
  repeated conversation-associated helper processes on macOS.
- [OpenAI Codex #38754](https://github.com/openai/codex/issues/38754):
  Windows report of repeated local stdio helper processes within a task; related cross-platform problem, not a macOS reproduction.
- [Anthropic Claude Code #1935](https://github.com/anthropics/claude-code/issues/1935)
  and [#33947](https://github.com/anthropics/claude-code/issues/33947):
  reported lingering children after session termination.

These reports establish practitioner-reported pain points, not any claim
that every version reproduces the issue, a process is currently orphaned,
the authors verified the reporter's diagnosis, or market size/adoption.

## Related solutions (do not duplicate them)

- [mcp-janitor](https://github.com/Rober1208/mcp-janitor) matches configured
  server commands and historical parent relationships and supports cleanup.
- [agtop (formerly agents-ps)](https://github.com/nqhung291/agtop) discovers agent process
  trees, resource use and potential orphans.
- [AgentBar](https://github.com/CenCiviC/AgentBar) provides a macOS UI for
  investigating and terminating agent processes.
- [Agentinel](https://github.com/0x0funky/Agentinel) monitors agent resource
  use and proposes cleanup. [mcp-stdio-dupes](https://pypi.org/project/mcp-stdio-dupes/)
  compares configured MCP instances, with command/environment fingerprinting.
- [OCSF common process identity specification](https://github.com/ocsf/common-process-id)
  documents the wider process identity problem. Apple's PID reuse requires
  more than a PID value; existing libraries and diagnostics address it.

ProcessAftercare is a narrow complementary workflow: **explicit candidate
PIDs only, same-boot before/after private lifetime receipts, ordinal-only
shareable summary, no discovery, command or environment inspection, and
no action/cleanup path**. It is useful when a developer wants to report
whether individually nominated processes persisted, rather than infer
which agent owns everything on the machine or ask a cleaner to act.
The comparison is not exhaustive and no worldwide novelty claim is made.

## Native API basis

- [Apple XNU proc_info.h](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/proc_info.h):
  BSD process metadata and task-info layout.
- [Apple XNU proc_info_private.h](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/proc_info_private.h):
  unique process identifier, combined flavor 18, and layout.
- [Apple XNU proc_info.c](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/proc_info.c):
  native dispatch and process-query behavior.
- [Apple XNU proc.h](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/proc.h):
  process state values.

The installed SDK confirms BSD and task-info public layouts; the XNU
private header defines combined unique-ID flavor 18. The implementation
does not rely on command or environment scraping. Exact structure sizes,
native return byte counts and numeric identity consistency are required.
On the development Mac a controlled child returned 192 bytes for combined
identity, 96 bytes for task-info, and a 37-byte boot-session UUID response.
Both the unreaped and reaped synthetic child subsequently returned ESRCH
from the live metadata flavor: that is why receipt verification never
claims zombie reaping or a proven exit status from this result.
