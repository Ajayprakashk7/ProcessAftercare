# Contributing

Use only synthetic PID and receipt records, or explicitly spawn a harmless
self-expiring child and wait for natural exit. Never inspect an actual
agent/session or publish real machine process metadata in a test.

```sh
python -m unittest discover -s tests -v
python examples/demo.py
```

Keep runtime dependency-free, maintain the narrow no-scan/no-signal contract,
and test malformed metadata, PID reuse, wrong boot/account, permissions and
unknown outcomes. New native API support requires a verified layout,
explicit platform boundary and synthetic integration evidence. Explain
schema changes and limitations in changelog. No claim of guaranteed
acceptance of contributions.
