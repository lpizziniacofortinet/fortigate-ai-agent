# Recorded FortiOS fixtures

Unit tests use hand-written responses. Recordings show whether the client also understands what a real FortiGate sends. They are replayed offline by `tests/test_recorded_fixtures.py`, which is skipped until at least one recording exists.

## Record a unit

Use a **lab** FortiGate, never a customer or production device. A read-only API profile is enough.

1. Set `FORTIGATE_IP`, `FORTIGATE_TOKEN` and the TLS options in `.env`.
2. Run the recorder. The label is published, so describe the setup, not the owner:
   ```bash
   python3 -m devtools.fortios_fixtures --label standalone
   ```
3. Read the two lists it prints (text and field names kept as is), then look through the new directory in `tests/fixtures/fortios/`.
4. Replay it:
   ```bash
   python3 -m pytest tests/test_recorded_fixtures.py -v
   ```
5. Commit the directory only if nothing in it identifies your lab.

To update a recording, delete its directory and record it again.

## What is sent and stored

- Only `GET` requests, one per endpoint. The configuration backup is never requested.
- Text is replaced by placeholders (`text-1`) unless it is a known enumeration, a FortiOS default name, or a date. IP and MAC addresses become documentation or test addresses, passwords and keys become `REDACTED`, and AS numbers become private ones. The same input always gets the same placeholder, so references between objects still work.
- Counters, ports, timestamps, policy IDs and the FortiOS version are kept.
- Lists are cut to 25 objects.
- A replaced value that shows up again elsewhere is replaced there too. If it is used as a field name, nothing is written and the recorder tells you where it is: confirm a real FortiOS field with `--allow-field NAME`, or report the location if it is a name somebody chose.

Sanitizing is automatic but not infallible, which is why step 3 matters.

## When a replay fails

A failure means the client misread a real response. Fix the parser, not the recording. If a check really cannot be decided on that unit (for example an SD-WAN member without an SLA target), add its rule ID to `expected_unknown` in the recording's `manifest.json`.

## Setups worth recording

| Setup | What it proves |
| :--- | :--- |
| Standalone, one per supported version (7.2, 7.4, 7.6) | Response shapes and missing endpoints per version |
| HA pair, in sync | `ha-checksums` parsing |
| Multi-VDOM, with a token limited to one VDOM | Permission errors and VDOM scoping |
| IPsec, SD-WAN, BGP and OSPF configured, with one peer down | Down states are detected |
| Logs with at least one antivirus or IPS event | Security log format (no sample was available so far) |
