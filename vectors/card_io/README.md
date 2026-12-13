<!-- SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# Retained card transport fixtures

These fixtures contain public synthetic test data.
Never use their published keys, scalars or random values in real sessions.

`cases.json` contains 64 independently framed short/extended APDUs and twelve
protected exchanges for each of the four admitted 3DES/AES suites. The transcripts
cover application and file selection, B1/DO85, authenticated corrected-Le and
GET RESPONSE, 6100 with multiple payload chunks, and command segmentation.
`handoff.json` binds a complete PACE → CA → TA → file-read sequence to the retained
protocol fixtures. The product tests also preserve server-verified CA context.
`SHA256SUMS` pins both JSON fixtures.

`generate.py` independently frames ISO APDUs and uses the retained Python/OpenSSL
cipher and MAC tooling to reconstruct protection with continuing counters. The
handoff uses public synthetic PACE, CA and CVC material from the other permanent
vector directories.

```sh
python3 vectors/card_io/generate.py --check
```

The [chip access guide](../../docs/CHIP_PROTOCOLS.md) describes transport ownership.
Framing follows ICAO Doc 9303
Part 10 sections 3.5–3.6 and 3.9–3.11; protection follows Part 11 section 9.8.
Receiving file bytes alone establishes no passport or holder trust.
