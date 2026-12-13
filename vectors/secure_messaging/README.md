<!-- SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# Secure-messaging known answers

`aes.json` contains original public synthetic AES-128/192/256 command/response
fixtures. The independent calculation used the recorded OpenSSL CLI provider for
ECB counter encryption, CBC encryption and CMAC.
Each case retains complete input keys/counter/APDU and literal expected protected
command, response and final counter. Cases cover odd/even INS and carry beyond
64 bits. The keys are public test material.

The algorithm follows ICAO Doc 9303 Part 11 9.8.1–9.8.7; CMAC truncation follows
[NIST SP 800-38B, 6.2](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-38B.pdf).
The production-crate test tree additionally retains the published three-exchange
ICAO Part 11 Appendix D.4 transcript as literal test assertions.
