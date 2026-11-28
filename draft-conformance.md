# CPaceOQUAKE+ draft-04 conformance

This report covers the preferred profile in [PQPAKE draft-04 §9.5.1](https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-9.5.1).

| Area | Conformance |
| --- | --- |
| Registration and login | The registration record, all five messages, transcript hashes and session keys match the [published vectors](https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#appendix-E.5). |
| Responder key | The draft derives the candidate key during the challenge. This implementation derives the same key after verifying message 5. |
| Low-order inputs | CPace rejects neutral points. X-Wing uses a zero X25519 result for low-order inputs. |
| Kemeleon encoding limit | The referenced Kemeleon draft allows `2^3128`, one value too large for 391 bytes. The implementation caps it at `2^3128 − 1`. |
| Kemeleon sampling | Drawing randomness can require a retry. Encoding then takes a fixed amount of work. Whether [§4.2.1](https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-4.2.1) also forbids retries before encoding remains open. |
| Randomness | Operations that need fresh randomness fail if secure randomness is unavailable. |

**Local limits**

- Public context allows 64 bytes for the session ID and 128 per identity, or 332 bytes including length prefixes. [Appendix C.1](https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#appendix-C.1) permits larger fields.
- Optional transport frames preserve the draft message bytes and have a local limit of 1,744 bytes.
