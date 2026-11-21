//! CPaceOQUAKE+ public API for the preferred PQPAKE draft-04 §9.5.1 profile.
//! https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-9.5.1

/// Library helper that erases a caller-owned protocol state, including its padding.
/// [§8.3](https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-8.3)
pub const wipe = @import("wipe.zig").wipe;

/// Identifier for the preferred X25519, ML-BUA-sKEM-1024, and X-Wing profile.
/// [§9.5.1](https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-9.5.1)
pub const configuration_identifier = "cpaceoquakeplus-x25519-mlbuaskem1024-xwing";

/// Canonical public-context encoding for the session and peer identifiers.
/// [Appendix C.1](https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#appendix-C.1)
pub const encoding = @import("encoding.zig");

/// Zig error sets for protocol operations.
pub const errors = @import("error.zig");

/// ML-BUA-sKEM-1024 for the selected profile's OQUAKE exchange.
/// [§4.2.1](https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-4.2.1)
pub const ml_bua_skem = @import("ml_bua_skem.zig");

/// PQPAKE length-value encoding and CPace length-prefixed concatenation.
/// [§3.1](https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-3.1)
/// [Appendix B](https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#appendix-B)
pub const length_value = @import("length_value.zig");
