//! CPaceOQUAKE+ public API for the preferred PQPAKE draft-04 §9.5.1 profile.
//! https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-9.5.1

/// Library helper that erases a caller-owned protocol state, including its padding.
/// [§8.3](https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-8.3)
pub const wipe = @import("wipe.zig").wipe;

/// Client-specific salt generated at registration and reused in later logins.
/// [§8.1.1.2](https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-8.1.1.2)
pub const RegistrationSalt = verifiers.RegistrationSalt;

/// Owns the salt and verifier record. Encode it with `verifiers.encodeRegistration`.
/// [§8.1.1.2](https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-8.1.1.2)
/// [Appendix C.6](https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#appendix-C.6)
pub const RegistrationState = verifiers.RegistrationMaterial;

/// Identifier for the preferred X25519, ML-BUA-sKEM-1024, and X-Wing profile.
/// [§9.5.1](https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-9.5.1)
pub const configuration_identifier = "cpaceoquakeplus-x25519-mlbuaskem1024-xwing";

/// Fixed public domain separation tag for the selected profile's subprotocols.
/// [§9.5.1](https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-9.5.1)
pub const domain_separation_tag = verifiers.domain_separation_tag;

/// Verifier derivation and registration record generation and encoding.
/// [§8.1.1](https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-8.1.1)
/// [Appendix C.6](https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#appendix-C.6)
pub const verifiers = @import("verifiers.zig");

/// Canonical public-context encoding for the session and peer identifiers.
/// [Appendix C.1](https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#appendix-C.1)
pub const encoding = @import("encoding.zig");

/// Zig error sets for protocol operations.
pub const errors = @import("error.zig");

/// CPace operations using the profile's X25519 and SHA-512 suite.
/// [Appendix B](https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#appendix-B)
pub const cpace = @import("cpace.zig");

/// OQUAKE symmetric post-quantum password-authenticated key exchange.
/// [§6](https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-6)
pub const oquake = @import("oquake.zig");

/// CPaceOQUAKE hybrid password-authenticated key exchange.
/// [§7](https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-7)
pub const cpace_oquake = @import("cpace_oquake.zig");

/// OQUAKE+ augmented exchange and shared password confirmation operations.
/// [§8.2](https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-8.2)
/// [§8.1.2](https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-8.1.2)
pub const oquake_plus = @import("oquake_plus.zig");

/// ML-BUA-sKEM-1024 for the selected profile's OQUAKE exchange.
/// [§4.2.1](https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-4.2.1)
pub const ml_bua_skem = @import("ml_bua_skem.zig");

/// PQPAKE length-value encoding and CPace length-prefixed concatenation.
/// [§3.1](https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-3.1)
/// [Appendix B](https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#appendix-B)
pub const length_value = @import("length_value.zig");
