//! CPaceOQUAKE+ public API for the preferred PQPAKE draft-04 §9.5.1 profile.
//! The six §8.3 operations use caller-owned states. Wipe each state after use.
//! Message lengths count Appendix C.5 payload bytes. `handshake_frame` adds transport framing.
//! https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-8.3

const cpace_oquake_plus = @import("cpace_oquake_plus.zig");
const protocol_schema = @import("protocol_schema");
const handshake_schema = @import("handshake_schema");

/// Derives the client verifier material and starts CPaceOQUAKE, producing `msg1`.
/// [§8.3.1](https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-8.3.1)
pub const init = cpace_oquake_plus.init;

/// Starts CPaceOQUAKE with the registered verifier and produces `msg2`.
/// [§8.3.2](https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-8.3.2)
pub const respond = cpace_oquake_plus.respond;

/// Processes `msg2`, completes the client's CPaceOQUAKE step, and produces `msg3`.
/// [§8.3.3](https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-8.3.3)
pub const initiatorContinue = cpace_oquake_plus.initiatorContinue;

/// Processes `msg3` and produces the password confirmation challenge in `msg4`.
/// [§8.3.4](https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-8.3.4)
pub const responderContinue = cpace_oquake_plus.responderContinue;

/// Verifies the server's challenge and produces the client key, transcript hash, and `msg5`.
/// [§8.3.5](https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-8.3.5)
pub const initiatorFinish = cpace_oquake_plus.initiatorFinish;

/// Verifies `msg5` and makes the server key and transcript hash available in the finish state.
/// [§8.3.6](https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-8.3.6)
pub const responderFinish = cpace_oquake_plus.responderFinish;

/// Transfers the authenticated key once and erases the key bytes in the finish state.
/// [§8.3.5](https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-8.3.5)
/// [§8.3.6](https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-8.3.6)
pub const takeKey = cpace_oquake_plus.takeKey;

/// Authenticated session key returned by `takeKey`. Wipe after use.
/// [§9.1](https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-9.1)
pub const SessionKey = oquake_plus.SessionKey;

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

/// Client state after `init`, with the encoded `msg1`.
/// [§8.3.1](https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-8.3.1)
pub const InitState = protocol_schema.InitState;

/// Server state after `respond`, with the encoded `msg2`.
/// [§8.3.2](https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-8.3.2)
pub const RespondState = protocol_schema.RespondState;

/// Client state for password confirmation, with the encoded `msg3`.
/// [§8.3.3](https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-8.3.3)
pub const InitiatorContinueState = protocol_schema.InitiatorContinueState;

/// Server challenge state for verifying `msg5`, with the encoded `msg4`.
/// [§8.3.4](https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-8.3.4)
pub const ResponderContinueState = protocol_schema.ResponderContinueState;

/// Client finish state with the authenticated key, transcript hash, and encoded `msg5`.
/// [§8.3.5](https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-8.3.5)
pub const InitiatorFinishState = protocol_schema.InitiatorFinishState;

/// Server finish state with the authenticated key and transcript hash.
/// [§8.3.6](https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-8.3.6)
pub const ResponderFinishState = protocol_schema.ResponderFinishState;

/// Local FlatBuffers envelope for one Appendix C.5 authentication message.
/// [Appendix D](https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#appendix-D)
pub const HandshakeFrame = handshake_schema.HandshakeFrame;

/// Local frame tags identifying `msg1` through `msg5`.
/// [§8.3](https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-8.3)
pub const Phase = handshake_schema.Phase;

/// Application preflight with the registration salt, session ID, and server identifier.
/// [§8.1.1.2](https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-8.1.1.2)
pub const LoginStart = handshake_schema.LoginStart;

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

/// Local size-prefixed FlatBuffers codec for Appendix C.5 authentication messages.
/// [Appendix D](https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#appendix-D)
pub const handshake_frame = @import("handshake_frame.zig");

/// `Initiator` and `Responder` steps for registration and login with caller-owned states.
/// [§8.3](https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-8.3)
/// [Appendix C.6](https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#appendix-C.6)
pub const peer = @import("peer.zig");

/// Zig error sets for protocol operations and transport validation.
/// [§8.3](https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-8.3)
/// [Appendix D](https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#appendix-D)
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

comptime {
    // Register the handshake tests that exercise private declarations.
    if (@import("builtin").is_test) _ = cpace_oquake_plus;
}
