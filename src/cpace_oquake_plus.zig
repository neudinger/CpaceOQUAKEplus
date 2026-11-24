//! CPaceOQUAKE+ from PQPAKE draft-04 Section 8.3 and Appendix C.5.
//!
//! The selected profile is Section 9.5.1: CPACE-X25519-SHA512,
//! ML-BUA-sKEM-1024, X-Wing, HKDF-SHA256 and scrypt(32768,8,1).
//! Registration retains (salt, verifier, public_key, kem_blind); the client
//! derives the verifier and seed from its password and registration identities.
//! Authentication contexts are separate from registration identities.
//!
//! Messages 1..3 run CPaceOQUAKE; messages 4..5 perform password confirmation.
//! Retained protocol fields are private to the exchange. The server releases
//! its final key after confirmation succeeds. Continuations consume and wipe
//! their input state, including on authentication or parsing failure. Call
//! wipe(&state) on abandoned and completed states. takeKey() transfers the
//! final key once per completed state. Callers own and must wipe extracted keys.
//! Public-context limits are inherited from encoding.max_public_context_len.
//! https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-8.3

const std = @import("std");
const state_output = @import("output.zig");
const protocol_schema = @import("protocol_schema");
const errors = @import("error.zig");
const cpace_oquake = @import("cpace_oquake.zig");
const oquake_plus = @import("oquake_plus.zig");
const verifiers = @import("verifiers.zig");
const encoding = @import("encoding.zig");
const wipe = @import("wipe.zig").wipe;

const XWing = std.crypto.kem.hybrid.MlKem768X25519;

/// Implements draft-04 Section 8.3.1, initiating CPaceOQUAKE with derived verifier material.
/// https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-8.3.1
///
/// ```text
/// def Init(PRS, salt, U, S, public_context, secret_context):
///   (v, seed) = GenVerifierMaterial(PRS, salt, U, S)
///   ctx, msg = CPaceOQUAKE.Init(v, public_context, secret_context)
///   return State(ctx, v, seed, public_context, secret_context), msg
/// ```
///
/// Pass `null` to return an owned `InitState`, or `*InitState` to write into caller storage.
/// The state holds `msg1` in `init_message_bytes`. Wipe the state after use.
/// The destination must be disjoint from the inputs and is untouched on error.
/// The client and server identifiers are the registration identifiers `U` and `S`.
pub fn init(
    io: std.Io,
    allocator: std.mem.Allocator,
    password_related_string: []const u8,
    client_specific_salt: *const verifiers.RegistrationSalt,
    client_identifier: []const u8,
    server_identifier: []const u8,
    public_context: []const u8,
    secret_context: []const u8,
    target: anytype,
) errors.CpaceOquakePlusInit!state_output.Result(protocol_schema.InitState, @TypeOf(target)) {
    if (public_context.len > encoding.max_public_context_len) return error.ContextTooLong;
    var material: verifiers.MaterialState = undefined;
    try verifiers.initMaterial(
        allocator,
        password_related_string,
        client_specific_salt,
        client_identifier,
        server_identifier,
        verifiers.scrypt_params,
        &material,
    );
    defer wipe(&material);
    return initWithMaterial(
        io,
        &material,
        public_context,
        secret_context,
        target,
    );
}

/// Implements draft-04 Section 8.3.2, responding to CPaceOQUAKE with the registered verifier.
/// https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-8.3.2
///
/// ```text
/// def Respond(v, public_context, secret_context, init_msg):
///   ctx, msg = CPaceOQUAKE.Respond(v, public_context, secret_context, init_msg)
///   return ctx, msg
/// ```
///
/// Pass `null` to return an owned `RespondState`, or `*RespondState` to write into caller storage.
/// The state holds `msg2` in `response_message_bytes`. Wipe the state after use.
/// The destination must be disjoint from the inputs and is untouched on error.
pub fn respond(
    io: std.Io,
    verifier: *const [verifiers.verifier_len]u8,
    init_message: []const u8,
    public_context: []const u8,
    secret_context: []const u8,
    target: anytype,
) errors.CpaceOquakeStart!state_output.Result(protocol_schema.RespondState, @TypeOf(target)) {
    var result = state_output.localOrTarget(protocol_schema.RespondState, target, .zeroed);
    defer state_output.wipeOwned(&result);

    try cpace_oquake.respond(
        io,
        verifier,
        init_message,
        public_context,
        secret_context,
        &result.opaque_storage,
    );
    result.response_message_bytes = result.opaque_storage.response_message_bytes;
    result.response_message_len = cpace_oquake.server_response_len;
    return state_output.finish(&result);
}

/// Implements draft-04 Section 8.3.3, completing the initiator's CPaceOQUAKE exchange.
/// https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-8.3.3
///
/// ```text
/// def InitiatorContinue(state, msg2):
///   (ctx, v, seed, public_context, secret_context) = state
///   SK, msg, th = CPaceOQUAKE.InitiatorFinish(v, public_context, secret_context,
///                                             ctx, msg2)
///   return State(SK, th, seed), msg
/// ```
///
/// Pass `null` to return an owned `InitiatorContinueState`, or `*InitiatorContinueState`
/// to write into caller storage. The state holds `msg3` in `continuation_message_bytes`
/// and retains the intermediate `SK` solely for password confirmation.
/// The destination must be disjoint from the inputs and is untouched on error.
/// Consumes and wipes a live input state even on failure. Message views into it expire.
/// Wipe the continuation state after use.
pub fn initiatorContinue(
    io: std.Io,
    state: *protocol_schema.InitState,
    response_message: []const u8,
    target: anytype,
) errors.CpaceOquakeInitiatorFinish!state_output.Result(
    protocol_schema.InitiatorContinueState,
    @TypeOf(target),
) {
    var result = state_output.localOrTarget(
        protocol_schema.InitiatorContinueState,
        target,
        .zeroed,
    );
    defer state_output.wipeOwned(&result);

    if (state.init_message_len != cpace_oquake.client_start_len) return error.InvalidState;
    defer wipe(state);
    const retained = &state.opaque_storage;
    var protocol: cpace_oquake.InitiatorFinishState = undefined;
    try cpace_oquake.initiatorFinish(
        io,
        &retained.material.verifier,
        &retained.protocol,
        response_message,
        &protocol,
    );
    defer wipe(&protocol);
    result.opaque_storage = .{
        .shared_key = protocol.client_key,
        .transcript_hash = protocol.transcript_hash,
        .seed = retained.material.seed,
    };
    result.continuation_message_bytes = protocol.finish_message_bytes;
    result.continuation_message_len = cpace_oquake.client_finish_len;
    return state_output.finish(&result);
}

/// Implements draft-04 Section 8.3.4, finishing CPaceOQUAKE and creating the challenge.
/// https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-8.3.4
///
/// ```text
/// def ResponderContinue(state, msg3, pk, kem_blind):
///   SK, th = CPaceOQUAKE.ResponderFinish(state, msg3)
///   return PC.Challenge(SK, th, pk, kem_blind)
/// ```
///
/// Pass `null` to return an owned `ResponderContinueState`, or `*ResponderContinueState`
/// to write into caller storage. The state holds `msg4` in `continuation_message_bytes`.
/// The server derives its final key only after `responderFinish` verifies `msg5`.
/// The destination must be disjoint from the inputs and is untouched on error.
/// Consumes and wipes a live input state even on failure. Message views into it expire.
/// Wipe the continuation state after use.
pub fn responderContinue(
    io: std.Io,
    state: *protocol_schema.RespondState,
    continuation_message: []const u8,
    registered_public_key: *const [XWing.PublicKey.encoded_length]u8,
    kem_blind: *const [verifiers.kem_blind_len]u8,
    target: anytype,
) errors.ResponderContinue!state_output.Result(
    protocol_schema.ResponderContinueState,
    @TypeOf(target),
) {
    var result = state_output.localOrTarget(
        protocol_schema.ResponderContinueState,
        target,
        .zeroed,
    );
    defer state_output.wipeOwned(&result);

    if (state.response_message_len != cpace_oquake.server_response_len) return error.InvalidState;
    defer wipe(state);
    const retained = &state.opaque_storage;
    var protocol: cpace_oquake.ResponderFinishState = undefined;
    try cpace_oquake.responderFinish(
        io,
        retained,
        continuation_message,
        &protocol,
    );
    defer wipe(&protocol);
    try oquake_plus.challenge(
        io,
        &protocol.server_key,
        &protocol.transcript_hash,
        registered_public_key,
        kem_blind,
        &result.confirmation,
    );
    const challenge_message = oquake_plus.challengeMessage(&result.confirmation);
    result.continuation_message_bytes = challenge_message[0..oquake_plus.challenge_len].*;
    result.continuation_message_len = oquake_plus.challenge_len;
    return state_output.finish(&result);
}

/// Implements draft-04 Section 8.3.5, authenticating the server and answering its challenge.
/// https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-8.3.5
///
/// ```text
/// def InitiatorFinish(state, msg4):
///   (SK, th, seed) = state
///   return PC.Respond(SK, th, seed, msg4)
/// ```
///
/// Pass `null` to return an owned `InitiatorFinishState`, or `*InitiatorFinishState`
/// to write into caller storage. The finish state holds `msg5` in `finish_message_bytes`,
/// the transcript hash, and the session key for `takeKey`. Wipe it after use.
/// The destination must be disjoint from both inputs and is untouched on error.
/// Consumes and wipes a live continuation state even on failure.
pub fn initiatorFinish(
    state: *protocol_schema.InitiatorContinueState,
    challenge_message: []const u8,
    target: anytype,
) errors.InitiatorFinish!state_output.Result(
    protocol_schema.InitiatorFinishState,
    @TypeOf(target),
) {
    var result = state_output.localOrTarget(protocol_schema.InitiatorFinishState, target, .zeroed);
    defer state_output.wipeOwned(&result);

    if (state.continuation_message_len != cpace_oquake.client_finish_len) return error.InvalidState;
    defer wipe(state);
    const retained = &state.opaque_storage;
    try oquake_plus.respondToChallenge(
        &retained.shared_key,
        &retained.transcript_hash,
        &retained.seed,
        challenge_message,
        &result.confirmation,
    );
    result.finish_message_bytes = result.confirmation.response_message_bytes;
    result.finish_message_len = oquake_plus.final_response_len;
    result.transcript_hash = result.confirmation.transcript_hash;
    return state_output.finish(&result);
}

/// Implements draft-04 Section 8.3.6, verifying the client's confirmation.
/// https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-8.3.6
///
/// ```text
/// def ResponderFinish(state, msg5):
///   return PC.Verify(state, msg5)
/// ```
///
/// Pass `null` to return an owned `ResponderFinishState`, or `*ResponderFinishState`
/// to write into caller storage. The finish state holds the transcript hash and
/// the authenticated server key for `takeKey`. Wipe it after use.
/// The destination must be disjoint from both inputs and is untouched on error.
/// Consumes and wipes a live continuation state even on failure.
pub fn responderFinish(
    state: *protocol_schema.ResponderContinueState,
    response_message: []const u8,
    target: anytype,
) errors.VerifyConfirmation!state_output.Result(
    protocol_schema.ResponderFinishState,
    @TypeOf(target),
) {
    var result = state_output.localOrTarget(protocol_schema.ResponderFinishState, target, .zeroed);
    defer state_output.wipeOwned(&result);

    if (state.continuation_message_len != oquake_plus.challenge_len) return error.InvalidState;
    defer wipe(state);
    try oquake_plus.verifyConfirmation(
        &state.confirmation,
        response_message,
        &result.confirmation,
    );
    result.transcript_hash = result.confirmation.transcript_hash;
    return state_output.finish(&result);
}

/// Transfers the authenticated key from a finish state and clears its source.
/// Pass `null` to return the `SessionKey`.
/// Pass a `*SessionKey` to write into caller storage.
/// An explicit destination must be disjoint from the state and is untouched on error.
/// Returns `error.InvalidState` if no key is available. Wipe the extracted key after use.
pub fn takeKey(
    state: anytype,
    target: anytype,
) errors.InvalidState!state_output.Result(oquake_plus.SessionKey, @TypeOf(target)) {
    const finish: *FinishState(@TypeOf(state)) = state;
    return oquake_plus.takeKey(&finish.confirmation, target);
}

fn FinishState(comptime Pointer: type) type {
    const info = @typeInfo(Pointer);
    if (info == .pointer and info.pointer.size == .one and
        !info.pointer.attrs.@"const" and !info.pointer.attrs.@"volatile")
    {
        const State = info.pointer.child;
        if (State == protocol_schema.InitiatorFinishState or
            State == protocol_schema.ResponderFinishState)
        {
            return State;
        }
    }
    @compileError("key transfer requires a mutable CPaceOQUAKE+ finish state pointer");
}

fn initWithMaterial(
    io: std.Io,
    material: *const verifiers.MaterialState,
    public_context: []const u8,
    secret_context: []const u8,
    target: anytype,
) errors.CpaceOquakeStart!state_output.Result(protocol_schema.InitState, @TypeOf(target)) {
    var result = state_output.localOrTarget(protocol_schema.InitState, target, .zeroed);
    defer state_output.wipeOwned(&result);

    try cpace_oquake.init(
        io,
        &material.verifier,
        public_context,
        secret_context,
        &result.opaque_storage.protocol,
    );
    result.opaque_storage.material = material.*;
    result.init_message_bytes = result.opaque_storage.protocol.init_message_bytes;
    result.init_message_len = cpace_oquake.client_start_len;
    return state_output.finish(&result);
}

comptime {
    if (@import("builtin").is_test) {
        _ = @import("test_suites").cpace_oquake_plus.Suite(initWithMaterial, protocol_schema, state_output);
    }
}
