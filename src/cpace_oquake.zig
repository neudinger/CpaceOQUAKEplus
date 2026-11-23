//! CPaceOQUAKE from PQPAKE draft-04 Section 7 and Appendix C.4.
//!
//! Uses the Section 9.5.1 CPaceOQUAKE+ DST.
//! CPace runs client to server; the server then initiates OQUAKE with the
//! CPace transcript hash and full 64-byte ISK as its public and secret contexts.
//! The three wire messages are lv_encode(Ya), lv_encode(Yb) || oquake_init,
//! and oquake_resp. No synthetic session-identifier contributions are used.
//! Finishes consume their input state on success and failure.
//! Public contexts are bounded by encoding.max_public_context_len (a local
//! implementation limit). Clear owned state with `wipe` after use or abandonment.
//! https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-7

const std = @import("std");
const errors = @import("error.zig");
const cpace = @import("cpace.zig");
const oquake = @import("oquake.zig");
const encoding = @import("encoding.zig");
const length_value = @import("length_value.zig");
const state_output = @import("output.zig");
const protocol_schema = @import("protocol_schema");

/// Clears owned CPaceOQUAKE state, including nested protocol state.
pub const wipe = @import("wipe.zig").wipe;

const HkdfSha256 = std.crypto.kdf.hkdf.HkdfSha256;
const Sha256 = std.crypto.hash.sha2.Sha256;
const point_len = 32;

pub const key_len = 32;
pub const client_start_len = 2 + point_len;
pub const server_response_len = 2 + point_len + oquake.max_initiation2_message_len;
pub const client_finish_len = oquake.max_response2_message_len;

/// Starts CPace. The state owns `cpace_state` (`ctx1`) and the encoded
/// first message `init_message_bytes` (`Ya`).
/// Borrows `password_related_string` and `secret_context` for this call.
/// Supply the same password-related string to `initiatorFinish`.
/// Pass `null` to return an owned `InitiatorState`, or `*InitiatorState` to write it.
/// The destination must be disjoint from all inputs and is untouched on error.
/// Wipe the state after use.
///
///     ctx1, Ya = CPace.Init(PRS, public_context, secret_context)
///     return ctx1, Ya
///
/// https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-7.1
pub fn init(
    io: std.Io,
    password_related_string: []const u8,
    public_context: []const u8,
    secret_context: []const u8,
    target: anytype,
) errors.CpaceOquakeStart!state_output.Result(InitiatorState, @TypeOf(target)) {
    var result = state_output.localOrTarget(InitiatorState, target, .zeroed);
    defer state_output.wipeOwned(&result);

    if (public_context.len > encoding.max_public_context_len) return error.ContextTooLong;
    var state: cpace.InitiatorState = undefined;
    try cpace.init(io, password_related_string, public_context, secret_context, &state);
    defer cpace.wipe(&state);
    // Framing checks all bounds before writing and is the final fallible operation.
    _ = try length_value.encode(&result.init_message_bytes, &state.public_point_Ya);
    result.cpace_state = state;
    @memcpy(result.public_context[0..public_context.len], public_context);
    @memset(result.public_context[public_context.len..], 0);
    result.public_context_len = @intCast(public_context.len);
    Sha256.hash(password_related_string, &result.prs_digest, .{});
    result.init_message_len = client_start_len;
    return state_output.finish(&result);
}

/// Responds to CPace and starts OQUAKE using the CPace transcript hash and shared key.
/// The state owns `oquake_state` (`ctx2`), `cpace_key` (`key1`), and `response_message_bytes`.
/// Pass `null` to return an owned `ResponderState`, or `*ResponderState` to write it.
/// The destination must be disjoint from all inputs and is untouched on error.
/// Wipe the state after use.
///
///     Ya = init_msg
///     key1, Yb, th1 = CPace.Respond(PRS, public_context, secret_context, Ya)
///     ctx2, oquake_init = OQUAKE.Init(PRS, th1, key1)
///     resp_msg = (Yb, oquake_init)
///     return State(ctx2, key1), resp_msg
///
/// https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-7.2
pub fn respond(
    io: std.Io,
    password_related_string: []const u8,
    init_message: []const u8,
    public_context: []const u8,
    secret_context: []const u8,
    target: anytype,
) errors.CpaceOquakeStart!state_output.Result(ResponderState, @TypeOf(target)) {
    var result = state_output.localOrTarget(ResponderState, target, .zeroed);
    defer state_output.wipeOwned(&result);

    if (init_message.len != client_start_len or
        std.mem.readInt(u16, init_message[0..2], .big) != point_len)
        return error.InvalidMessage;
    if (public_context.len > encoding.max_public_context_len) return error.ContextTooLong;
    const initiator_point: [point_len]u8 = init_message[2..][0..point_len].*;
    var response: cpace.ResponseState = undefined;
    try cpace.respond(
        io,
        initiator_point,
        password_related_string,
        public_context,
        secret_context,
        &response,
    );
    defer cpace.wipe(&response);
    const transcript_hash = try encoding.transcriptHash("CPace", &.{
        public_context, &initiator_point, &response.public_point_Yb,
    });
    var encoded_point: [client_start_len]u8 = undefined;
    _ = try length_value.encode(&encoded_point, &response.public_point_Yb);
    try oquake.init(
        io,
        password_related_string,
        &transcript_hash,
        &response.established_shared_secret_ISK,
        &result.oquake_state,
    );
    @memcpy(result.response_message_bytes[0..client_start_len], &encoded_point);
    @memcpy(
        result.response_message_bytes[client_start_len..],
        &result.oquake_state.initiation2_message_bytes,
    );
    result.cpace_key = response.established_shared_secret_ISK;
    result.response_message_len = server_response_len;
    return state_output.finish(&result);
}

/// Finishes CPace and responds to OQUAKE.
/// A valid `state` is consumed and wiped even on failure.
/// The state owns `client_key`, `finish_message_bytes` (`msg`), and `transcript_hash` (`th2`).
/// Pass `null` to return an owned `InitiatorFinishState`, or `*InitiatorFinishState`
/// to write into caller storage. The destination must be disjoint from all inputs
/// and is untouched on error. Wipe the finish state after use.
///
///     ctx1 = state
///     (Yb, oquake_init) = resp_msg
///     key1, th1 = CPace.Finish(ctx1, public_context, Yb)
///     msg, key2, th2 = OQUAKE.Respond(PRS, th1, key1, oquake_init)
///     prk = KDF.Extract(key2, DST || "CPaceOQUAKE" || th2 || key1)
///     client_key = KDF.Expand(prk, DST || "key", Nkey)
///     return client_key, msg, th2
///
/// https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-7.3
pub fn initiatorFinish(
    io: std.Io,
    password_related_string: []const u8,
    state: *InitiatorState,
    response_message: []const u8,
    target: anytype,
) errors.CpaceOquakeInitiatorFinish!state_output.Result(InitiatorFinishState, @TypeOf(target)) {
    var result = state_output.localOrTarget(InitiatorFinishState, target, .zeroed);
    defer state_output.wipeOwned(&result);

    if (state.init_message_len != client_start_len or !state.cpace_state.is_live or
        state.public_context_len > encoding.max_public_context_len) return error.InvalidState;
    defer wipe(state);
    if (response_message.len != server_response_len or
        std.mem.readInt(u16, response_message[0..2], .big) != point_len)
        return error.InvalidMessage;
    var prs_digest: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &prs_digest);
    Sha256.hash(password_related_string, &prs_digest, .{});
    if (!std.crypto.timing_safe.eql([32]u8, prs_digest, state.prs_digest))
        return error.ContextMismatch;
    const responder_point: [point_len]u8 = response_message[2..][0..point_len].*;
    const public_context = state.public_context[0..state.public_context_len];
    const transcript_hash = try encoding.transcriptHash("CPace", &.{
        public_context, &state.cpace_state.public_point_Ya, &responder_point,
    });
    var cpace_key: [cpace.key_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &cpace_key);
    try cpace.finish(&state.cpace_state, &responder_point, public_context, &cpace_key);
    var response: oquake.ResponseState = undefined;
    try oquake.respond(
        io,
        response_message[client_start_len..],
        password_related_string,
        &transcript_hash,
        &cpace_key,
        &response,
    );
    defer oquake.wipe(&response);
    combineKeys(
        &response.shared_secret,
        &cpace_key,
        &response.transcript_hash,
        &result.client_key,
    );
    result.transcript_hash = response.transcript_hash;
    result.finish_message_bytes = response.response_message_bytes;
    result.finish_message_len = client_finish_len;
    return state_output.finish(&result);
}

/// Finishes OQUAKE and derives the server key.
/// A valid `state` is consumed and wiped even on failure.
/// The state owns `server_key` and `transcript_hash` (`th2`).
/// Pass `null` to return an owned `ResponderFinishState`, or `*ResponderFinishState`
/// to write into caller storage. The destination must be disjoint from all inputs
/// and is untouched on error. Wipe the finish state after use.
///
///     (ctx2, key1) = state
///     key2, th2 = OQUAKE.Finish(ctx2, msg3)
///     prk = KDF.Extract(key2, DST || "CPaceOQUAKE" || th2 || key1)
///     server_key = KDF.Expand(prk, DST || "key", Nkey)
///     return server_key, th2
///
/// https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-7.4
pub fn responderFinish(
    io: std.Io,
    state: *ResponderState,
    finish_message: []const u8,
    target: anytype,
) errors.OquakeFinish!state_output.Result(ResponderFinishState, @TypeOf(target)) {
    var result = state_output.localOrTarget(ResponderFinishState, target, .zeroed);
    defer state_output.wipeOwned(&result);

    if (state.response_message_len != server_response_len) return error.InvalidState;
    defer wipe(state);
    var finish: oquake.FinishState = undefined;
    try oquake.finish(
        io,
        &state.oquake_state,
        finish_message,
        &finish,
    );
    defer oquake.wipe(&finish);
    combineKeys(
        &finish.shared_secret,
        &state.cpace_key,
        &finish.transcript_hash,
        &result.server_key,
    );
    result.transcript_hash = finish.transcript_hash;
    return state_output.finish(&result);
}

/// Retained CPace state, public context, and encoded first message from Section 7.1.
/// The local PRS digest detects PRS changes at `initiatorFinish`.
/// https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-7.1
pub const InitiatorState = protocol_schema.HybridClientState;

/// Retained OQUAKE state, CPace shared key, and encoded response from Section 7.2.
/// https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-7.2
pub const ResponderState = protocol_schema.HybridServerState;

/// Client session key, transcript hash, and encoded third message from Section 7.3.
/// https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-7.3
pub const InitiatorFinishState = protocol_schema.HybridClientFinish;

/// Server session key and transcript hash from Section 7.4.
/// https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-7.4
pub const ResponderFinishState = protocol_schema.HybridServerFinish;

fn combineKeys(
    oquake_key: *const [32]u8,
    cpace_key: *const [cpace.key_len]u8,
    transcript_hash: *const [32]u8,
    key: *[key_len]u8,
) void {
    const domain_separation_tag = @import("verifiers.zig").domain_separation_tag;

    var extract = HkdfSha256.extractInit(oquake_key);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&extract));
    extract.update(&domain_separation_tag);
    extract.update("CPaceOQUAKE");
    extract.update(transcript_hash);
    extract.update(cpace_key);
    var prk: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &prk);
    extract.final(&prk);
    const info = domain_separation_tag ++ "key".*;
    HkdfSha256.expand(key, &info, prk);
}
