//! OQUAKE symmetric PAKE, PQPAKE draft-04 Sections 6 and C.2.
//! The server initiates this component in CPaceOQUAKE; the client initiates
//! it in OQUAKE+. Uses the Section 9.5.1 CPaceOQUAKE+ DST. Messages are `s || T || rho` and `ct || h`.
//! Both completion paths output the session key and Section 5 transcript hash.
//! Authentication failure returns a random key, never authenticated success.
//! Callers own all output state and must call `wipe` after use or abandonment.
//! The fixed 364-byte context bounds are local implementation limits.
//!
//! https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-6

const std = @import("std");
const errors = @import("error.zig");
const encoding = @import("encoding.zig");
const ml_bua_skem = @import("ml_bua_skem.zig");
const state_output = @import("output.zig");
const protocol_schema = @import("protocol_schema");

const dst = @import("verifiers.zig").domain_separation_tag;

/// Clears owned OQUAKE state, including secrets and retained lengths.
pub const wipe = @import("wipe.zig").wipe;

const HkdfSha256 = std.crypto.kdf.hkdf.HkdfSha256;
const MlBuaSkem1024 = ml_bua_skem.MlBuaSkem1024;

/// Section 9.1 `Nkey`, `Nkc`, and `Nr`, respectively.
pub const key_len = 32;
pub const confirm_len = 32;
pub const masked_secret_len = 64;
pub const transcript_hash_len = 32;
/// Appendix C.2 exact message sizes; no trailing bytes are accepted.
pub const max_initiation2_message_len = masked_secret_len + MlBuaSkem1024.public_key_length;
pub const max_response2_message_len = MlBuaSkem1024.ciphertext_length + confirm_len;
/// Local bounds, not restrictions imposed by the draft.
pub const max_public_context_len = 364;
pub const max_secret_context_len = 364;

/// PQPAKE-04 Section 6.1 `OQUAKE.Init`. Inputs are borrowed for this call.
/// The state owns its copies and the initiation message.
/// Pass `null` to return an owned `InitiatorState`, or `*InitiatorState` to write it.
/// The destination must be disjoint from all inputs and is written only on success.
/// Clear unfinished state with `wipe` after abandonment.
/// Production randomness comes exclusively from the supplied I/O.
/// https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-6.1
///
/// ```text
/// effective_PRS = Expand(Extract(PRS, DST || "OQUAKE-context" ||
///     lv_encode(public_context) || lv_encode(secret_context)), DST || "effective_PRS", Nkey)
/// (sk, pk) = BUA-sKEM.KeyGen(); (ut, rho) = BUA-sKEM.Split(pk); r = random(Nr)
/// T = ut XOR Expand(Extract(effective_PRS, DST || "OQUAKE" || rho || r), DST || "T_pad", Nt)
/// s = r XOR Expand(Extract(effective_PRS, DST || "OQUAKE" || rho || T), DST || "s_pad", Nr)
/// return State(effective_PRS, sk, pk, rho, s, T, public_context), (s, T, rho)
/// ```
pub fn init(
    io: std.Io,
    password_related_string: []const u8,
    public_context: []const u8,
    secret_context: []const u8,
    target: anytype,
) errors.OquakeInit!state_output.Result(InitiatorState, @TypeOf(target)) {
    var result = state_output.localOrTarget(InitiatorState, target, .zeroed);
    defer state_output.wipeOwned(&result);

    try checkContexts(public_context, secret_context);
    var key_pair = try MlBuaSkem1024.KeyPair.generate(io);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&key_pair));
    var nonce: [masked_secret_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &nonce);
    try io.randomSecure(&nonce);
    result.effective_password_related_string = effectivePrs(
        password_related_string,
        public_context,
        secret_context,
    );
    result.kem_secret_seeded_sk_bytes = key_pair.secret_key.toBytes();
    result.bua_public_key_bytes = key_pair.public_key.toBytes();
    @memcpy(result.public_context[0..public_context.len], public_context);
    @memset(result.public_context[public_context.len..], 0);
    result.public_context_len = @intCast(public_context.len);
    const rho = result.bua_public_key_bytes[MlBuaSkem1024.ut_length..];
    const masked_secret = result.initiation2_message_bytes[0..masked_secret_len];
    const message = &result.initiation2_message_bytes;
    const masked_t = message[masked_secret_len..][0..MlBuaSkem1024.ut_length];
    mask(
        masked_t,
        &result.effective_password_related_string,
        rho,
        &nonce,
        "T_pad",
        result.bua_public_key_bytes[0..MlBuaSkem1024.ut_length],
    );
    mask(
        masked_secret,
        &result.effective_password_related_string,
        rho,
        masked_t,
        "s_pad",
        &nonce,
    );
    @memcpy(result.initiation2_message_bytes[masked_secret_len + masked_t.len ..], rho);
    result.initiation2_message_len = max_initiation2_message_len;
    return state_output.finish(&result);
}

/// PQPAKE-04 Section 6.2 `OQUAKE.Respond`. The response state owns the encoded
/// `ct || h` message, the session key, and the transcript hash.
/// Pass `null` to return an owned `ResponseState`, or `*ResponseState` to write it.
/// The destination must be disjoint from all inputs and is written only on success.
/// Clear the state with `wipe` after use or abandonment.
/// https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-6.2
///
/// ```text
/// (s, T, rho) = init_msg
/// effective_PRS = Expand(Extract(PRS, DST || "OQUAKE-context" ||
///     lv_encode(public_context) || lv_encode(secret_context)), DST || "effective_PRS", Nkey)
/// r = s XOR Expand(Extract(effective_PRS, DST || "OQUAKE" || rho || T), DST || "s_pad", Nr)
/// ut = T XOR Expand(Extract(effective_PRS, DST || "OQUAKE" || rho || r), DST || "T_pad", Nt)
/// pk = BUA-sKEM.Combine(ut, rho); (k, ct) = BUA-sKEM.Encaps(pk)
/// prk_sk = Extract(effective_PRS, DST || "OQUAKE" || s || T || rho || pk || ct || k)
/// h = Expand(prk_sk, DST || "confirm", Nkc); key = Expand(prk_sk, DST || "key", Nkey)
/// return (ct, h), key, TH("OQUAKE", public_context, s, T, rho, ct, h)
/// ```
pub fn respond(
    io: std.Io,
    init_message: []const u8,
    password_related_string: []const u8,
    public_context: []const u8,
    secret_context: []const u8,
    target: anytype,
) errors.OquakeRespond!state_output.Result(ResponseState, @TypeOf(target)) {
    var result = state_output.localOrTarget(ResponseState, target, .zeroed);
    defer state_output.wipeOwned(&result);

    if (init_message.len != max_initiation2_message_len) return error.InvalidMessage;
    try checkContexts(public_context, secret_context);
    var effective_prs = effectivePrs(
        password_related_string,
        public_context,
        secret_context,
    );
    defer std.crypto.secureZero(u8, &effective_prs);
    const masked_secret = init_message[0..masked_secret_len];
    const masked_t = init_message[masked_secret_len..][0..MlBuaSkem1024.ut_length];
    const rho = init_message[masked_secret_len + masked_t.len ..];
    var nonce: [masked_secret_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &nonce);
    mask(&nonce, &effective_prs, rho, masked_t, "s_pad", masked_secret);
    var public_key_bytes: [MlBuaSkem1024.public_key_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &public_key_bytes);
    mask(
        public_key_bytes[0..MlBuaSkem1024.ut_length],
        &effective_prs,
        rho,
        &nonce,
        "T_pad",
        masked_t,
    );
    @memcpy(public_key_bytes[MlBuaSkem1024.ut_length..], rho);
    // Every correctly sized uniform key decodes to a canonical ML-KEM key.
    var public_key = try MlBuaSkem1024.PublicKey.fromBytes(&public_key_bytes);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&public_key));
    var encapsulated = try public_key.encaps(io);
    defer std.crypto.secureZero(u8, &encapsulated.shared_secret);
    var session_prk = sessionPrk(
        &effective_prs,
        masked_secret,
        masked_t,
        rho,
        &public_key_bytes,
        &encapsulated.ciphertext,
        &encapsulated.shared_secret,
    );
    defer std.crypto.secureZero(u8, &session_prk);
    var confirmation: [confirm_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &confirmation);
    HkdfSha256.expand(&confirmation, dst ++ "confirm", session_prk);
    const transcript_hash = try encoding.transcriptHash("OQUAKE", &.{
        public_context,
        masked_secret,
        masked_t,
        rho,
        &encapsulated.ciphertext,
        &confirmation,
    });
    // Commit the response after the final fallible operation.
    HkdfSha256.expand(&result.shared_secret, dst ++ "key", session_prk);
    result.transcript_hash = transcript_hash;
    @memcpy(
        result.response_message_bytes[0..MlBuaSkem1024.ciphertext_length],
        &encapsulated.ciphertext,
    );
    @memcpy(result.response_message_bytes[MlBuaSkem1024.ciphertext_length..], &confirmation);
    result.response_message_len = max_response2_message_len;
    return state_output.finish(&result);
}

/// PQPAKE-04 Section 6.3 `OQUAKE.Finish` outputs the session key and transcript hash.
/// Pass `null` to return an owned `FinishState`, or `*FinishState` to write it.
/// The destination must be disjoint from all inputs and is written only on success.
/// After retained-length validation, the initiator state is consumed and wiped on
/// success or error. Clear the output with `wipe` after use or abandonment.
/// Decapsulation or key confirmation failure completes with a fresh random key.
/// Secure entropy must be available for every well-formed attempt.
/// https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-6.3
///
/// ```text
/// (ct, h) = resp_msg; th = TH("OQUAKE", public_context, s, T, rho, ct, h)
/// try: k = BUA-sKEM.Decaps(ct, sk)
/// catch DecapsError: return random(Nkey), th
/// prk_sk = Extract(effective_PRS, DST || "OQUAKE" || s || T || rho || pk || ct || k)
/// h_expected = Expand(prk_sk, DST || "confirm", Nkc)
/// if h != h_expected: return random(Nkey), th
/// return Expand(prk_sk, DST || "key", Nkey), th
/// ```
pub fn finish(
    io: std.Io,
    initiator_state: *InitiatorState,
    response_message: []const u8,
    target: anytype,
) errors.OquakeFinish!state_output.Result(FinishState, @TypeOf(target)) {
    var result = state_output.localOrTarget(FinishState, target, .zeroed);
    defer state_output.wipeOwned(&result);

    if (initiator_state.initiation2_message_len != max_initiation2_message_len or
        initiator_state.public_context_len > max_public_context_len) return error.InvalidState;
    defer wipe(initiator_state);
    if (response_message.len != max_response2_message_len) return error.InvalidMessage;

    // Sample before verification so entropy failure is independent of its outcome.
    var fallback_key: [key_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &fallback_key);
    try io.randomSecure(&fallback_key);

    const masked_secret = initiator_state.initiation2_message_bytes[0..masked_secret_len];
    const message = &initiator_state.initiation2_message_bytes;
    const masked_t = message[masked_secret_len..][0..MlBuaSkem1024.ut_length];
    const rho = initiator_state.bua_public_key_bytes[MlBuaSkem1024.ut_length..];
    const ciphertext = response_message[0..MlBuaSkem1024.ciphertext_length];
    const confirmation = response_message[MlBuaSkem1024.ciphertext_length..][0..confirm_len];
    result.transcript_hash = try encoding.transcriptHash("OQUAKE", &.{
        initiator_state.public_context[0..initiator_state.public_context_len],
        masked_secret,
        masked_t,
        rho,
        ciphertext,
        confirmation,
    });
    var kem_secret: [MlBuaSkem1024.shared_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &kem_secret);
    {
        var secret_key: MlBuaSkem1024.SecretKey = undefined;
        defer std.crypto.secureZero(u8, std.mem.asBytes(&secret_key));
        MlBuaSkem1024.SecretKey.fromBytesInto(
            &initiator_state.kem_secret_seeded_sk_bytes,
            &secret_key,
        ) catch {
            result.shared_secret = fallback_key;
            return state_output.finish(&result);
        };
        secret_key.decapsInto(ciphertext, &kem_secret) catch {
            result.shared_secret = fallback_key;
            return state_output.finish(&result);
        };
    }
    var session_prk = sessionPrk(
        &initiator_state.effective_password_related_string,
        masked_secret,
        masked_t,
        rho,
        &initiator_state.bua_public_key_bytes,
        ciphertext,
        &kem_secret,
    );
    defer std.crypto.secureZero(u8, &session_prk);
    var expected_confirmation: [confirm_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &expected_confirmation);
    HkdfSha256.expand(&expected_confirmation, dst ++ "confirm", session_prk);
    if (!std.crypto.timing_safe.eql([confirm_len]u8, expected_confirmation, confirmation.*)) {
        result.shared_secret = fallback_key;
        return state_output.finish(&result);
    }
    HkdfSha256.expand(&result.shared_secret, dst ++ "key", session_prk);
    return state_output.finish(&result);
}

/// Section 6.1 `OQUAKE.Init` state. Its encoded key and effective PRS are secret.
/// `initiation2_message_bytes` holds `s`, `T`, and `rho`. The encoded public key
/// also contains `rho`. The effective PRS incorporates the secret context.
pub const InitiatorState = protocol_schema.OquakeInitiatorState;

/// Section 6.2 `OQUAKE.Respond` output. Owns the response message, transcript
/// hash, and secret session key. The augmented construction authenticates
/// the peer through password confirmation.
pub const ResponseState = protocol_schema.OquakeResponseState;

/// Owned Section 6.3 completion output; wipe the key after transfer or use.
pub const FinishState = protocol_schema.OquakeFinishState;

fn checkContexts(
    public_context: []const u8,
    secret_context: []const u8,
) errors.ContextTooLong!void {
    if (public_context.len > max_public_context_len or
        secret_context.len > max_secret_context_len) return error.ContextTooLong;
}

fn effectivePrs(
    password_related_string: []const u8,
    public_context: []const u8,
    secret_context: []const u8,
) [key_len]u8 {
    var extractor = HkdfSha256.extractInit(password_related_string);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&extractor));
    extractor.update(&dst);
    extractor.update("OQUAKE-context");
    for ([_][]const u8{ public_context, secret_context }) |context| {
        var prefix: [2]u8 = undefined;
        std.mem.writeInt(u16, &prefix, @intCast(context.len), .big);
        extractor.update(&prefix);
        extractor.update(context);
    }
    var context_prk: [HkdfSha256.prk_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &context_prk);
    extractor.final(&context_prk);
    var result: [key_len]u8 = undefined;
    HkdfSha256.expand(&result, dst ++ "effective_PRS", context_prk);
    return result;
}

fn mask(
    output: []u8,
    effective_prs: *const [key_len]u8,
    rho: []const u8,
    feistel_input: []const u8,
    comptime label: []const u8,
    input: []const u8,
) void {
    var extractor = HkdfSha256.extractInit(effective_prs);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&extractor));
    extractor.update(&dst);
    extractor.update("OQUAKE");
    extractor.update(rho);
    extractor.update(feistel_input);
    var mask_prk: [HkdfSha256.prk_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &mask_prk);
    extractor.final(&mask_prk);
    HkdfSha256.expand(output, dst ++ label, mask_prk);
    for (output, input) |*destination, source| destination.* ^= source;
}

fn sessionPrk(
    effective_prs: *const [key_len]u8,
    masked_secret: []const u8,
    masked_t: []const u8,
    rho: []const u8,
    public_key: []const u8,
    ciphertext: []const u8,
    kem_secret: []const u8,
) [HkdfSha256.prk_length]u8 {
    var extractor = HkdfSha256.extractInit(effective_prs);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&extractor));
    extractor.update(&dst);
    extractor.update("OQUAKE");
    extractor.update(masked_secret);
    extractor.update(masked_t);
    extractor.update(rho);
    extractor.update(public_key);
    extractor.update(ciphertext);
    extractor.update(kem_secret);
    return extractor.finalResult();
}

comptime {
    if (@import("builtin").is_test) {
        _ = @import("test_suites").oquake.Suite(effectivePrs, mask, sessionPrk);
    }
}
