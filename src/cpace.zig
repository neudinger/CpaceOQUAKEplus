//! CPACE-X25519-SHA512 stage of PQPAKE draft-04 Appendix B and Section 9.5.1.
//!
//! `InitiatorState` owns `(ya, Ya)` and a public context digest.
//! `ResponseState` owns `(Yb, ISK)`. `finish` produces the initiator's 64-byte ISK.
//! The composition computes the separate transcript hash with
//! `encoding.transcriptHash("CPace", ...)`.
//! Public context is CPace's `sid`; secret context is its confidential `CI`.
//! `finish` consumes initiator state on success and failure. Callers must wipe
//! unfinished state and responder state with `wipe`, and clear the ISK after use.
//!
//! CPace-21 Sections 8.1 and 8.2 define the generator and RFC 7748 X25519
//! multiplication. Non-canonical u coordinates are accepted as RFC 7748
//! requires; low-order results abort with `InvalidMessage`. Public context
//! is limited to `encoding.max_public_context_len`, an implementation bound.
//!
//! https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#appendix-B
//! https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-9.5.1
//! https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-cpace-21#section-8.2

const std = @import("std");
const errors = @import("error.zig");
const cpace_length = @import("cpace_length.zig");
const encoding = @import("encoding.zig");
const state_output = @import("output.zig");
const protocol_schema = @import("protocol_schema");

/// Clears owned CPace state, including secrets and liveness.
pub const wipe = @import("wipe.zig").wipe;

const Curve25519 = std.crypto.ecc.Curve25519;
const Sha256 = std.crypto.hash.sha2.Sha256;
const Sha512 = std.crypto.hash.sha2.Sha512;

pub const suite_name = "CPACE-X25519-SHA512";
pub const group_domain_separation_identifier = "CPace255";
pub const point_len = 32;
/// Full SHA-512 intermediate key; distinct from the final 32-byte PAKE key.
pub const key_len = Sha512.digest_length;

/// PQPAKE-04 Appendix B.1 `CPace.Init`. Samples exactly 32 bytes for `ya`
/// from the supplied I/O. The state contains the public point `Ya`.
/// Pass `null` to return an owned `InitiatorState`, or `*InitiatorState` to write it.
/// The destination must be disjoint from all inputs and is untouched on error.
/// Clear the state with `wipe` after use or abandonment.
/// https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#appendix-B.1
///
/// ```text
/// g = G.calculate_generator(H, PRS, secret_context, public_context)
/// ya = G.sample_scalar()
/// Ya = G.scalar_mult(ya, g)
/// return State(ya, Ya), Ya
/// ```
pub fn init(
    io: std.Io,
    password_related_string: []const u8,
    public_context: []const u8,
    secret_context: []const u8,
    target: anytype,
) errors.CpaceStart!state_output.Result(InitiatorState, @TypeOf(target)) {
    var result = state_output.localOrTarget(InitiatorState, target, .zeroed);
    defer state_output.wipeOwned(&result);

    if (public_context.len > encoding.max_public_context_len) return error.BufferTooSmall;
    const public_context_digest = hashPublicContext(public_context);
    var generator = calculateGenerator(password_related_string, public_context, secret_context);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&generator));
    var scalar: [point_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &scalar);
    try io.randomSecure(&scalar);
    try multiply(&scalar, generator.toBytes(), &result.public_point_Ya);
    result.discrete_logarithm_ya = scalar;
    result.public_context_digest = public_context_digest;
    result.is_live = true;
    return state_output.finish(&result);
}

/// PQPAKE-04 Appendix B.2 `CPace.Respond`. The state owns the public point `Yb`
/// and the responder's ISK. The composition computes the transcript hash.
/// Pass `null` to return an owned `ResponseState`, or `*ResponseState` to write it.
/// The destination must be disjoint from all inputs and is untouched on error.
/// Clear the state with `wipe` after use.
/// https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#appendix-B.2
///
/// ```text
/// g = G.calculate_generator(H, PRS, secret_context, public_context)
/// yb = G.sample_scalar()
/// Yb = G.scalar_mult(yb, g)
/// K = G.scalar_mult_vfy(yb, Ya)
/// if K == G.I: raise CPaceError
/// ISK = H.hash(lv_cat(G.DSI || "_ISK", public_context, K)
///              || transcript_ir(Ya, "", Yb, ""))
/// th = TH("CPace", public_context, Ya, Yb)  # calculated by the composition
/// return ISK, Yb, th
/// ```
pub fn respond(
    io: std.Io,
    public_point_Ya: [point_len]u8,
    verifier: []const u8,
    public_context: []const u8,
    secret_context: []const u8,
    target: anytype,
) errors.CpaceStart!state_output.Result(ResponseState, @TypeOf(target)) {
    var result = state_output.localOrTarget(ResponseState, target, .zeroed);
    defer state_output.wipeOwned(&result);

    if (public_context.len > encoding.max_public_context_len) return error.BufferTooSmall;
    var generator = calculateGenerator(verifier, public_context, secret_context);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&generator));
    var scalar: [point_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &scalar);
    try io.randomSecure(&scalar);
    var responder_point: [point_len]u8 = undefined;
    try multiply(&scalar, generator.toBytes(), &responder_point);
    var shared: [point_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &shared);
    try multiply(&scalar, public_point_Ya, &shared);
    // Commit the response only after the peer point passes validation.
    result.public_point_Yb = responder_point;
    deriveKey(
        public_context,
        &shared,
        &public_point_Ya,
        &result.public_point_Yb,
        &result.established_shared_secret_ISK,
    );
    return state_output.finish(&result);
}

/// PQPAKE-04 Appendix B.3: validate `Yb`, compute `K = X25519(ya, Yb)`,
/// reject a neutral result, and produce the full ISK. Consumes live state on
/// success and failure, enforcing CPace-21 Section 10.9 scalar non-reuse.
/// An in-bounds public context that differs from initiation returns `ContextMismatch`.
/// The composition must retain `Ya` before this call for its TH calculation.
/// Pass `null` to return the ISK as `[key_len]u8`, or `*[key_len]u8` to write it.
/// The destination must be disjoint from all inputs and is written only on success.
/// Wipe the ISK with `std.crypto.secureZero` after use in either form.
/// https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#appendix-B.3
pub fn finish(
    initiator_state: *InitiatorState,
    public_point_Yb: *const [point_len]u8,
    public_context: []const u8,
    target: anytype,
) errors.CpaceFinish!state_output.Result([key_len]u8, @TypeOf(target)) {
    var result = state_output.localOrTarget([key_len]u8, target, .uninitialized);
    defer state_output.wipeOwned(&result);

    if (!initiator_state.is_live) return error.InvalidState;
    defer wipe(initiator_state);
    if (public_context.len > encoding.max_public_context_len) return error.BufferTooSmall;
    const public_context_digest = hashPublicContext(public_context);
    if (!std.mem.eql(u8, &initiator_state.public_context_digest, &public_context_digest))
        return error.ContextMismatch;
    var shared: [point_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &shared);
    try multiply(&initiator_state.discrete_logarithm_ya, public_point_Yb.*, &shared);
    deriveKey(
        public_context,
        &shared,
        &initiator_state.public_point_Ya,
        public_point_Yb,
        result[0..],
    );
    return state_output.finish(&result);
}

/// Initiator state for PQPAKE-04 Appendix B.1. Owns the secret scalar `ya`.
/// The public context digest is for the local state check in `finish`.
/// Do not copy live state. `finish` consumes this instance and clears its secrets.
pub const InitiatorState = protocol_schema.CpaceInitiatorState;

/// Responder state for PQPAKE-04 Appendix B.2. Owns the secret ISK.
pub const ResponseState = protocol_schema.CpaceResponseState;

/// Hashes CPace `lv_cat` fields using unsigned base-128 length prefixes.
fn hashFields(hasher: *Sha512, fields: []const []const u8) void {
    var prefix_buffer: [cpace_length.max_prefix_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &prefix_buffer);
    for (fields) |field| {
        hasher.update(cpace_length.writePrefix(&prefix_buffer, field.len));
        hasher.update(field);
    }
}

/// CPace-21 Sections 8.1 and 8.2 `calculate_generator` for G_X25519.
///
/// ```text
/// len_zpad = max(0, 128 - 1 - len(prepend_len(PRS)) - len(prepend_len(DSI)))
/// gen_str = lv_cat(DSI, PRS, zero_bytes(len_zpad), CI, sid)
/// gen_str_hash = SHA512(gen_str)[0:32]
/// generator = Elligator2(decodeUCoordinate(gen_str_hash, 255)).u
/// ```
/// `Fe.fromBytes` implements RFC 7748's little-endian decode and top-bit mask;
/// the standard-library Elligator2 map uses Curve25519's required Z = 2.
fn calculateGenerator(
    password_related_string: []const u8,
    public_context: []const u8,
    secret_context: []const u8,
) Curve25519 {
    var zero_pad_len: usize = Sha512.block_length - 1;
    for ([_][]const u8{ group_domain_separation_identifier, password_related_string }) |field| {
        zero_pad_len -|= field.len;
        zero_pad_len -|= cpace_length.prefixLen(field.len);
    }
    const zero_padding: [Sha512.block_length]u8 = @splat(0);
    var hasher = Sha512.init(.{});
    defer std.crypto.secureZero(u8, std.mem.asBytes(&hasher));
    hashFields(&hasher, &.{
        group_domain_separation_identifier,
        password_related_string,
        zero_padding[0..zero_pad_len],
        secret_context,
        public_context,
    });
    var digest: [Sha512.digest_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &digest);
    hasher.final(&digest);
    var field = Curve25519.Fe.fromBytes(digest[0..point_len].*);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&field));
    return Curve25519.elligator2(field);
}

/// RFC 7748 X25519, including clamping and rejection of the all-zero result.
fn multiply(
    scalar: *const [point_len]u8,
    point: [point_len]u8,
    output: *[point_len]u8,
) errors.InvalidMessage!void {
    var shared = Curve25519.fromBytes(point).clampedMul(scalar.*) catch
        return error.InvalidMessage;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&shared));
    output.* = shared.toBytes();
}

/// PQPAKE-04 Appendix B ISK, including both empty associated-data fields.
///
/// ```text
/// ISK = SHA512(lv_cat(DSI || "_ISK", public_context, K)
///              || transcript_ir(Ya, "", Yb, ""))
/// transcript_ir(Ya, "", Yb, "") = lv_cat(Ya, "", Yb, "")
/// ```
fn deriveKey(
    public_context: []const u8,
    shared_point: *const [point_len]u8,
    public_point_Ya: *const [point_len]u8,
    public_point_Yb: *const [point_len]u8,
    output: *[key_len]u8,
) void {
    var hasher = Sha512.init(.{});
    defer std.crypto.secureZero(u8, std.mem.asBytes(&hasher));
    hashFields(&hasher, &.{
        group_domain_separation_identifier ++ "_ISK",
        public_context,
        shared_point,
        public_point_Ya,
        "",
        public_point_Yb,
        "",
    });
    hasher.final(output);
}

/// Hashes the public context for the local state check in `finish`.
fn hashPublicContext(public_context: []const u8) [Sha256.digest_length]u8 {
    var digest: [Sha256.digest_length]u8 = undefined;
    Sha256.hash(public_context, &digest, .{});
    return digest;
}

comptime {
    if (@import("builtin").is_test) {
        _ = @import("test_suites").cpace.Suite(calculateGenerator, multiply, hashPublicContext);
    }
}
