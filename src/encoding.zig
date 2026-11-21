//! Public-context encoding helpers for the CPaceOQUAKE+ draft implementation.
//!
//! This module implements the public-context byte encoding shared by the
//! CPace, OQUAKE, and OQUAKE+ protocol states. It does not contain
//! cryptographic protocol state or key material.
//! The fixed maximum sizes below are this implementation's stack-buffer
//! profile, not limits imposed by the draft.
//!
//! PQPAKE draft-04 Appendix C.1 specifies:
//!
//! ```text
//! EncodePublicContext(sid, U, S):
//!   return int_to_bytes(len(sid), 4) || sid ||
//!          int_to_bytes(len(U), 4) || U ||
//!          int_to_bytes(len(S), 4) || S
//! ```
//!
//! `encodePublicContext` preserves this encoding and returns a borrowed view
//! into caller storage. `transcriptHash` implements Section 5's HKDF-SHA-256
//! transcript binding with two-byte length prefixes, without concatenation
//! allocations. These encodings are distinct from CPace's LEB128 `lv_cat`.
//!
//! https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#appendix-C.1
//! https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-5

const std = @import("std");
const errors = @import("error.zig");

const context_prefix_len = @sizeOf(u32);
const context_overhead = 3 * context_prefix_len;

/// Maximum accepted `sid` byte length for this implementation's fixed stack
/// buffers; draft-04 Appendix C.1 does not impose this local limit.
///
/// https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#appendix-C.1
pub const max_session_identifier_len = 64;

/// Maximum accepted `U` or `S` identity byte length for this implementation's
/// fixed stack buffers; draft-04 Appendix C.1 does not impose this local limit.
///
/// https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#appendix-C.1
pub const max_identity_len = 128;

/// Maximum encoded byte length for this bounded implementation of draft-04
/// `EncodePublicContext(sid, U, S)`.
///
/// https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#appendix-C.1
pub const max_public_context_len: usize =
    context_overhead + max_session_identifier_len + 2 * max_identity_len;

/// Caller-owned storage for one public context at the local capacity limit.
/// https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#appendix-C.1
pub const PublicContextStorage = [max_public_context_len]u8;

/// Implements bounded PQPAKE draft-04 Appendix C.1
/// `EncodePublicContext(sid, U, S)`.
///
/// Wire format:
/// `uint32_be(len(sid)) || sid || uint32_be(len(U)) || U ||
/// uint32_be(len(S)) || S`.
///
/// The accepted field lengths are local fixed-buffer limits, not limits
/// imposed by the draft.
///
/// https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#appendix-C.1
///
/// Example:
///
/// ```zig
/// const std = @import("std");
/// const encoding = @import("encoding.zig");
///
/// var out: [23]u8 = undefined;
/// const encoded = try encoding.encodePublicContext(&out, "abc", "alice", "bob");
/// try std.testing.expectEqual(@as(usize, 23), encoded.len);
/// ```
pub fn encodePublicContext(
    out_buffer: []u8,
    session_identifier: []const u8,
    client_identifier: []const u8,
    server_identifier: []const u8,
) errors.EncodePublicContext![]const u8 {
    if (session_identifier.len > max_session_identifier_len) return error.SidTooLong;
    if (client_identifier.len > max_identity_len or server_identifier.len > max_identity_len) {
        return error.IdentityTooLong;
    }

    const needed = context_overhead + session_identifier.len +
        client_identifier.len + server_identifier.len;
    if (out_buffer.len < needed) return error.BufferTooSmall;

    // Emit each `four_byte_length || field` in Appendix C.1 order.
    var remaining = out_buffer;
    for ([_][]const u8{ session_identifier, client_identifier, server_identifier }) |field| {
        std.mem.writeInt(u32, remaining[0..context_prefix_len], @intCast(field.len), .big);
        @memcpy(remaining[context_prefix_len..][0..field.len], field);
        remaining = remaining[context_prefix_len + field.len ..];
    }

    return out_buffer[0..needed];
}

/// Section 5 `TH(label, fields...)` with HKDF-SHA-256:
/// `Extract(DST || "TH-" || label, lv_encode(f_1) || ... || lv_encode(f_n))`.
/// Each field must fit its two-byte length prefix. Input slices are borrowed
/// only for this call; the returned hash is owned by the caller.
pub fn transcriptHash(
    comptime label: []const u8,
    fields: []const []const u8,
) errors.LengthTooLarge![32]u8 {
    const domain_separation_tag = @import("verifiers.zig").domain_separation_tag;

    for (fields) |field| {
        if (field.len > std.math.maxInt(u16)) return error.LengthTooLarge;
    }
    const salt = domain_separation_tag ++ ("TH-" ++ label);
    var extractor = std.crypto.auth.hmac.sha2.HmacSha256.init(salt);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&extractor));
    for (fields) |field| {
        var prefix: [2]u8 = undefined;
        std.mem.writeInt(u16, &prefix, @intCast(field.len), .big);
        extractor.update(&prefix);
        extractor.update(field);
    }
    return extractor.finalResult();
}
