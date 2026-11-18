//! Length-value encodings used by CPaceOQUAKE+.
//!
//! This module implements two distinct byte-string formats; they are not
//! interchangeable:
//!
//! - PQPAKE draft-04 Section 3.1 `lv_encode` / `lv_decode`: a two-byte,
//!   big-endian length prefix followed by one value. `decode` returns the
//!   consumed length so a protocol parser can require exact message
//!   consumption, as draft-04 does in Appendix C.
//! - CPace draft-21 `lv_cat`: concatenation of fields, where each field is
//!   prefixed with the CPace `prepend_len` variable-length, little-endian
//!   base-128 (LEB128) length encoding. This is used inside CPace hashing;
//!   it is not PQPAKE's two-byte `lv_encode` wire framing.
//!
//! Pseudocode-to-code mapping:
//!
//! ```text
//! PQPAKE: lv_encode(value) = uint16_be(len(value)) || value
//!          lv_decode(encoded) = encoded[2 .. 2 + uint16_be(encoded[0..2])]
//! CPace:  for arg in args: result += prepend_len(arg)
//! ```
//!
//! `encode` and `decode` implement the PQPAKE lines. `catSize` computes the
//! allocation-free output size for the CPace line, and `catInto` writes each
//! minimal LEB128 prefix followed by its field. The bounds and exact-length
//! checks prevent ambiguous or truncated protocol framing; these utilities do
//! not authenticate input.
//!
//! Draft references:
//!
//! - https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-3.1
//! - https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#appendix-C.4
//! - https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#appendix-C
//! - https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-cpace-21#section-6.3
//! - https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-cpace-21#appendix-A.1.1
//! - https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-cpace-21#appendix-A.1.3
//!
//! Example module usage:
//!
//! ```zig
//! const LengthValue = @import("length_value.zig");
//!
//! var out: [8]u8 = undefined;
//! const encoded = try LengthValue.encode(&out, "abc");
//! const decoded = try LengthValue.decode(encoded);
//! ```

const std = @import("std");
const errors = @import("error.zig");
const cpace_length = @import("cpace_length.zig");

/// Implements PQPAKE draft-04 Section 3.1 `lv_encode`.
///
/// https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-3.1
///
/// Wire format: `uint16_be(len(value)) || value`.
/// `LengthTooLarge` enforces the two-byte length domain before the checked
/// output-size calculation, and `BufferTooSmall` avoids partial output.
///
/// Example:
///
/// ```zig
/// var out: [5]u8 = undefined;
/// const encoded = try LengthValue.encode(&out, &.{ 0x00, 0x01, 0x02 });
/// try std.testing.expectEqualSlices(u8, &.{ 0x00, 0x03, 0x00, 0x01, 0x02 }, encoded);
/// ```
pub fn encode(out: []u8, value: []const u8) errors.EncodeLengthValue![]u8 {
    if (value.len > std.math.maxInt(u16)) return error.LengthTooLarge;

    const encoded_len = 2 + value.len;
    if (out.len < encoded_len) return error.BufferTooSmall;

    std.mem.writeInt(u16, out[0..2], @intCast(value.len), .big);
    @memcpy(out[2..encoded_len], value);
    return out[0..encoded_len];
}

/// Parses one PQPAKE draft-04 Section 3.1 `lv_decode` item.
///
/// https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-3.1
///
/// Wire format: parse `uint16_be(value_len) || value`, and reject truncated
/// input when the encoded length is larger than the available bytes.
///
/// This parser returns the first LV item and the number of consumed bytes.
/// Callers that validate a complete draft message must additionally check that
/// `decoded.consumed == encoded.len`; that equality supplies the draft's
/// requirement that the encoded length match all remaining bytes. Returning a
/// slice avoids copying message data and does not alter its lifetime.
///
/// Example:
///
/// ```zig
/// const decoded = try LengthValue.decode(&.{ 0x00, 0x03, 0x00, 0x01, 0x02 });
/// try std.testing.expectEqualSlices(u8, &.{ 0x00, 0x01, 0x02 }, decoded.value);
/// ```
pub fn decode(encoded: []const u8) errors.DecodeLengthValue!struct {
    value: []const u8,
    consumed: usize,
} {
    if (encoded.len < 2) return error.TruncatedLength;

    const value_len = (@as(usize, encoded[0]) << 8) | @as(usize, encoded[1]);
    const consumed = 2 + value_len;
    if (encoded.len < consumed) return error.LengthMismatch;

    return .{
        .value = encoded[2..consumed],
        .consumed = consumed,
    };
}

/// Returns the output size for CPace draft-21 `lv_cat`.
///
/// https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-cpace-21#appendix-A.1.1
/// https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-cpace-21#appendix-A.1.3
///
/// Shares the minimal prefix size calculation with encoding.
///
/// Example:
///
/// ```zig
/// const needed = LengthValue.catSize(&.{ "A", "BC" });
/// try std.testing.expectEqual(@as(usize, 5), needed);
/// ```
pub fn catSize(fields: []const []const u8) usize {
    var size: usize = 0;
    for (fields) |field| size += cpace_length.prefixLen(field.len) + field.len;
    return size;
}

/// Implements CPace draft-21 `lv_cat` and its `prepend_len` dependency.
///
/// https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-cpace-21#appendix-A.1.1
/// https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-cpace-21#appendix-A.1.3
///
/// Wire format: for each field, write CPace `prepend_len(field.len)` followed
/// by the field bytes. The length prefix uses variable-length base-128
/// encoding with continuation bits. Emitting least-significant groups until
/// no significant bits remain produces the draft's minimal LEB128 form.
///
/// Example:
///
/// ```zig
/// var out: [5]u8 = undefined;
/// const encoded = try LengthValue.catInto(&out, &.{ "A", "BC" });
/// try std.testing.expectEqualSlices(u8, &.{ 0x01, 'A', 0x02, 'B', 'C' }, encoded);
/// ```
pub fn catInto(out: []u8, fields: []const []const u8) errors.BufferTooSmall![]u8 {
    const needed = catSize(fields);
    if (out.len < needed) return error.BufferTooSmall;

    var offset: usize = 0;

    for (fields) |field| {
        offset += cpace_length.writePrefix(out[offset..], field.len).len;
        @memcpy(out[offset .. offset + field.len], field);
        offset += field.len;
    }

    return out[0..offset];
}
