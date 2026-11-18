const std = @import("std");
const builtin = @import("builtin");
const length_value = @import("CpaceOQUAKEplus").length_value;

const encode = length_value.encode;
const decode = length_value.decode;
const catSize = length_value.catSize;
const catInto = length_value.catInto;

// CPace draft-21 Appendix A.1.4 publishes this exact lv_cat test vector:
// https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-cpace-21#appendix-A.1.4
test "CPace lv_cat matches the draft-21 test vector" {
    const fields = [_][]const u8{ "1234", "5", "", "678" };
    var out: [16]u8 = undefined;
    if (builtin.mode == .debug) @memset(&out, 0);
    const encoded = try catInto(&out, &fields);

    try std.testing.expectEqualSlices(
        u8,
        &.{ 0x04, '1', '2', '3', '4', 0x01, '5', 0x00, 0x03, '6', '7', '8' },
        encoded,
    );
}

// Empty-field framing exercises the zero-length prepend_len case from
// https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-cpace-21#appendix-A.1.2
test "CPace lv_cat encodes empty and non-empty fields" {
    const fields = [_][]const u8{ "", "A", "BC" };
    var out: [16]u8 = undefined;
    if (builtin.mode == .debug) @memset(&out, 0);
    const encoded = try catInto(&out, &fields);

    try std.testing.expectEqualSlices(
        u8,
        &.{ 0x00, 0x01, 'A', 0x02, 'B', 'C' },
        encoded,
    );
}

test "CPace lv_cat size helper counts prepend_len prefixes" {
    try std.testing.expectEqual(@as(usize, 5), catSize(&.{ "A", "BC" }));
}

test "CPace lv_cat encodes empty input as zero bytes" {
    const fields = [_][]const u8{};
    var out: [1]u8 = undefined;
    if (builtin.mode == .debug) @memset(&out, 0);
    const encoded = try catInto(&out, &fields);

    try std.testing.expectEqual(@as(usize, 0), encoded.len);
}

// The 128-byte boundary is the first multi-byte LEB128 test vector in
// https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-cpace-21#appendix-A.1.2
test "CPace lv_cat encodes multi-byte length" {
    const input_len = 130;
    var input: [input_len]u8 = undefined;
    if (builtin.mode == .debug) @memset(&input, 0);
    @memset(&input, 0xaa);
    const fields = [_][]const u8{input[0..]};
    var out: [256]u8 = undefined;
    if (builtin.mode == .debug) @memset(&out, 0);

    const encoded = try catInto(&out, &fields);

    try std.testing.expectEqual(@as(usize, 132), encoded.len);
    try std.testing.expectEqual(@as(u8, 0x82), encoded[0]);
    try std.testing.expectEqual(@as(u8, 0x01), encoded[1]);
    for (encoded[2..]) |byte| {
        try std.testing.expectEqual(@as(u8, 0xaa), byte);
    }
}

// These paired boundary checks ensure canonical one-byte versus two-byte
// prefixes as specified in CPace draft-21 Section 6.3:
// https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-cpace-21#section-6.3
test "CPace lv_cat encodes 127 and 128 byte length boundaries" {
    const field_127: [127]u8 = @splat(0x7a);
    const field_128: [128]u8 = @splat(0x80);
    const fields = [_][]const u8{ &field_127, &field_128 };
    var out: [1 + field_127.len + 2 + field_128.len]u8 = undefined;
    if (builtin.mode == .debug) @memset(&out, 0);

    const encoded = try catInto(&out, &fields);

    try std.testing.expectEqual(@as(usize, out.len), encoded.len);
    try std.testing.expectEqual(@as(u8, 0x7f), encoded[0]);
    try std.testing.expectEqualSlices(u8, &field_127, encoded[1..][0..field_127.len]);

    const second_prefix_offset = 1 + field_127.len;
    try std.testing.expectEqual(@as(u8, 0x80), encoded[second_prefix_offset]);
    try std.testing.expectEqual(@as(u8, 0x01), encoded[second_prefix_offset + 1]);
    try std.testing.expectEqualSlices(
        u8,
        &field_128,
        encoded[second_prefix_offset + 2 ..][0..field_128.len],
    );
}

test "CPace lv_cat rejects undersized output" {
    var out = [_]u8{0xaa};
    try std.testing.expectError(error.BufferTooSmall, catInto(&out, &.{"AB"}));
    try std.testing.expectEqual(0xaa, out[0]);
}

// PQPAKE draft-04 Section 3.1 supplies this encode/decode example and requires
// malformed length declarations to fail:
// https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-3.1
test "draft lv_encode and lv_decode use two-byte big-endian length" {
    var out: [8]u8 = undefined;
    if (builtin.mode == .debug) @memset(&out, 0);
    const encoded = try encode(&out, &.{ 0x00, 0x01, 0x02 });

    try std.testing.expectEqualSlices(u8, &.{ 0x00, 0x03, 0x00, 0x01, 0x02 }, encoded);

    const decoded = try decode(encoded);
    try std.testing.expectEqual(@as(usize, encoded.len), decoded.consumed);
    try std.testing.expectEqualSlices(u8, &.{ 0x00, 0x01, 0x02 }, decoded.value);
}

test "draft lv_encode and lv_decode accept zero-length values" {
    var out: [2]u8 = undefined;
    if (builtin.mode == .debug) @memset(&out, 0xff);

    const encoded = try encode(&out, "");
    try std.testing.expectEqualSlices(u8, &.{ 0x00, 0x00 }, encoded);

    const decoded = try decode(encoded);
    try std.testing.expectEqual(@as(usize, 2), decoded.consumed);
    try std.testing.expectEqual(@as(usize, 0), decoded.value.len);
}

test "draft lv_encode rejects oversized values and undersized output" {
    const too_long_len = @as(usize, std.math.maxInt(u16)) + 1;
    var too_long_value: [too_long_len]u8 = undefined;
    var out: [4]u8 = undefined;

    try std.testing.expectError(error.LengthTooLarge, encode(&out, &too_long_value));
    try std.testing.expectError(error.BufferTooSmall, encode(&out, "abc"));
}

test "draft lv_decode rejects truncated length" {
    try std.testing.expectError(error.TruncatedLength, decode(&.{0x00}));
}

test "draft lv_decode rejects truncated value" {
    try std.testing.expectError(error.LengthMismatch, decode(&.{ 0xff, 0xff, 0x00 }));
}

test "draft lv_decode returns first item and consumed byte count" {
    // Protocol callers compare `consumed` with their full message length to
    // realize draft-04's exact-remaining-bytes rule without changing this
    // one-item parser's API.
    const decoded = try decode(&.{ 0x00, 0x01, 'A', 'B' });

    try std.testing.expectEqualSlices(u8, "A", decoded.value);
    try std.testing.expectEqual(@as(usize, 3), decoded.consumed);
}
