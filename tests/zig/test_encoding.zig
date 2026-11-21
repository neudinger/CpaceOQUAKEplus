const std = @import("std");
const builtin = @import("builtin");
const encoding = @import("CpaceOQUAKEplus").encoding;

const max_session_identifier_len = encoding.max_session_identifier_len;
const max_identity_len = encoding.max_identity_len;
const max_public_context_len = encoding.max_public_context_len;
const encodePublicContext = encoding.encodePublicContext;
const transcriptHash = encoding.transcriptHash;

test "TH matches independently computed HMAC and frames fields unambiguously" {
    // Python 3 hashlib/hmac, using the Section 9.5.1 DST and Section 5 framing.
    var expected: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(
        &expected,
        "4561c612bfba7383f348632365f6b2a60f69a856a6751c60d1753680c9f6f74e",
    );
    const actual = try transcriptHash("CPace", &.{
        "context", &.{ 0, 1, 2 }, "",
    });
    try std.testing.expectEqualSlices(u8, &expected, &actual);
    const first = try transcriptHash("CPace", &.{ "a", "bc" });
    const second = try transcriptHash("CPace", &.{ "ab", "c" });
    const label = try transcriptHash("OQUAKE", &.{ "a", "bc" });
    try std.testing.expect(!std.mem.eql(u8, &first, &second));
    try std.testing.expect(!std.mem.eql(u8, &first, &label));
}

test "TH accepts the exact framing limit and rejects a larger field" {
    const maximum: [65535]u8 = @splat(0);
    const oversized: [65536]u8 = @splat(0);
    _ = try transcriptHash("test", &.{&maximum});
    try std.testing.expectError(
        error.LengthTooLarge,
        transcriptHash("test", &.{&oversized}),
    );
}

test "EncodePublicContext writes canonical length-prefixed fields" {
    var buffer: [23]u8 = undefined;
    if (builtin.mode == .debug) @memset(&buffer, 0);
    const encoded = try encodePublicContext(
        &buffer,
        "abc",
        "alice",
        "bob",
    );

    try std.testing.expectEqualSlices(u8, &.{
        0x00, 0x00, 0x00, 0x03, 'a',  'b',  'c',
        0x00, 0x00, 0x00, 0x05, 'a',  'l',  'i',
        'c',  'e',  0x00, 0x00, 0x00, 0x03, 'b',
        'o',  'b',
    }, encoded);
}

test "EncodePublicContext accepts empty fields" {
    var buffer: [12]u8 = undefined;
    if (builtin.mode == .debug) @memset(&buffer, 0xff);

    const encoded = try encodePublicContext(&buffer, "", "", "");

    try std.testing.expectEqualSlices(u8, &.{
        0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
    }, encoded);
}

test "EncodePublicContext accepts exact implementation maximums" {
    const session_identifier: [max_session_identifier_len]u8 = @splat('s');
    const client_identifier: [max_identity_len]u8 = @splat('u');
    const server_identifier: [max_identity_len]u8 = @splat('v');
    var buffer: [max_public_context_len]u8 = undefined;
    if (builtin.mode == .debug) @memset(&buffer, 0);

    const encoded = try encodePublicContext(
        &buffer,
        &session_identifier,
        &client_identifier,
        &server_identifier,
    );

    try std.testing.expectEqual(@as(usize, max_public_context_len), encoded.len);
    try std.testing.expectEqualSlices(u8, &.{ 0x00, 0x00, 0x00, 0x40 }, encoded[0..4]);

    const client_length_offset = 4 + max_session_identifier_len;
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0x00, 0x00, 0x00, 0x80 },
        encoded[client_length_offset..][0..4],
    );

    const server_length_offset = client_length_offset + 4 + max_identity_len;
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0x00, 0x00, 0x00, 0x80 },
        encoded[server_length_offset..][0..4],
    );
}

test "EncodePublicContext rejects fields over implementation maximums" {
    const too_long_session_identifier: [max_session_identifier_len + 1]u8 = @splat('s');
    const too_long_identity: [max_identity_len + 1]u8 = @splat('u');
    var buffer: [max_public_context_len + 1]u8 = undefined;

    try std.testing.expectError(
        error.SidTooLong,
        encodePublicContext(&buffer, &too_long_session_identifier, "", ""),
    );
    try std.testing.expectError(
        error.IdentityTooLong,
        encodePublicContext(&buffer, "", &too_long_identity, ""),
    );
    try std.testing.expectError(
        error.IdentityTooLong,
        encodePublicContext(&buffer, "", "", &too_long_identity),
    );
}
