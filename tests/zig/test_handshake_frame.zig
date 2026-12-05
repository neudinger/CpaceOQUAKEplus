//! FlatBuffers transport checks using draft-04 Appendix E.5.1 message bytes.

const std = @import("std");
const flatzz = @import("flatzz");
const protocol = @import("CpaceOQUAKEplus");
const exchange = @import("flatbuffer_exchange");
const test_packets = @import("test_packets");
const vector = @import("draft04_fixtures.zig").cpace_plus;

const HandshakeFrame = protocol.HandshakeFrame;
const LoginStart = protocol.LoginStart;
const Phase = protocol.Phase;
const frame_codec = protocol.handshake_frame;
const Sha256 = std.crypto.hash.sha2.Sha256;
const testing = std.testing;
const prefix_len = @sizeOf(u32);
const framing: flatzz.framing.Options = .{ .format = .size_prefixed, .boundary = .exact };

// Digests of the complete size-prefixed packets from the previous encoder.
const messages = [_]struct {
    phase: Phase,
    tag: u8,
    payload: []const u8,
    payload_len: usize,
    packet_sha256: []const u8,
}{
    .{
        .phase = .client_init,
        .tag = 1,
        .payload = &vector.msg1,
        .payload_len = protocol.cpace_oquake.client_start_len,
        .packet_sha256 = "3a4d51b259c3e5ac0b454f97e66e6de1a7a3ab0fe28bc1963037729eddbdedf9",
    },
    .{
        .phase = .server_respond,
        .tag = 2,
        .payload = &vector.msg2,
        .payload_len = protocol.cpace_oquake.server_response_len,
        .packet_sha256 = "eab345c2101f0669b12ad91441d23f3909e4c57e0cfffa49e8e5eee3036d659a",
    },
    .{
        .phase = .client_continue,
        .tag = 3,
        .payload = &vector.msg3,
        .payload_len = protocol.cpace_oquake.client_finish_len,
        .packet_sha256 = "049c3964a569ab2cb88311f86994b2069018af2b4442f647aab50858ceb48fc2",
    },
    .{
        .phase = .server_continue,
        .tag = 4,
        .payload = &vector.msg4,
        .payload_len = protocol.oquake_plus.challenge_len,
        .packet_sha256 = "ab59873dcc2c6d3e33848e48cbc150b16161ee4748e91f491b684e52b86d7a20",
    },
    .{
        .phase = .client_finish,
        .tag = 5,
        .payload = &vector.msg5,
        .payload_len = protocol.oquake_plus.final_response_len,
        .packet_sha256 = "b66eb2f38b91a8a02aa2af1e6adc89a6885026be29ab7b4490ada8cf2ed30947",
    },
};

// Independent FlatBuffers encoding of msg1 with the phase before the vector offset.
const init_frame = [_]u8{
    64, 0, 0, 0, // Size prefix.
    12, 0, 0, 0, // Root offset from this slot.
    8, 0, 12, 0, // Vtable length and table length.
    4, 0, 8, 0, // Offsets of phase and payload within the table.
    8, 0, 0, 0, // Signed offset back to the vtable.
    1, 0, 0, 0, // Phase and padding.
    4, 0, 0, 0, // Offset to the payload vector.
    34, 0, 0, 0, // Payload length.
} ++ vector.msg1 ++ [_]u8{ 0, 0 };

test "handshake frames preserve the wire encoding of all five Appendix E.5.1 messages" {
    var storage: frame_codec.PacketStorage = .{};
    inline for (messages) |message| {
        const packet = try frame_codec.encode(
            &storage.buffer,
            message.phase,
            message.payload[0..message.payload_len],
        );
        var digest: [Sha256.digest_length]u8 = undefined;
        Sha256.hash(packet, &digest, .{});
        try testing.expectEqualStrings(message.packet_sha256, &std.fmt.bytesToHex(digest, .lower));

        const table = try flatzz.Table.from(packet, .{ .options = framing });
        const view = try HandshakeFrame.read(table);
        try testing.expectEqual(message.tag, @backingInt(view.phase));

        const payload = try frame_codec.decode(packet, message.phase);
        try testing.expect(payload.ptr == packet[view.payload.?.payload_start..].ptr);
        try testing.expectEqualSlices(u8, message.payload, payload);
    }
}

test "handshake frames read an independently encoded table" {
    try testing.expectEqualSlices(u8, &vector.msg1, try frame_codec.decode(&init_frame, .client_init));
}

test "handshake frames reject mismatched, unspecified, and unknown phases" {
    const phases = [_]Phase{
        .unspecified,
        .client_init,
        .server_respond,
        .client_continue,
        .server_continue,
        .client_finish,
        @fromBackingInt(255),
    };
    var storage: frame_codec.PacketStorage = .{};
    inline for (messages) |message| {
        for (phases) |phase| {
            if (phase == message.phase) continue;
            const packet = try encodePacket(&storage.buffer, .{ .phase = phase, .payload = message.payload });
            try testing.expectError(error.InvalidFrame, frame_codec.decode(packet, message.phase));
        }
    }
}

test "handshake frames require the exact payload length for every phase" {
    const payload: [vector.msg2.len + 1]u8 = @splat(0);
    var storage: frame_codec.PacketStorage = .{};
    inline for (messages) |message| {
        for ([_]usize{ message.payload_len - 1, message.payload_len + 1 }) |len| {
            const packet = try encodePacket(&storage.buffer, .{
                .phase = message.phase,
                .payload = payload[0..len],
            });
            try testing.expectError(error.InvalidFrame, frame_codec.decode(packet, message.phase));
        }
    }
}

test "handshake frames reject all truncated prefixes and trailing bytes" {
    var storage: frame_codec.PacketStorage = .{};
    var packet: [frame_codec.max_packet_len + 1]u8 = undefined;
    inline for (messages) |message| {
        const frame = try frame_codec.encode(&storage.buffer, message.phase, message.payload[0..message.payload_len]);
        for (0..frame.len) |len| {
            try testing.expectError(error.InvalidFrame, frame_codec.decode(frame[0..len], message.phase));
        }

        @memcpy(packet[0..frame.len], frame);
        packet[frame.len] = 0;
        try testing.expectError(error.InvalidFrame, frame_codec.decode(packet[0 .. frame.len + 1], message.phase));
    }
}

test "handshake frames reject malformed tables and missing required fields" {
    var storage: frame_codec.PacketStorage = .{};
    var packet_buffer: [frame_codec.max_packet_len]u8 = undefined;
    inline for (messages) |message| {
        const frame = try frame_codec.encode(&storage.buffer, message.phase, message.payload[0..message.payload_len]);
        const table = try flatzz.Table.from(frame, .{ .options = framing });
        const view = try HandshakeFrame.read(table);
        const payload = view.payload.?;
        const packet = packet_buffer[0..frame.len];

        @memcpy(packet, frame);
        // Point the root offset into the header.
        @memset(packet[prefix_len..][0..flatzz.root_offset_size], 0);
        try testing.expectError(error.InvalidFrame, frame_codec.decode(packet, message.phase));

        @memcpy(packet, frame);
        const payload_slot = table.layout.vtable_start + flatzz.vtable_header_size +
            HandshakeFrame.fields.payload.wire_id * flatzz.vtable_entry_size;
        @memset(packet[payload_slot..][0..flatzz.vtable_entry_size], 0);
        try testing.expectError(error.InvalidFrame, frame_codec.decode(packet, message.phase));

        @memcpy(packet, frame);
        // Keep the frame boundary exact while dropping the last vector element.
        const truncated = packet[0 .. payload.payload_start + payload.element_count - 1];
        std.mem.writeInt(u32, truncated[0..prefix_len], @intCast(truncated.len - prefix_len), .little);
        try testing.expectError(error.InvalidFrame, frame_codec.decode(truncated, message.phase));
    }
}

test "handshake frames enforce the exact packet size limit" {
    const limit = frame_codec.max_packet_len;
    try testing.expectEqual(1744, limit);

    var storage: frame_codec.PacketStorage = .{};
    var packet: [limit + 1]u8 = undefined;
    inline for (messages) |message| {
        const frame = try frame_codec.encode(&storage.buffer, message.phase, message.payload[0..message.payload_len]);
        @memcpy(packet[0..frame.len], frame);
        @memset(packet[frame.len..], 0);

        // Count the padding in the prefix at each boundary.
        std.mem.writeInt(u32, packet[0..prefix_len], limit - prefix_len, .little);
        try testing.expectEqualSlices(u8, message.payload, try frame_codec.decode(packet[0..limit], message.phase));

        std.mem.writeInt(u32, packet[0..prefix_len], packet.len - prefix_len, .little);
        const table = try flatzz.Table.from(&packet, .{ .options = framing });
        try HandshakeFrame.verify(table, .{});
        try testing.expectError(error.InvalidFrame, frame_codec.decode(&packet, message.phase));
    }
}

test "the exchange stops at the first handoff on a truncated frame" {
    try test_packets.expectFirstPacketRejected(exchange.main, init_frame[0 .. init_frame.len - 1]);
}

test "LoginStart borrows a fixed salt and a bounded session identifier" {
    const salt: [33]u8 = @splat(0x35);
    const nonce: [65]u8 = @splat(0xA7);
    var storage: frame_codec.PacketStorage = .{};
    const cases = [_]struct { usize, usize, bool }{
        .{ 32, 0, true }, .{ 32, 64, true }, .{ 31, 16, false }, .{ 33, 16, false }, .{ 32, 65, false },
    };
    for (cases) |case| {
        const salt_len, const nonce_len, const accepted = case;
        const fields: LoginStart = .{
            .salt = salt[0..salt_len],
            .session_identifier = nonce[0..nonce_len],
            .server_identifier = "server",
        };
        const packet = try fields.serialize(&storage.buffer, .{});
        const result = frame_codec.decodeLoginStart(packet, "server");
        if (!accepted) {
            try testing.expectError(error.InvalidLoginStart, result);
            continue;
        }
        const decoded = try result;
        const view = try LoginStart.read(packet);
        try testing.expectEqualSlices(u8, salt[0..32], decoded.salt);
        try testing.expectEqualSlices(u8, nonce[0..nonce_len], decoded.session_identifier);
        try testing.expect(decoded.salt == packet[view.salt.?.payload_start..][0..32]);
        try testing.expect(
            decoded.session_identifier.ptr == packet[view.session_identifier.?.payload_start..].ptr,
        );
    }
}

test "LoginStart rejects truncated input and missing required fields" {
    const salt: [32]u8 = @splat(0x35);
    const fields: LoginStart = .{
        .salt = &salt,
        .session_identifier = &.{},
        .server_identifier = "server",
    };
    var storage: frame_codec.PacketStorage = .{};
    const packet = try fields.serialize(&storage.buffer, .{});
    const decode = frame_codec.decodeLoginStart;
    try testing.expectError(error.OutOfBounds, decode(packet[0..3], "server"));
    try testing.expectError(error.UnexpectedServerIdentifier, decode(packet, "another server"));

    const table = try flatzz.Table.from(packet, .root);
    var copy: [frame_codec.max_packet_len]u8 = undefined;
    const malformed = copy[0..packet.len];
    for (0..3) |field_index| {
        @memcpy(malformed, packet);
        // After the two u16 lengths, each vtable slot is a u16 field offset.
        const offset = table.layout.vtable_start + 4 + 2 * field_index;
        @memset(malformed[offset..][0..2], 0);
        try testing.expectError(error.MissingRequiredField, decode(malformed, "server"));
    }
}

fn encodePacket(storage: []align(flatzz.storage_alignment) u8, frame: HandshakeFrame) ![]const u8 {
    var builder = flatzz.Builder.init(storage);
    const root = try HandshakeFrame.Schema.create(&builder, frame, .{ .force_defaults = true });
    return try builder.finish(root, .size_prefixed);
}
