//! FlatBuffers transport for draft-04 Appendix C.5 login messages and §8.1.1.2 salt delivery.
//! Keep the encoded output alive until transport copies it. Decoded fields
//! borrow their input and are valid until that storage is overwritten.
//! https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#appendix-C.5

const std = @import("std");
const flatzz = @import("flatzz");
const handshake_schema = @import("handshake_schema");
const cpace_oquake = @import("cpace_oquake.zig");
const encoding = @import("encoding.zig");
const errors = @import("error.zig");
const oquake_plus = @import("oquake_plus.zig");
const verifiers = @import("verifiers.zig");

const HandshakeFrame = handshake_schema.HandshakeFrame;
const LoginStart = handshake_schema.LoginStart;
const Phase = handshake_schema.Phase;

/// Writable slice of caller-owned bytes aligned for packet encoding.
pub const PacketOutput = []align(flatzz.storage_alignment) u8;

/// Caller-owned aligned storage for one complete size-prefixed login packet.
pub const PacketStorage = flatzz.storage.Storage(
    HandshakeFrame.Schema,
    .{ .payload = cpace_oquake.server_response_len },
    .{ .finish = .size_prefixed },
);

/// Local capacity bound including the FlatBuffers framing and size prefix.
pub const max_packet_len: usize = @sizeOf(@FieldType(PacketStorage, "buffer"));

/// Encodes one complete login message. The returned packet borrows output.
pub fn encode(
    output: PacketOutput,
    comptime phase: Phase,
    payload: *const [payloadLen(phase)]u8,
) errors.EncodeFrame![]const u8 {
    var builder = flatzz.Builder.init(output);
    const frame: HandshakeFrame = .{ .phase = phase, .payload = payload };
    const root = try HandshakeFrame.Schema.create(&builder, frame, .{});
    return builder.finish(root, .size_prefixed);
}

/// Appendix C.5 payload size for a login phase.
pub fn payloadLen(comptime phase: Phase) usize {
    return switch (phase) {
        .client_init => cpace_oquake.client_start_len,
        .server_respond => cpace_oquake.server_response_len,
        .client_continue => cpace_oquake.client_finish_len,
        .server_continue => oquake_plus.challenge_len,
        .client_finish => oquake_plus.final_response_len,
        else => @compileError("expected an authentication phase"),
    };
}

/// Verifies the exact size-prefixed frame and borrows its expected C.5 payload.
pub fn decode(packet: []const u8, comptime phase: Phase) errors.InvalidFrame![]const u8 {
    const payload_len = comptime payloadLen(phase);
    if (packet.len > max_packet_len) return error.InvalidFrame;
    const table = flatzz.Table.from(packet, .{
        .options = .{ .format = .size_prefixed, .boundary = .exact },
    }) catch return error.InvalidFrame;
    HandshakeFrame.verify(table, .{}) catch return error.InvalidFrame;
    const view = HandshakeFrame.read(table) catch return error.InvalidFrame;
    const payload = view.payload orelse return error.InvalidFrame;
    if (view.phase != phase or payload.element_count != payload_len) return error.InvalidFrame;
    return payload.bytes[payload.payload_start..][0..payload_len];
}

/// Checks the application preflight against the configured server identifier.
/// The salt and session identifier borrow the ordinary FlatBuffer packet.
/// https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-8.1.1.2
pub fn decodeLoginStart(packet: []const u8, expected_server_id: []const u8) !struct {
    salt: *const verifiers.RegistrationSalt,
    session_identifier: []const u8,
} {
    const table = try flatzz.Table.from(packet, .root);
    try LoginStart.verify(table, .{});
    const view = try LoginStart.read(table);
    const salt = view.salt orelse return error.InvalidLoginStart;
    const nonce = view.session_identifier orelse return error.InvalidLoginStart;
    const server = view.server_identifier orelse return error.InvalidLoginStart;
    if (salt.element_count != verifiers.salt_len or
        nonce.element_count > encoding.max_session_identifier_len)
        return error.InvalidLoginStart;
    if (!std.mem.eql(u8, server, expected_server_id)) return error.UnexpectedServerIdentifier;
    return .{
        .salt = salt.bytes[salt.payload_start..][0..verifiers.salt_len],
        .session_identifier = nonce.bytes[nonce.payload_start..][0..nonce.element_count],
    };
}
