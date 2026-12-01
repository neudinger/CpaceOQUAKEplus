//! Native Zig responder for ABI interoperability tests. The private test pipes
//! add a u16 little-endian length before each unchanged protocol packet.
const std = @import("std");
const protocol = @import("CpaceOQUAKEplus");

const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;
const user_id = "alice";
const server_id = "bob";
const shared_context = "fixture shared context";

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    var read_buffer: [64]u8 = undefined;
    defer std.crypto.secureZero(u8, &read_buffer);
    var write_buffer: [64]u8 = undefined;
    var reader = std.Io.File.stdin().readerStreaming(io, &read_buffer);
    var writer = std.Io.File.stdout().writerStreaming(io, &write_buffer);
    const stdin = &reader.interface;
    const stdout = &writer.interface;

    const responder: protocol.peer.Responder = .{};
    var incoming: protocol.handshake_frame.PacketStorage = .{};
    var outgoing: protocol.handshake_frame.PacketStorage = .{};
    var record = std.mem.zeroes(protocol.RegistrationState);
    defer protocol.wipe(&record);
    var context_storage: protocol.encoding.PublicContextStorage = undefined;
    {
        defer std.crypto.secureZero(u8, &incoming.buffer);
        const registration = try readPacket(stdin, &incoming.buffer);
        const context = try responder.step(registration, .{ .register = .{
            .record = &record,
            .context_storage = &context_storage,
        } });
        var expected_storage: protocol.encoding.PublicContextStorage = undefined;
        const expected = try protocol.encoding.encodePublicContext(&expected_storage, "", user_id, server_id);
        if (!std.mem.eql(u8, expected, context)) return error.UnexpectedRegistrationIdentity;
    }

    for ([_]usize{ 16, protocol.encoding.max_session_identifier_len }, 0..) |nonce_len, round| {
        var nonce_buffer: [protocol.encoding.max_session_identifier_len]u8 = undefined;
        const nonce = nonce_buffer[0..nonce_len];
        try io.randomSecure(nonce);
        const login_start: protocol.LoginStart = .{
            .salt = &record.salt,
            .session_identifier = nonce,
            .server_identifier = server_id,
        };
        try writePacket(stdout, try login_start.serialize(&outgoing.buffer, .{}));
        const context = try protocol.encoding.encodePublicContext(&context_storage, nonce, user_id, server_id);

        var respond = std.mem.zeroes(protocol.RespondState);
        defer protocol.wipe(&respond);
        const msg1 = try readPacket(stdin, &incoming.buffer);
        const msg2 = try responder.step(msg1, .{ .respond = .{
            .io = io,
            .output = &outgoing.buffer,
            .record = &record,
            .context = context,
            .secret_context = if (round == 0) "" else shared_context,
            .state = &respond,
        } });
        try writePacket(stdout, msg2);

        var advance = std.mem.zeroes(protocol.ResponderContinueState);
        defer protocol.wipe(&advance);
        const msg3 = try readPacket(stdin, &incoming.buffer);
        const msg4 = try responder.step(msg3, .{ .advance = .{
            .io = io,
            .output = &outgoing.buffer,
            .record = &record,
            .pending = &respond,
            .state = &advance,
        } });
        try writePacket(stdout, msg4);

        var finish = std.mem.zeroes(protocol.ResponderFinishState);
        defer protocol.wipe(&finish);
        const msg5 = try readPacket(stdin, &incoming.buffer);
        _ = try responder.step(msg5, .{ .finish = .{ .pending = &advance, .state = &finish } });

        var key: protocol.SessionKey = undefined;
        defer std.crypto.secureZero(u8, &key);
        try protocol.takeKey(&finish, &key);
        // Compare a proof over the authenticated frame without transferring either key.
        var proof: [HmacSha256.mac_length]u8 = undefined;
        HmacSha256.create(&proof, msg5, &key);
        try writePacket(stdout, &proof);
    }
}

fn readPacket(reader: *std.Io.Reader, storage: []u8) ![]const u8 {
    const len = try reader.takeInt(u16, .little);
    if (len > storage.len) return error.OversizedTestPacket;
    try reader.readSliceAll(storage[0..len]);
    return storage[0..len];
}

fn writePacket(writer: *std.Io.Writer, packet: []const u8) !void {
    try writer.writeInt(u16, @intCast(packet.len), .little);
    try writer.writeAll(packet);
    try writer.flush();
}
