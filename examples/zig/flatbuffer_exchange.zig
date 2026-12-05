//! CPaceOQUAKE+ draft-04 Section 8.3 using the Section 9.5.1 profile
//! (X25519, ML-BUA-sKEM-1024, X-Wing and scrypt).
//! https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-8.3
//!
//! `deliveredPacket` hands the receiver a four-byte little-endian
//! body length followed by one `HandshakeFrame` FlatBuffer. Its `phase` tags
//! the message, and its `payload` byte vector holds the complete Appendix C.5 message.
//!
//! ```text
//! Client                 Simulated network       Server
//!                        <---- login-start ----- stored salt, fresh nonce, server ID
//! init                   -------- msg1 -------->
//!                        <------- msg2 --------- respond
//! initiatorContinue      -------- msg3 -------->
//!                        <------- msg4 --------- responderContinue
//! initiatorFinish        -------- msg5 --------> responderFinish (verify)
//! ```
//!
//! Messages 1–3 run CPaceOQUAKE and messages 4–5 perform password confirmation.
//! The message notes give payload sizes. Send logs show both the payload size and
//! the full size-prefixed packet size.
//!
//! Registration runs locally in this example. Separate peers use a secure
//! registration channel. The application sends login-start before `init`.

const std = @import("std");
const builtin = @import("builtin");
const flatzz = @import("flatzz");
const CpaceOQUAKEplus = @import("CpaceOQUAKEplus");

const cpace_oquake = CpaceOQUAKEplus.cpace_oquake;
const oquake_plus = CpaceOQUAKEplus.oquake_plus;
const handshake_frame = CpaceOQUAKEplus.handshake_frame;
const HandshakeFrame = CpaceOQUAKEplus.HandshakeFrame;
const print = if (builtin.is_test) std.log.debug else std.debug.print;
const deliveredPacket = if (builtin.is_test)
    @import("test_packets").deliveredPacket
else
    std.Io.Writer.buffered;

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    var allocator_state: std.heap.DebugAllocator(.{}) = .init;
    defer if (allocator_state.deinit() == .leak) @panic("memory leak");
    const allocator = allocator_state.allocator();

    const password = "correct horse battery staple";
    const client_identifier = "alice";
    // The client already knows the server identifier, for example from its configured domain.
    const expected_server_identifier = "bob";
    const server_identifier = "bob";
    // Standalone login uses an empty secret context. If both peers already share
    // confidential context, supply it locally and keep it out of the packets.
    const secret_context = "";

    var registration = try CpaceOQUAKEplus.verifiers.generateRegistration(
        io,
        allocator,
        password,
        client_identifier,
        expected_server_identifier,
        null,
    );
    defer CpaceOQUAKEplus.wipe(&registration);
    print("Client | created RegistrationMaterial locally\n", .{});

    var session_identifier: [16]u8 = undefined;
    try io.randomSecure(&session_identifier);
    // Server -> Client: simulate delivering the login-start response.
    const login_start = .{
        .salt = registration.salt,
        .session_identifier = session_identifier,
        .server_identifier = server_identifier,
    };
    print(
        "Server -> Client | login-start | salt {d} B | nonce {d} B | server {s}\n",
        .{
            login_start.salt.len,
            login_start.session_identifier.len,
            login_start.server_identifier,
        },
    );
    if (!std.mem.eql(u8, login_start.server_identifier, expected_server_identifier))
        return error.UnexpectedServerIdentifier;

    var client_context_storage: CpaceOQUAKEplus.encoding.PublicContextStorage = @splat(0);
    const client_context = try CpaceOQUAKEplus.encoding.encodePublicContext(
        &client_context_storage,
        &login_start.session_identifier,
        client_identifier,
        expected_server_identifier,
    );
    var send_storage: handshake_frame.PacketStorage = .{ .buffer = @splat(0) };
    // Each protocol call uses the borrowed payload before this buffer is reused.
    var receive_storage: [handshake_frame.max_packet_len]u8 = @splat(0);

    var client_init = try CpaceOQUAKEplus.init(
        io,
        allocator,
        password,
        &login_start.salt,
        client_identifier,
        expected_server_identifier,
        client_context,
        secret_context,
        null,
    );
    defer CpaceOQUAKEplus.wipe(&client_init);
    print("Client | init -> InitState\n", .{});

    // Client sends msg1 (34 bytes) carrying lv_encode(Ya), a two-byte big-endian
    // length followed by the 32-byte CPace point Ya.
    const msg1_phase: CpaceOQUAKEplus.Phase = .client_init;
    var msg1_writer = std.Io.Writer.fixed(&receive_storage);
    {
        const message: *const [cpace_oquake.client_start_len]u8 = &client_init.init_message_bytes;
        if (client_init.init_message_len != message.len) return error.InvalidFrame;
        const frame: HandshakeFrame = .{ .phase = msg1_phase, .payload = message };
        const body = try frame.serialize(&send_storage.buffer, .{});
        try msg1_writer.writeInt(u32, @intCast(body.len), .little);
        try msg1_writer.writeAll(body);
    }

    print("Client -> Server | msg1 {s:<15} | payload {d:>4} B | sent FlatBuffer {d:>4} B\n", .{
        @tagName(msg1_phase),
        client_init.init_message_len,
        msg1_writer.buffered().len,
    });
    const msg1_packet = deliveredPacket(&msg1_writer);

    // Server receives msg1.
    const msg1 = receive_blk: {
        if (msg1_packet.len > handshake_frame.max_packet_len) return error.InvalidFrame;
        const table = flatzz.Table.from(msg1_packet, .{
            .options = .{ .format = .size_prefixed, .boundary = .exact },
        }) catch return error.InvalidFrame;
        HandshakeFrame.verify(table, .{}) catch return error.InvalidFrame;
        const view = HandshakeFrame.read(table) catch return error.InvalidFrame;
        const payload = view.payload orelse return error.InvalidFrame;
        if (view.phase != msg1_phase) return error.InvalidFrame;
        if (payload.element_count != cpace_oquake.client_start_len) return error.InvalidFrame;
        break :receive_blk payload.bytes[payload.payload_start..][0..cpace_oquake.client_start_len];
    };
    print("Server | verified and read msg1 FlatBuffer\n", .{});
    var server_context_storage: CpaceOQUAKEplus.encoding.PublicContextStorage = @splat(0);
    const server_context = try CpaceOQUAKEplus.encoding.encodePublicContext(
        &server_context_storage,
        &session_identifier,
        client_identifier,
        server_identifier,
    );
    var server_response = try CpaceOQUAKEplus.respond(
        io,
        &registration.verifier,
        msg1,
        server_context,
        secret_context,
        null,
    );
    defer CpaceOQUAKEplus.wipe(&server_response);
    print("Server | respond -> RespondState\n", .{});

    // Server sends msg2 (1694 bytes) carrying lv_encode(Yb) || s || T || rho.
    // After the 34-byte length-prefixed CPace point come the OQUAKE masked nonce s
    // (64 bytes), masked public-key component T (1564 bytes), and public seed rho (32 bytes).
    const msg2_phase: CpaceOQUAKEplus.Phase = .server_respond;
    var msg2_writer = std.Io.Writer.fixed(&receive_storage);
    {
        const message: *const [cpace_oquake.server_response_len]u8 =
            &server_response.response_message_bytes;
        if (server_response.response_message_len != message.len) return error.InvalidFrame;
        const frame: HandshakeFrame = .{ .phase = msg2_phase, .payload = message };
        const body = try frame.serialize(&send_storage.buffer, .{});
        try msg2_writer.writeInt(u32, @intCast(body.len), .little);
        try msg2_writer.writeAll(body);
    }

    print("Server -> Client | msg2 {s:<15} | payload {d:>4} B | sent FlatBuffer {d:>4} B\n", .{
        @tagName(msg2_phase),
        server_response.response_message_len,
        msg2_writer.buffered().len,
    });
    const msg2_packet = deliveredPacket(&msg2_writer);

    // Client receives msg2.
    const msg2 = receive_blk: {
        if (msg2_packet.len > handshake_frame.max_packet_len) return error.InvalidFrame;
        const table = flatzz.Table.from(msg2_packet, .{
            .options = .{ .format = .size_prefixed, .boundary = .exact },
        }) catch return error.InvalidFrame;
        HandshakeFrame.verify(table, .{}) catch return error.InvalidFrame;
        const view = HandshakeFrame.read(table) catch return error.InvalidFrame;
        const payload = view.payload orelse return error.InvalidFrame;
        if (view.phase != msg2_phase) return error.InvalidFrame;
        if (payload.element_count != cpace_oquake.server_response_len) return error.InvalidFrame;
        const payload_bytes = payload.bytes[payload.payload_start..];
        break :receive_blk payload_bytes[0..cpace_oquake.server_response_len];
    };
    print("Client | verified and read msg2 FlatBuffer\n", .{});
    var client_continue = try CpaceOQUAKEplus.initiatorContinue(io, &client_init, msg2, null);
    defer CpaceOQUAKEplus.wipe(&client_continue);
    print("Client | initiatorContinue -> InitiatorContinueState\n", .{});

    // Client sends msg3 (1600 bytes) carrying ct || h, the 1568-byte ML-BUA-sKEM-1024
    // ciphertext and 32-byte OQUAKE key confirmation.
    const msg3_phase: CpaceOQUAKEplus.Phase = .client_continue;
    var msg3_writer = std.Io.Writer.fixed(&receive_storage);
    {
        const message: *const [cpace_oquake.client_finish_len]u8 =
            &client_continue.continuation_message_bytes;
        if (client_continue.continuation_message_len != message.len) return error.InvalidFrame;
        const frame: HandshakeFrame = .{ .phase = msg3_phase, .payload = message };
        const body = try frame.serialize(&send_storage.buffer, .{});
        try msg3_writer.writeInt(u32, @intCast(body.len), .little);
        try msg3_writer.writeAll(body);
    }

    print("Client -> Server | msg3 {s:<15} | payload {d:>4} B | sent FlatBuffer {d:>4} B\n", .{
        @tagName(msg3_phase),
        client_continue.continuation_message_len,
        msg3_writer.buffered().len,
    });
    const msg3_packet = deliveredPacket(&msg3_writer);

    // Server receives msg3.
    const msg3 = receive_blk: {
        if (msg3_packet.len > handshake_frame.max_packet_len) return error.InvalidFrame;
        const table = flatzz.Table.from(msg3_packet, .{
            .options = .{ .format = .size_prefixed, .boundary = .exact },
        }) catch return error.InvalidFrame;
        HandshakeFrame.verify(table, .{}) catch return error.InvalidFrame;
        const view = HandshakeFrame.read(table) catch return error.InvalidFrame;
        const payload = view.payload orelse return error.InvalidFrame;
        if (view.phase != msg3_phase) return error.InvalidFrame;
        if (payload.element_count != cpace_oquake.client_finish_len) return error.InvalidFrame;
        const payload_bytes = payload.bytes[payload.payload_start..];
        break :receive_blk payload_bytes[0..cpace_oquake.client_finish_len];
    };
    print("Server | verified and read msg3 FlatBuffer\n", .{});
    var server_continue = try CpaceOQUAKEplus.responderContinue(
        io,
        &server_response,
        msg3,
        &registration.public_key,
        &registration.kem_blind,
        null,
    );
    defer CpaceOQUAKEplus.wipe(&server_continue);
    print("Server | responderContinue -> ResponderContinueState\n", .{});

    // Server sends msg4 (1184 bytes) carrying enc_c || client_confirm.
    // enc_c is the masked concatenation of the X-Wing ciphertext (1120 bytes) and
    // kem_blind (32 bytes). The client checks the 32-byte client_confirm.
    const msg4_phase: CpaceOQUAKEplus.Phase = .server_continue;
    var msg4_writer = std.Io.Writer.fixed(&receive_storage);
    {
        const message: *const [oquake_plus.challenge_len]u8 =
            &server_continue.continuation_message_bytes;
        if (server_continue.continuation_message_len != message.len) return error.InvalidFrame;
        const frame: HandshakeFrame = .{ .phase = msg4_phase, .payload = message };
        const body = try frame.serialize(&send_storage.buffer, .{});
        try msg4_writer.writeInt(u32, @intCast(body.len), .little);
        try msg4_writer.writeAll(body);
    }

    print("Server -> Client | msg4 {s:<15} | payload {d:>4} B | sent FlatBuffer {d:>4} B\n", .{
        @tagName(msg4_phase),
        server_continue.continuation_message_len,
        msg4_writer.buffered().len,
    });
    const msg4_packet = deliveredPacket(&msg4_writer);

    // Client receives msg4.
    const msg4 = receive_blk: {
        if (msg4_packet.len > handshake_frame.max_packet_len) return error.InvalidFrame;
        const table = flatzz.Table.from(msg4_packet, .{
            .options = .{ .format = .size_prefixed, .boundary = .exact },
        }) catch return error.InvalidFrame;
        HandshakeFrame.verify(table, .{}) catch return error.InvalidFrame;
        const view = HandshakeFrame.read(table) catch return error.InvalidFrame;
        const payload = view.payload orelse return error.InvalidFrame;
        if (view.phase != msg4_phase) return error.InvalidFrame;
        if (payload.element_count != oquake_plus.challenge_len) return error.InvalidFrame;
        break :receive_blk payload.bytes[payload.payload_start..][0..payload.element_count];
    };
    print("Client | verified and read msg4 FlatBuffer\n", .{});
    var client_finish = try CpaceOQUAKEplus.initiatorFinish(&client_continue, msg4, null);
    defer CpaceOQUAKEplus.wipe(&client_finish);
    print("Client | initiatorFinish -> InitiatorFinishState\n", .{});

    // Client sends msg5 (32 bytes) carrying server_confirm, the client's confirmation.
    const msg5_phase: CpaceOQUAKEplus.Phase = .client_finish;
    var msg5_writer = std.Io.Writer.fixed(&receive_storage);
    {
        const message: *const [oquake_plus.final_response_len]u8 =
            &client_finish.finish_message_bytes;
        if (client_finish.finish_message_len != message.len) return error.InvalidFrame;
        const frame: HandshakeFrame = .{ .phase = msg5_phase, .payload = message };
        const body = try frame.serialize(&send_storage.buffer, .{});
        try msg5_writer.writeInt(u32, @intCast(body.len), .little);
        try msg5_writer.writeAll(body);
    }

    print("Client -> Server | msg5 {s:<15} | payload {d:>4} B | sent FlatBuffer {d:>4} B\n", .{
        @tagName(msg5_phase),
        client_finish.finish_message_len,
        msg5_writer.buffered().len,
    });
    const msg5_packet = deliveredPacket(&msg5_writer);

    // Server receives msg5.
    const msg5 = receive_blk: {
        if (msg5_packet.len > handshake_frame.max_packet_len) return error.InvalidFrame;
        const table = flatzz.Table.from(msg5_packet, .{
            .options = .{ .format = .size_prefixed, .boundary = .exact },
        }) catch return error.InvalidFrame;
        HandshakeFrame.verify(table, .{}) catch return error.InvalidFrame;
        const view = HandshakeFrame.read(table) catch return error.InvalidFrame;
        const payload = view.payload orelse return error.InvalidFrame;
        if (view.phase != msg5_phase) return error.InvalidFrame;
        if (payload.element_count != oquake_plus.final_response_len) return error.InvalidFrame;
        break :receive_blk payload.bytes[payload.payload_start..][0..payload.element_count];
    };
    print("Server | verified and read msg5 FlatBuffer\n", .{});
    // The server verifies msg5 locally before its authenticated key becomes available.
    var server_finish = try CpaceOQUAKEplus.responderFinish(&server_continue, msg5, null);
    defer CpaceOQUAKEplus.wipe(&server_finish);
    print("Server | responderFinish -> ResponderFinishState\n", .{});

    {
        var client_key: CpaceOQUAKEplus.SessionKey = @splat(0);
        defer std.crypto.secureZero(u8, &client_key);
        try CpaceOQUAKEplus.takeKey(&client_finish, &client_key);
        var server_key: CpaceOQUAKEplus.SessionKey = @splat(0);
        defer std.crypto.secureZero(u8, &server_key);
        try CpaceOQUAKEplus.takeKey(&server_finish, &server_key);
        if (!std.crypto.timing_safe.eql(CpaceOQUAKEplus.SessionKey, client_key, server_key))
            return error.AuthenticationError;
    }
    const TranscriptHash = @TypeOf(client_finish.transcript_hash);
    if (!std.crypto.timing_safe.eql(
        TranscriptHash,
        client_finish.transcript_hash,
        server_finish.transcript_hash,
    )) return error.TranscriptMismatch;

    print("CPaceOQUAKE+ draft-04 authentication over FlatBuffers succeeded\n", .{});
}
