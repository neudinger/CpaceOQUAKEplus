//! Two peers run the CPaceOQUAKE+ draft-04 Section 9.5.1 profile.
//! https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-8.3
//!
//! Registration sends the Appendix C.6 record over a simulated secure channel.
//! The application sends a LoginStart FlatBuffer before each login (draft-04 §8.1.1.2).
//! Each login then exchanges five size-prefixed FlatBuffers with Appendix C.5 payloads.

const std = @import("std");
const CpaceOQUAKEplus = @import("CpaceOQUAKEplus");

const LoginStart = CpaceOQUAKEplus.LoginStart;
const encoding = CpaceOQUAKEplus.encoding;
const peer = CpaceOQUAKEplus.peer;
const handshake_frame = CpaceOQUAKEplus.handshake_frame;

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    // Exercise the library's maximum length for the public session identifier.
    const nonce_len = 64;

    var allocator_state: std.heap.DebugAllocator(.{}) = .init;
    defer if (allocator_state.deinit() == .leak) @panic("memory leak");
    const gpa = allocator_state.allocator();

    const client_identifier = "alice";
    const server_identifier = "bob";
    const initiator: peer.Initiator = .{ .user_id = client_identifier, .server_id = "bob" };
    const responder: peer.Responder = .{};
    const password = "correct horse battery staple";

    var to_responder: handshake_frame.PacketStorage = .{ .buffer = @splat(0) };
    var to_initiator: handshake_frame.PacketStorage = .{ .buffer = @splat(0) };
    var record = std.mem.zeroes(CpaceOQUAKEplus.RegistrationState);
    defer CpaceOQUAKEplus.wipe(&record);
    var context_storage: encoding.PublicContextStorage = @splat(0);

    // Register once.
    {
        defer std.crypto.secureZero(u8, &to_responder.buffer);
        var registration_salt: CpaceOQUAKEplus.RegistrationSalt = @splat(0);
        defer std.crypto.secureZero(u8, &registration_salt);
        const registration = try initiator.step(to_responder.buffer[0..responder.max_registration_len], .{
            .register = .{
                .io = io,
                .allocator = gpa,
                .password = password,
                .salt_out = &registration_salt,
            },
        });
        std.debug.print("Registration | Initiator -> Responder | simulated secure channel | {d} B\n", .{
            registration.len,
        });
        _ = try responder.step(registration, .{ .register = .{
            .record = &record,
            .context_storage = &context_storage,
        } });
    }

    for (1..3) |round| {
        var session_identifier: [nonce_len]u8 = undefined;
        try io.randomSecure(&session_identifier);

        // The responder sends the application FlatBuffer before msg1.
        const login_start: LoginStart = .{
            .salt = &record.salt,
            .session_identifier = &session_identifier,
            .server_identifier = server_identifier,
        };
        const login_start_packet = try login_start.serialize(&to_initiator.buffer, .{});
        std.debug.print(
            "Login {d} | Responder -> Initiator | LoginStart {d} B | salt {d} B | nonce {d} B | server {s}\n",
            .{ round, login_start_packet.len, record.salt.len, nonce_len, server_identifier },
        );

        // The initiator validates the received bytes before using them to produce msg1.
        const decoded = try handshake_frame.decodeLoginStart(login_start_packet, initiator.server_id);
        if (decoded.session_identifier.len != nonce_len) return error.InvalidLoginStart;

        const server_context = try encoding.encodePublicContext(
            &context_storage,
            &session_identifier,
            client_identifier,
            server_identifier,
        );

        var client_init = std.mem.zeroes(CpaceOQUAKEplus.InitState);
        var server_response = std.mem.zeroes(CpaceOQUAKEplus.RespondState);
        var client_continue = std.mem.zeroes(CpaceOQUAKEplus.InitiatorContinueState);
        var server_continue = std.mem.zeroes(CpaceOQUAKEplus.ResponderContinueState);
        var client_finish = std.mem.zeroes(CpaceOQUAKEplus.InitiatorFinishState);
        var server_finish = std.mem.zeroes(CpaceOQUAKEplus.ResponderFinishState);
        defer inline for (.{
            &client_init,     &server_response, &client_continue,
            &server_continue, &client_finish,   &server_finish,
        }) |state| CpaceOQUAKEplus.wipe(state);

        // Standalone login. Both peer actions use the empty secret_context default.
        const msg1 = try initiator.step(&to_responder.buffer, .{ .init = .{
            .io = io,
            .allocator = gpa,
            .password = password,
            .salt = decoded.salt,
            .session_identifier = decoded.session_identifier,
            .state = &client_init,
        } });
        const msg2 = try responder.step(msg1, .{ .respond = .{
            .io = io,
            .output = &to_initiator.buffer,
            .record = &record,
            .context = server_context,
            .state = &server_response,
        } });
        const msg3 = try initiator.step(&to_responder.buffer, .{ .advance = .{
            .io = io,
            .packet = msg2,
            .pending = &client_init,
            .state = &client_continue,
        } });
        const msg4 = try responder.step(msg3, .{ .advance = .{
            .io = io,
            .output = &to_initiator.buffer,
            .record = &record,
            .pending = &server_response,
            .state = &server_continue,
        } });
        const msg5 = try initiator.step(&to_responder.buffer, .{ .finish = .{
            .packet = msg4,
            .pending = &client_continue,
            .state = &client_finish,
        } });
        _ = try responder.step(msg5, .{ .finish = .{
            .pending = &server_continue,
            .state = &server_finish,
        } });

        var client_key: CpaceOQUAKEplus.SessionKey = @splat(0);
        var server_key: CpaceOQUAKEplus.SessionKey = @splat(0);
        defer std.crypto.secureZero(u8, &client_key);
        defer std.crypto.secureZero(u8, &server_key);
        try CpaceOQUAKEplus.takeKey(&client_finish, &client_key);
        try CpaceOQUAKEplus.takeKey(&server_finish, &server_key);
        if (!std.crypto.timing_safe.eql(CpaceOQUAKEplus.SessionKey, client_key, server_key))
            return error.AuthenticationError;
        if (!std.crypto.timing_safe.eql(
            @TypeOf(client_finish.transcript_hash),
            client_finish.transcript_hash,
            server_finish.transcript_hash,
        )) return error.TranscriptMismatch;

        std.debug.print(
            "Login {d} | msg1 {d} B | msg2 {d} B | msg3 {d} B | " ++
                "msg4 {d} B | msg5 {d} B | authenticated\n",
            .{ round, msg1.len, msg2.len, msg3.len, msg4.len, msg5.len },
        );
    }
}
