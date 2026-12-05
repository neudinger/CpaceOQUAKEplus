//! CPaceOQUAKE+ draft-04 registration and five-message authentication example.
//! Uses Section 9.5.1: X25519, ML-BUA-sKEM-1024, X-Wing and scrypt.
//! https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-8.3
//!
//! The registration tuple `(salt, v, pk, kem_blind, U, S)` requires a secure
//! registration channel. The server retains the tuple, never the KEM seed.
//! Authentication contexts are independent of registration identities.
//! Before msg1, the server sends the stored salt, a fresh nonce, and its identifier.
//! Every live state must be wiped on abandonment; successful transitions
//! consume their input state. Only successful confirmation releases keys.
//!
//! ```text
//! registration = GenVerifier(PRS, salt, U, S)
//! state, msg1 = Init(PRS, salt, U, S, public_context, secret_context)
//! state, msg2 = Respond(v, public_context, secret_context, msg1)
//! state, msg3 = InitiatorContinue(state, msg2)
//! state, msg4 = ResponderContinue(state, msg3, pk, kem_blind)
//! client_key, msg5, th = InitiatorFinish(state, msg4)
//! server_key, th = ResponderFinish(state, msg5)
//! ```

const std = @import("std");
const CPaceOQUAKEPlus = @import("CpaceOQUAKEplus");

/// Runs the selected production profile without printing secret material.
pub fn main(init: std.process.Init) !void {
    const io = init.io;
    var allocator_state: std.heap.DebugAllocator(.{}) = .init;
    defer if (allocator_state.deinit() == .leak) @panic("memory leak");
    const allocator = allocator_state.allocator();

    const password = "correct horse battery staple";
    const client_identifier = "alice";
    const expected_server_identifier = "bob";
    const server_identifier = "bob";

    var registration = try CPaceOQUAKEPlus.verifiers.generateRegistration(
        io,
        allocator,
        password,
        client_identifier,
        expected_server_identifier,
        null,
    );
    defer CPaceOQUAKEPlus.wipe(&registration);

    var session_identifier: [16]u8 = undefined;
    try io.randomSecure(&session_identifier);
    // Server -> Client: simulate delivering the login-start response.
    const login_start = .{
        .salt = registration.salt,
        .session_identifier = session_identifier,
        .server_identifier = server_identifier,
    };
    std.debug.print(
        "Server -> Client: login-start (salt {d} bytes, nonce {d} bytes, server {s})\n",
        .{
            login_start.salt.len,
            login_start.session_identifier.len,
            login_start.server_identifier,
        },
    );
    if (!std.mem.eql(u8, login_start.server_identifier, expected_server_identifier))
        return error.UnexpectedServerIdentifier;

    var client_context_storage: CPaceOQUAKEPlus.encoding.PublicContextStorage = @splat(0);
    const client_context = try CPaceOQUAKEPlus.encoding.encodePublicContext(
        &client_context_storage,
        &login_start.session_identifier,
        client_identifier,
        expected_server_identifier,
    );
    // Standalone login uses an empty secret context. If both peers already share
    // confidential context, supply it locally and keep it out of the packets.
    const secret_context = "";

    var client_init = try CPaceOQUAKEPlus.init(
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
    defer CPaceOQUAKEPlus.wipe(&client_init);
    const msg1 = client_init.init_message_bytes[0..client_init.init_message_len];
    std.debug.print("Client -> Server: msg1 ({d} bytes)\n", .{msg1.len});

    var server_context_storage: CPaceOQUAKEPlus.encoding.PublicContextStorage = @splat(0);
    const server_context = try CPaceOQUAKEPlus.encoding.encodePublicContext(
        &server_context_storage,
        &session_identifier,
        client_identifier,
        server_identifier,
    );
    var server_response = try CPaceOQUAKEPlus.respond(
        io,
        &registration.verifier,
        msg1,
        server_context,
        secret_context,
        null,
    );
    defer CPaceOQUAKEPlus.wipe(&server_response);
    const msg2 = server_response.response_message_bytes[0..server_response.response_message_len];
    std.debug.print("Server -> Client: msg2 ({d} bytes)\n", .{msg2.len});

    var client_continue = try CPaceOQUAKEPlus.initiatorContinue(io, &client_init, msg2, null);
    defer CPaceOQUAKEPlus.wipe(&client_continue);
    const msg3 = client_continue.continuation_message_bytes[0..];
    std.debug.print("Client -> Server: msg3 ({d} bytes)\n", .{msg3.len});

    var server_continue = try CPaceOQUAKEPlus.responderContinue(
        io,
        &server_response,
        msg3,
        &registration.public_key,
        &registration.kem_blind,
        null,
    );
    defer CPaceOQUAKEPlus.wipe(&server_continue);
    const msg4 = server_continue.continuation_message_bytes[0..];
    std.debug.print("Server -> Client: msg4 ({d} bytes)\n", .{msg4.len});

    var client_finish = try CPaceOQUAKEPlus.initiatorFinish(&client_continue, msg4, null);
    defer CPaceOQUAKEPlus.wipe(&client_finish);
    const msg5 = client_finish.finish_message_bytes[0..client_finish.finish_message_len];
    std.debug.print("Client -> Server: msg5 ({d} bytes)\n", .{msg5.len});

    var server_finish = try CPaceOQUAKEPlus.responderFinish(&server_continue, msg5, null);
    defer CPaceOQUAKEPlus.wipe(&server_finish);

    {
        var client_key: CPaceOQUAKEPlus.SessionKey = @splat(0);
        defer std.crypto.secureZero(u8, &client_key);
        try CPaceOQUAKEPlus.takeKey(&client_finish, &client_key);
        var server_key: CPaceOQUAKEPlus.SessionKey = @splat(0);
        defer std.crypto.secureZero(u8, &server_key);
        try CPaceOQUAKEPlus.takeKey(&server_finish, &server_key);
        // avoid extra whole-key copies in Debug
        {
            var difference: u8 = 0;
            for (&client_key, &server_key) |*client_byte, *server_byte| {
                difference |= client_byte.* ^ server_byte.*;
            }
            if (difference != 0) return error.AuthenticationError;
        }
    }
    if (!std.mem.eql(u8, &client_finish.transcript_hash, &server_finish.transcript_hash)) {
        return error.TranscriptMismatch;
    }
    std.debug.print("CPaceOQUAKE+ draft-04 authentication succeeded\n", .{});
}
