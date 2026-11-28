const std = @import("std");
const flatzz = @import("flatzz");
const protocol = @import("CpaceOQUAKEplus");
const peer = protocol.peer;
const vector = @import("draft04_fixtures.zig").cpace_plus;

const testing = std.testing;
const framing = protocol.handshake_frame;
const Key = [protocol.oquake_plus.key_len]u8;

test "peer exchange owns registration bytes, binds contexts, and verifies msg5" {
    const initiator: peer.Initiator = .{ .user_id = "peer-test-client", .server_id = "peer-test-server" };
    const responder: peer.Responder = .{};
    try testing.expectEqual(@as(usize, 1_572), responder.max_registration_len);
    const password = "correct horse battery staple";
    var client_storage: framing.PacketStorage = .{};
    defer std.crypto.secureZero(u8, &client_storage.buffer);
    var server_storage: framing.PacketStorage = .{};
    var context_storage: [protocol.encoding.max_public_context_len]u8 = undefined;
    var salt: [protocol.verifiers.salt_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &salt);
    var server_record: protocol.RegistrationState = undefined;
    defer protocol.wipe(&server_record);

    const register_action: peer.Initiator.Action = .{ .register = .{
        .io = testing.io,
        .allocator = testing.allocator,
        .password = password,
        .salt_out = &salt,
    } };
    const registration_bytes = try initiator.step(
        client_storage.buffer[0..responder.max_registration_len],
        register_action,
    );
    const small_responder: peer.Responder = .{ .max_registration_len = registration_bytes.len - 1 };
    const receive_registration: peer.Responder.Action = .{ .register = .{
        .record = &server_record,
        .context_storage = &context_storage,
    } };
    try testing.expectError(
        error.InvalidMessage,
        small_responder.step(registration_bytes, receive_registration),
    );
    const public_context = try responder.step(registration_bytes, receive_registration);
    var expected_storage: protocol.encoding.PublicContextStorage = undefined;
    const expected_context = try protocol.encoding.encodePublicContext(
        &expected_storage,
        "",
        initiator.user_id,
        initiator.server_id,
    );
    try testing.expectEqualSlices(u8, expected_context, public_context);
    std.crypto.secureZero(u8, &client_storage.buffer);

    var server_respond: protocol.RespondState = undefined;
    defer protocol.wipe(&server_respond);
    const respond_action: peer.Responder.Action = .{ .respond = .{
        .io = testing.io,
        .output = &server_storage.buffer,
        .record = &server_record,
        .context = public_context,
        .state = &server_respond,
    } };
    {
        var builder = flatzz.Builder.init(&client_storage.buffer);
        const root = try protocol.HandshakeFrame.Schema.create(&builder, .{
            .phase = .client_finish,
            .payload = &vector.msg1,
        }, .{});
        const wrong_phase = try builder.finish(root, .size_prefixed);
        const response = responder.step(wrong_phase, respond_action);
        try testing.expectError(error.InvalidFrame, response);
    }

    const Scenario = enum {
        tampered_msg5,
        default_context,
        matching_context,
        mismatched_context,
        matching_sid,
        mismatched_sid,
    };
    for ([_]Scenario{
        .tampered_msg5,
        .default_context,
        .matching_context,
        .mismatched_context,
        .matching_sid,
        .mismatched_sid,
    }) |scenario| {
        var client_init: protocol.InitState = undefined;
        var client_continue: protocol.InitiatorContinueState = undefined;
        var server_continue: protocol.ResponderContinueState = undefined;
        var client_finish = std.mem.zeroes(protocol.InitiatorFinishState);
        var server_finish = std.mem.zeroes(protocol.ResponderFinishState);
        defer inline for (.{
            &client_init, &client_continue, &server_continue, &client_finish, &server_finish,
        }) |state| protocol.wipe(state);

        var init_action: peer.Initiator.Action = .{ .init = .{
            .io = testing.io,
            .allocator = testing.allocator,
            .password = password,
            .salt = &salt,
            .state = &client_init,
        } };
        var login_respond_action = respond_action;
        if (scenario == .matching_context or scenario == .mismatched_context) {
            init_action.init.secret_context = "shared peer context";
            login_respond_action.respond.secret_context = if (scenario == .matching_context)
                init_action.init.secret_context
            else
                "different peer context";
        } else {
            try testing.expectEqual(0, init_action.init.secret_context.len);
            try testing.expectEqual(0, login_respond_action.respond.secret_context.len);
        }

        var login_context_storage: protocol.encoding.PublicContextStorage = undefined;
        if (scenario == .matching_sid or scenario == .mismatched_sid) {
            init_action.init.session_identifier = "test-login-sid-1";
            const server_session_identifier = if (scenario == .matching_sid)
                init_action.init.session_identifier
            else
                "test-login-sid-2";
            login_respond_action.respond.context = try protocol.encoding.encodePublicContext(
                &login_context_storage,
                server_session_identifier,
                initiator.user_id,
                initiator.server_id,
            );
        }

        const msg1 = try initiator.step(&client_storage.buffer, init_action);
        const msg2 = try responder.step(msg1, login_respond_action);
        const msg3 = try initiator.step(&client_storage.buffer, .{ .advance = .{
            .io = testing.io,
            .packet = msg2,
            .pending = &client_init,
            .state = &client_continue,
        } });
        const msg4 = try responder.step(msg3, .{ .advance = .{
            .io = testing.io,
            .output = &server_storage.buffer,
            .record = &server_record,
            .pending = &server_respond,
            .state = &server_continue,
        } });
        const finish = initiator.step(&client_storage.buffer, .{ .finish = .{
            .packet = msg4,
            .pending = &client_continue,
            .state = &client_finish,
        } });
        if (scenario == .mismatched_context or scenario == .mismatched_sid) {
            try testing.expectError(error.AuthenticationError, finish);
            try testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&client_continue), 0));
            try testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&client_finish), 0));
            continue;
        }
        const msg5 = try finish;

        const delivered = client_storage.buffer[0..msg5.len];
        @memmove(delivered, msg5);
        if (scenario == .tampered_msg5) {
            const table = try flatzz.Table.from(delivered, .{
                .options = .{ .format = .size_prefixed, .boundary = .exact },
            });
            const frame = try protocol.HandshakeFrame.read(table);
            const payload = frame.payload orelse return error.MissingPayload;
            try testing.expectEqual(protocol.oquake_plus.final_response_len, payload.element_count);
            delivered[payload.payload_start] ^= 1;
        }

        const reply = responder.step(delivered, .{ .finish = .{
            .pending = &server_continue,
            .state = &server_finish,
        } });
        var server_key: Key = @splat(0xa5);
        defer std.crypto.secureZero(u8, &server_key);
        if (scenario == .tampered_msg5) {
            try testing.expectError(error.AuthenticationError, reply);
            const key_release = protocol.takeKey(&server_finish, &server_key);
            try testing.expectError(error.InvalidState, key_release);
            try testing.expect(std.mem.allEqual(u8, &server_key, 0xa5));
            try testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&server_continue), 0));
            continue;
        }

        try testing.expectEqual(0, (try reply).len);
        var client_key: Key = undefined;
        defer std.crypto.secureZero(u8, &client_key);
        try protocol.takeKey(&client_finish, &client_key);
        try protocol.takeKey(&server_finish, &server_key);
        try testing.expect(std.crypto.timing_safe.eql(Key, client_key, server_key));
        try testing.expect(std.mem.eql(
            u8,
            &client_finish.transcript_hash,
            &server_finish.transcript_hash,
        ));
    }
}
