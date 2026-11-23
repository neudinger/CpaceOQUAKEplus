const std = @import("std");
const cpace_oquake = @import("CpaceOQUAKEplus").cpace_oquake;
const encoding = @import("CpaceOQUAKEplus").encoding;

const server_response_len = cpace_oquake.server_response_len;
const client_finish_len = cpace_oquake.client_finish_len;

// Draft-02's four-message/synthetic-SID tests are replaced by draft-03's
// role-reversed, three-message flow and exact Appendix C.4 framing checks.
test "draft-04 CPaceOQUAKE completes three messages with or without external SID" {
    for ([_][]const u8{ "", "shared session identifier" }) |session_identifier| {
        var context_buffer: [encoding.max_public_context_len]u8 = undefined;
        const public_context = try encoding.encodePublicContext(
            &context_buffer,
            session_identifier,
            "alice",
            "server",
        );
        var client = try cpace_oquake.init(
            std.testing.io,
            "password",
            public_context,
            "shared secret context",
            null,
        );
        defer cpace_oquake.wipe(&client);
        var server = try cpace_oquake.respond(
            std.testing.io,
            "password",
            &client.init_message_bytes,
            public_context,
            "shared secret context",
            null,
        );
        defer cpace_oquake.wipe(&server);
        var client_finish = try cpace_oquake.initiatorFinish(
            std.testing.io,
            "password",
            &client,
            &server.response_message_bytes,
            null,
        );
        defer cpace_oquake.wipe(&client_finish);
        var server_finish = try cpace_oquake.responderFinish(
            std.testing.io,
            &server,
            &client_finish.finish_message_bytes,
            null,
        );
        defer cpace_oquake.wipe(&server_finish);
        try std.testing.expectEqual(@as(u16, 0), client.init_message_len);
        try std.testing.expectEqual(@as(u16, 0), server.response_message_len);
        try std.testing.expectEqual(@as(u16, 1600), client_finish.finish_message_len);
        try std.testing.expect(std.mem.eql(
            u8,
            &client_finish.client_key,
            &server_finish.server_key,
        ));
        try std.testing.expectEqualSlices(
            u8,
            &client_finish.transcript_hash,
            &server_finish.transcript_hash,
        );
    }
}

test "draft-04 CPaceOQUAKE rejects malformed framing, changed local inputs, and wiped state" {
    var client = try cpace_oquake.init(
        std.testing.io,
        "password",
        "context",
        "",
        null,
    );
    defer cpace_oquake.wipe(&client);
    var server = try cpace_oquake.respond(
        std.testing.io,
        "password",
        &client.init_message_bytes,
        "context",
        "",
        null,
    );
    defer cpace_oquake.wipe(&server);
    var wrong_initial = client.init_message_bytes;
    wrong_initial[1] = 31;
    const oversized_initial = client.init_message_bytes ++ [_]u8{0};
    var neutral_initial = client.init_message_bytes;
    @memset(neutral_initial[2..], 0);
    var destination: cpace_oquake.ResponderState align(64) = undefined;
    const destination_bytes = std.mem.asBytes(&destination);
    // Fill padding and preserve valid bool representations.
    @memset(destination_bytes, 1);
    defer cpace_oquake.wipe(&destination);
    for ([_][]const u8{
        &wrong_initial,
        client.init_message_bytes[0 .. cpace_oquake.client_start_len - 1],
        &oversized_initial,
        &neutral_initial,
    }) |invalid_initial| {
        try std.testing.expectError(
            error.InvalidMessage,
            cpace_oquake.respond(
                std.testing.io,
                "password",
                invalid_initial,
                "context",
                "",
                &destination,
            ),
        );
        try std.testing.expect(std.mem.allEqual(u8, destination_bytes, 1));
    }
    var client_finish: cpace_oquake.InitiatorFinishState align(64) = undefined;
    const client_finish_bytes = std.mem.asBytes(&client_finish);
    @memset(client_finish_bytes, 1);
    defer cpace_oquake.wipe(&client_finish);
    inline for (0..5) |fault| {
        var trial = try cpace_oquake.init(
            std.testing.io,
            "password",
            "context",
            "",
            null,
        );
        defer cpace_oquake.wipe(&trial);
        var wrong_response = server.response_message_bytes;
        if (fault == 0) wrong_response[1] = 31;
        if (fault == 3) cpace_oquake.wipe(&trial.cpace_state);
        if (fault == 4) trial.public_context_len = std.math.maxInt(u16);
        const result = cpace_oquake.initiatorFinish(
            std.testing.io,
            if (fault == 2) "different password" else "password",
            &trial,
            if (fault == 1) wrong_response[0 .. server_response_len - 1] else &wrong_response,
            &client_finish,
        );
        try std.testing.expectError(switch (fault) {
            0, 1 => error.InvalidMessage,
            2 => error.ContextMismatch,
            else => error.InvalidState,
        }, result);
        try std.testing.expect(std.mem.allEqual(u8, client_finish_bytes, 1));
        if (fault != 3 and fault != 4) {
            try std.testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&trial), 0));
        } else {
            try std.testing.expectEqual(
                @as(u16, cpace_oquake.client_start_len),
                trial.init_message_len,
            );
        }
        try std.testing.expectError(
            error.InvalidState,
            cpace_oquake.initiatorFinish(
                std.testing.io,
                "password",
                &trial,
                &server.response_message_bytes,
                &client_finish,
            ),
        );
        try std.testing.expect(std.mem.allEqual(u8, client_finish_bytes, 1));
    }
    cpace_oquake.wipe(&client);
    try std.testing.expectError(
        error.InvalidState,
        cpace_oquake.initiatorFinish(
            std.testing.io,
            "password",
            &client,
            &server.response_message_bytes,
            &client_finish,
        ),
    );
    try std.testing.expect(std.mem.allEqual(u8, client_finish_bytes, 1));

    var server_finish: cpace_oquake.ResponderFinishState align(64) = undefined;
    const server_finish_bytes = std.mem.asBytes(&server_finish);
    @memset(server_finish_bytes, 1);
    defer cpace_oquake.wipe(&server_finish);
    const finish_message: [client_finish_len]u8 = @splat(0);
    try std.testing.expectError(
        error.InvalidMessage,
        cpace_oquake.responderFinish(
            std.testing.io,
            &server,
            finish_message[0 .. client_finish_len - 1],
            &server_finish,
        ),
    );
    try std.testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&server), 0));
    try std.testing.expect(std.mem.allEqual(u8, server_finish_bytes, 1));
    try std.testing.expectError(
        error.InvalidState,
        cpace_oquake.responderFinish(
            std.testing.io,
            &server,
            &finish_message,
            &server_finish,
        ),
    );
    try std.testing.expect(std.mem.allEqual(u8, server_finish_bytes, 1));
}

test "draft-04 CPaceOQUAKE mismatched passwords and contexts produce unrelated keys" {
    inline for (0..3) |mismatch| {
        var client = try cpace_oquake.init(
            std.testing.io,
            "password",
            "context",
            "secret",
            null,
        );
        defer cpace_oquake.wipe(&client);
        var server = try cpace_oquake.respond(
            std.testing.io,
            if (mismatch == 0) "wrong password" else "password",
            &client.init_message_bytes,
            if (mismatch == 1) "wrong context" else "context",
            if (mismatch == 2) "wrong secret" else "secret",
            null,
        );
        defer cpace_oquake.wipe(&server);
        var client_finish = try cpace_oquake.initiatorFinish(
            std.testing.io,
            "password",
            &client,
            &server.response_message_bytes,
            null,
        );
        defer cpace_oquake.wipe(&client_finish);
        var server_finish = try cpace_oquake.responderFinish(
            std.testing.io,
            &server,
            &client_finish.finish_message_bytes,
            null,
        );
        defer cpace_oquake.wipe(&server_finish);
        try std.testing.expect(
            !std.mem.eql(
                u8,
                &client_finish.client_key,
                &server_finish.server_key,
            ),
        );
    }
}

test "draft-04 CPaceOQUAKE public-context implementation boundary" {
    const longest_context: [encoding.max_public_context_len]u8 = @splat(0x64);
    const oversized_context = longest_context ++ [_]u8{0};
    var client = try cpace_oquake.init(
        std.testing.io,
        "password",
        &longest_context,
        "",
        null,
    );
    defer cpace_oquake.wipe(&client);
    var client_destination: cpace_oquake.InitiatorState align(64) = undefined;
    const client_bytes = std.mem.asBytes(&client_destination);
    @memset(client_bytes, 1);
    defer cpace_oquake.wipe(&client_destination);
    try std.testing.expectError(
        error.ContextTooLong,
        cpace_oquake.init(
            std.testing.io,
            "password",
            &oversized_context,
            "",
            &client_destination,
        ),
    );
    try std.testing.expect(std.mem.allEqual(u8, client_bytes, 1));
    var server_destination: cpace_oquake.ResponderState align(64) = undefined;
    const server_bytes = std.mem.asBytes(&server_destination);
    @memset(server_bytes, 1);
    defer cpace_oquake.wipe(&server_destination);
    try std.testing.expectError(
        error.ContextTooLong,
        cpace_oquake.respond(
            std.testing.io,
            "password",
            &client.init_message_bytes,
            &oversized_context,
            "",
            &server_destination,
        ),
    );
    try std.testing.expect(std.mem.allEqual(u8, server_bytes, 1));
    var server = try cpace_oquake.respond(
        std.testing.io,
        "password",
        &client.init_message_bytes,
        &longest_context,
        "",
        null,
    );
    defer cpace_oquake.wipe(&server);
    var client_finish = try cpace_oquake.initiatorFinish(
        std.testing.io,
        "password",
        &client,
        &server.response_message_bytes,
        null,
    );
    defer cpace_oquake.wipe(&client_finish);
    var server_finish = try cpace_oquake.responderFinish(
        std.testing.io,
        &server,
        &client_finish.finish_message_bytes,
        null,
    );
    defer cpace_oquake.wipe(&server_finish);
    try std.testing.expect(std.mem.eql(u8, &client_finish.client_key, &server_finish.server_key));
    try std.testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&client), 0));
    try std.testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&server), 0));
    try std.testing.expectError(
        error.InvalidState,
        cpace_oquake.initiatorFinish(
            std.testing.io,
            "password",
            &client,
            &server.response_message_bytes,
            &client_finish,
        ),
    );
    try std.testing.expectError(
        error.InvalidState,
        cpace_oquake.responderFinish(
            std.testing.io,
            &server,
            &client_finish.finish_message_bytes,
            &server_finish,
        ),
    );
}
