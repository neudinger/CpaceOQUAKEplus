const std = @import("std");
const cpace_oquake_plus = @import("CpaceOQUAKEplus");

const verifiers = cpace_oquake_plus.verifiers;
const encoding = cpace_oquake_plus.encoding;
const oquake_plus = cpace_oquake_plus.oquake_plus;
const RegistrationState = cpace_oquake_plus.RegistrationState;
const InitiatorContinueState = cpace_oquake_plus.InitiatorContinueState;
const ResponderContinueState = cpace_oquake_plus.ResponderContinueState;
const InitiatorFinishState = cpace_oquake_plus.InitiatorFinishState;
const ResponderFinishState = cpace_oquake_plus.ResponderFinishState;
const XWing = std.crypto.kem.hybrid.MlKem768X25519;

comptime {
    _ = cpace_oquake_plus;
}

pub fn Suite(
    comptime initWithMaterial: anytype,
    comptime Native: type,
    comptime state_output: type,
) type {
    return struct {
        fn testMaterial(password: []const u8) !verifiers.MaterialState {
            const salt: [32]u8 = @splat(0x42);
            return verifiers.initMaterial(
                std.testing.allocator,
                password,
                &salt,
                "registration alice",
                "registration server",
                .{ .ln = 4, .r = 1, .p = 1 },
                null,
            );
        }

        fn testRegistration(material: *const verifiers.MaterialState) !RegistrationState {
            const kem_blind: [32]u8 = @splat(0x74);
            var kem_seed: [verifiers.password_confirmation_seed_len]u8 = undefined;
            defer std.crypto.secureZero(u8, &kem_seed);
            verifiers.deriveKEMSeed(
                &kem_seed,
                &material.seed,
                &kem_blind,
            );
            var key_pair = try XWing.KeyPair.generateDeterministic(kem_seed);
            defer std.crypto.secureZero(u8, std.mem.asBytes(&key_pair.secret_key));
            return .{
                .salt = @splat(0x42),
                .verifier = material.verifier,
                .public_key = key_pair.public_key.toBytes(),
                .kem_blind = kem_blind,
            };
        }

        test "output cleanup wipes owned storage and preserves caller storage" {
            inline for (.{ [oquake_plus.key_len]u8, InitiatorFinishState }) |State| {
                var owned = state_output.localOrTarget(State, null, .uninitialized);
                const bytes = std.mem.asBytes(&owned);
                @memset(bytes, 1);
                {
                    var borrowed = state_output.localOrTarget(State, &owned, .zeroed);
                    defer state_output.wipeOwned(&borrowed);
                }
                try std.testing.expect(std.mem.allEqual(u8, bytes, 1));
                state_output.wipeOwned(&owned);
                try expectWiped(&owned);
            }
        }

        fn expectWiped(state: anytype) !void {
            try std.testing.expect(std.mem.allEqual(u8, std.mem.asBytes(state), 0));
        }

        test "draft-04 CPaceOQUAKE+ phases use the generated native records" {
            try std.testing.expect(cpace_oquake_plus.InitState == Native.InitState);
            try std.testing.expect(cpace_oquake_plus.RespondState == Native.RespondState);
            try std.testing.expect(InitiatorContinueState == Native.InitiatorContinueState);
            try std.testing.expect(ResponderContinueState == Native.ResponderContinueState);
            try std.testing.expect(InitiatorFinishState == Native.InitiatorFinishState);
            try std.testing.expect(ResponderFinishState == Native.ResponderFinishState);

            inline for (.{
                .{ Native.InitState, "init_message_len" },
                .{ Native.RespondState, "response_message_len" },
                .{ Native.InitiatorContinueState, "continuation_message_len" },
                .{ Native.ResponderContinueState, "continuation_message_len" },
                .{ Native.InitiatorFinishState, "finish_message_len" },
            }) |field| {
                try std.testing.expect(@FieldType(field[0], field[1]) == u16);
            }
        }

        // Draft-02 tests are replaced because draft-03 changes registration, role
        // ordering, framing, context binding, confirmation and the configuration DST.
        test "draft-04 CPaceOQUAKE+ five messages and consuming state ownership" {
            inline for (.{
                cpace_oquake_plus.InitState,
                cpace_oquake_plus.RespondState,
                InitiatorContinueState,
                ResponderContinueState,
                InitiatorFinishState,
                ResponderFinishState,
            }) |State| {
                var state: State = undefined;
                // Initialize padding as well, with a valid representation for bool fields.
                @memset(std.mem.asBytes(&state), 1);
                cpace_oquake_plus.wipe(&state);
                try expectWiped(&state);
                cpace_oquake_plus.wipe(&state);
                try expectWiped(&state);
            }

            var material = try testMaterial("correct password");
            defer cpace_oquake_plus.wipe(&material);
            var registration = try testRegistration(&material);
            defer cpace_oquake_plus.wipe(&registration);
            for ([_][]const u8{ "", "application session" }) |session_identifier| {
                var context_buffer: [encoding.max_public_context_len]u8 = undefined;
                const context = try encoding.encodePublicContext(
                    &context_buffer,
                    session_identifier,
                    "authentication alice",
                    "authentication server",
                );
                var client_start: cpace_oquake_plus.InitState align(64) = undefined;
                try initWithMaterial(
                    std.testing.io,
                    &material,
                    context,
                    "confidential context",
                    &client_start,
                );
                defer cpace_oquake_plus.wipe(&client_start);
                var server_start: cpace_oquake_plus.RespondState align(64) = undefined;
                try cpace_oquake_plus.respond(
                    std.testing.io,
                    &registration.verifier,
                    &client_start.init_message_bytes,
                    context,
                    "confidential context",
                    &server_start,
                );
                defer cpace_oquake_plus.wipe(&server_start);
                try std.testing.expectEqual(@as(u16, 34), client_start.init_message_len);
                try std.testing.expectEqual(@as(u16, 1694), server_start.response_message_len);
                var client_continue: InitiatorContinueState align(64) = undefined;
                try cpace_oquake_plus.initiatorContinue(
                    std.testing.io,
                    &client_start,
                    &server_start.response_message_bytes,
                    &client_continue,
                );
                defer cpace_oquake_plus.wipe(&client_continue);
                try expectWiped(&client_start);
                try std.testing.expectEqual(
                    @as(u16, 1600),
                    client_continue.continuation_message_len,
                );
                try std.testing.expectError(
                    error.InvalidState,
                    cpace_oquake_plus.initiatorContinue(
                        std.testing.io,
                        &client_start,
                        &server_start.response_message_bytes,
                        &client_continue,
                    ),
                );
                var server_continue: ResponderContinueState align(64) = undefined;
                try cpace_oquake_plus.responderContinue(
                    std.testing.io,
                    &server_start,
                    &client_continue.continuation_message_bytes,
                    &registration.public_key,
                    &registration.kem_blind,
                    &server_continue,
                );
                defer cpace_oquake_plus.wipe(&server_continue);
                try expectWiped(&server_start);
                try std.testing.expectEqual(
                    @as(u16, 1184),
                    server_continue.continuation_message_len,
                );
                var client_finish: InitiatorFinishState align(64) = undefined;
                try cpace_oquake_plus.initiatorFinish(
                    &client_continue,
                    &server_continue.continuation_message_bytes,
                    &client_finish,
                );
                defer cpace_oquake_plus.wipe(&client_finish);
                try expectWiped(&client_continue);
                try std.testing.expectEqual(@as(u16, 32), client_finish.finish_message_len);
                var server_finish: ResponderFinishState align(64) = undefined;
                try cpace_oquake_plus.responderFinish(
                    &server_continue,
                    &client_finish.finish_message_bytes,
                    &server_finish,
                );
                defer cpace_oquake_plus.wipe(&server_finish);
                try expectWiped(&server_continue);
                var client_key: [oquake_plus.key_len]u8 align(64) = undefined;
                defer std.crypto.secureZero(u8, &client_key);
                try cpace_oquake_plus.takeKey(&client_finish, &client_key);
                var server_key = try cpace_oquake_plus.takeKey(&server_finish, null);
                defer std.crypto.secureZero(u8, &server_key);
                try std.testing.expect(std.crypto.timing_safe.eql(
                    [oquake_plus.key_len]u8,
                    client_key,
                    server_key,
                ));
                try std.testing.expect(!client_finish.confirmation.key_available);
                try std.testing.expect(!server_finish.confirmation.key_available);
                try std.testing.expect(std.mem.allEqual(
                    u8,
                    &client_finish.confirmation.client_key,
                    0,
                ));
                try std.testing.expect(std.mem.allEqual(
                    u8,
                    &server_finish.confirmation.server_key,
                    0,
                ));
                try std.testing.expectEqualSlices(
                    u8,
                    &client_finish.transcript_hash,
                    &server_finish.transcript_hash,
                );
                try std.testing.expectError(
                    error.InvalidState,
                    cpace_oquake_plus.takeKey(&client_finish, null),
                );
                try std.testing.expectError(
                    error.InvalidState,
                    cpace_oquake_plus.takeKey(&server_finish, null),
                );
                var unavailable_key: [oquake_plus.key_len]u8 = @splat(0xa5);
                try std.testing.expectError(
                    error.InvalidState,
                    cpace_oquake_plus.takeKey(&client_finish, &unavailable_key),
                );
                try std.testing.expect(std.mem.allEqual(u8, &unavailable_key, 0xa5));
                try std.testing.expectError(
                    error.InvalidState,
                    cpace_oquake_plus.takeKey(&server_finish, &unavailable_key),
                );
                try std.testing.expect(std.mem.allEqual(u8, &unavailable_key, 0xa5));
                try std.testing.expectError(
                    error.InvalidState,
                    cpace_oquake_plus.responderFinish(
                        &server_continue,
                        &client_finish.finish_message_bytes,
                        &server_finish,
                    ),
                );
            }
        }

        test "draft-04 CPaceOQUAKE+ rejects wrong password and tampered messages" {
            var material = try testMaterial("correct password");
            defer cpace_oquake_plus.wipe(&material);
            var registration = try testRegistration(&material);
            defer cpace_oquake_plus.wipe(&registration);
            for (0..7) |fault| {
                var client_material = try testMaterial(
                    if (fault == 0) "wrong password" else "correct password",
                );
                defer cpace_oquake_plus.wipe(&client_material);
                var client_start = try initWithMaterial(
                    std.testing.io,
                    &client_material,
                    "public context",
                    "secret context",
                    null,
                );
                defer cpace_oquake_plus.wipe(&client_start);
                var server_start = try cpace_oquake_plus.respond(
                    std.testing.io,
                    &registration.verifier,
                    &client_start.init_message_bytes,
                    if (fault == 1) "other public context" else "public context",
                    if (fault == 2) "other secret context" else "secret context",
                    null,
                );
                defer cpace_oquake_plus.wipe(&server_start);
                if (fault == 3) server_start.response_message_bytes[34] ^= 1;
                var client_continue = try cpace_oquake_plus.initiatorContinue(
                    std.testing.io,
                    &client_start,
                    &server_start.response_message_bytes,
                    null,
                );
                defer cpace_oquake_plus.wipe(&client_continue);
                if (fault == 4) client_continue.continuation_message_bytes[0] ^= 1;
                var server_continue = try cpace_oquake_plus.responderContinue(
                    std.testing.io,
                    &server_start,
                    &client_continue.continuation_message_bytes,
                    &registration.public_key,
                    &registration.kem_blind,
                    null,
                );
                defer cpace_oquake_plus.wipe(&server_continue);
                if (fault == 5) server_continue.continuation_message_bytes[0] ^= 1;
                var client_finish: InitiatorFinishState = undefined;
                var server_finish: ResponderFinishState = undefined;
                const client_finish_bytes = std.mem.asBytes(&client_finish);
                const server_finish_bytes = std.mem.asBytes(&server_finish);
                // Include padding in the check and use a valid representation for bool fields.
                @memset(client_finish_bytes, 1);
                @memset(server_finish_bytes, 1);
                defer cpace_oquake_plus.wipe(&client_finish);
                defer cpace_oquake_plus.wipe(&server_finish);
                if (fault < 6) {
                    try std.testing.expectError(
                        error.AuthenticationError,
                        cpace_oquake_plus.initiatorFinish(
                            &client_continue,
                            &server_continue.continuation_message_bytes,
                            &client_finish,
                        ),
                    );
                    try std.testing.expect(std.mem.allEqual(u8, client_finish_bytes, 1));
                    try expectWiped(&client_continue);
                    const invalid_response: [oquake_plus.final_response_len]u8 = @splat(0);
                    try std.testing.expectError(
                        error.AuthenticationError,
                        cpace_oquake_plus.responderFinish(
                            &server_continue,
                            &invalid_response,
                            &server_finish,
                        ),
                    );
                } else {
                    try cpace_oquake_plus.initiatorFinish(
                        &client_continue,
                        &server_continue.continuation_message_bytes,
                        &client_finish,
                    );
                    client_finish.finish_message_bytes[0] ^= 1;
                    try std.testing.expectError(
                        error.AuthenticationError,
                        cpace_oquake_plus.responderFinish(
                            &server_continue,
                            &client_finish.finish_message_bytes,
                            &server_finish,
                        ),
                    );
                }
                try std.testing.expect(std.mem.allEqual(u8, server_finish_bytes, 1));
                try expectWiped(&server_continue);
            }
        }

        test "draft-04 CPaceOQUAKE+ continuation errors consume state and preserve destinations" {
            var material = try testMaterial("correct password");
            defer cpace_oquake_plus.wipe(&material);
            var client_start = try initWithMaterial(
                std.testing.io,
                &material,
                "context",
                "",
                null,
            );
            defer cpace_oquake_plus.wipe(&client_start);
            var client_continue: InitiatorContinueState = undefined;
            const client_continue_bytes = std.mem.asBytes(&client_continue);
            @memset(client_continue_bytes, 1);
            defer cpace_oquake_plus.wipe(&client_continue);
            try std.testing.expectError(
                error.InvalidMessage,
                cpace_oquake_plus.initiatorContinue(std.testing.io, &client_start, "", &client_continue),
            );
            try expectWiped(&client_start);
            try std.testing.expect(std.mem.allEqual(u8, client_continue_bytes, 1));
            try std.testing.expectError(
                error.InvalidState,
                cpace_oquake_plus.initiatorContinue(std.testing.io, &client_start, "", &client_continue),
            );
            try std.testing.expect(std.mem.allEqual(u8, client_continue_bytes, 1));

            const invalid_key: [XWing.PublicKey.encoded_length]u8 = @splat(0xff);
            const kem_blind: [verifiers.kem_blind_len]u8 = @splat(0);
            // A valid msg3 reaches challenge generation, which rejects the registered key.
            for ([_]bool{ true, false }) |malformed_message| {
                var fresh_client = try initWithMaterial(
                    std.testing.io,
                    &material,
                    "context",
                    "",
                    null,
                );
                defer cpace_oquake_plus.wipe(&fresh_client);
                var server_start = try cpace_oquake_plus.respond(
                    std.testing.io,
                    &material.verifier,
                    &fresh_client.init_message_bytes,
                    "context",
                    "",
                    null,
                );
                defer cpace_oquake_plus.wipe(&server_start);
                const message: []const u8 = if (malformed_message) "" else continuation_blk: {
                    try cpace_oquake_plus.initiatorContinue(
                        std.testing.io,
                        &fresh_client,
                        &server_start.response_message_bytes,
                        &client_continue,
                    );
                    break :continuation_blk &client_continue.continuation_message_bytes;
                };
                var server_continue: ResponderContinueState = undefined;
                const server_continue_bytes = std.mem.asBytes(&server_continue);
                // Initialize padding as well, with a valid representation for bool fields.
                @memset(server_continue_bytes, 1);
                defer cpace_oquake_plus.wipe(&server_continue);
                try std.testing.expectError(
                    if (malformed_message) error.InvalidMessage else error.NonCanonical,
                    cpace_oquake_plus.responderContinue(
                        std.testing.io,
                        &server_start,
                        message,
                        &invalid_key,
                        &kem_blind,
                        &server_continue,
                    ),
                );
                try expectWiped(&server_start);
                try std.testing.expect(std.mem.allEqual(u8, server_continue_bytes, 1));
            }
        }

        test "draft-04 CPaceOQUAKE+ validates context before KSF allocation" {
            const oversized_context: [encoding.max_public_context_len + 1]u8 = @splat(0x61);
            const salt: [verifiers.salt_len]u8 = @splat(0);
            var client_start: cpace_oquake_plus.InitState align(64) = undefined;
            const client_start_bytes = std.mem.asBytes(&client_start);
            // Include padding and use a valid representation for bool fields.
            @memset(client_start_bytes, 1);
            defer cpace_oquake_plus.wipe(&client_start);
            try std.testing.expectError(error.ContextTooLong, cpace_oquake_plus.init(
                std.testing.io,
                std.testing.failing_allocator,
                "password",
                &salt,
                "alice",
                "server",
                &oversized_context,
                "",
                &client_start,
            ));
            try std.testing.expect(std.mem.allEqual(u8, client_start_bytes, 1));
            try std.testing.expectError(error.OutOfMemory, cpace_oquake_plus.init(
                std.testing.io,
                std.testing.failing_allocator,
                "password",
                &salt,
                "alice",
                "server",
                "context",
                "",
                &client_start,
            ));
            try std.testing.expect(std.mem.allEqual(u8, client_start_bytes, 1));
        }
    };
}
