const std = @import("std");
const cpace = @import("CpaceOQUAKEplus").cpace;
const encoding = @import("CpaceOQUAKEplus").encoding;

const point_len = cpace.point_len;
const key_len = cpace.key_len;
const InitiatorState = cpace.InitiatorState;
const ResponseState = cpace.ResponseState;
const Curve25519 = std.crypto.ecc.Curve25519;

comptime {
    _ = cpace;
}

pub fn Suite(
    comptime calculateGenerator: anytype,
    comptime multiply: anytype,
    comptime hashPublicContext: anytype,
) type {
    return struct {
        fn hex(comptime bytes: []const u8) [bytes.len / 2]u8 {
            var decoded: [bytes.len / 2]u8 = undefined;
            _ = std.fmt.hexToBytes(&decoded, bytes) catch unreachable;
            return decoded;
        }

        fn finishDiscardKey(
            initiator: *InitiatorState,
            responder_point: *const [point_len]u8,
            public_context: []const u8,
        ) !void {
            var key = try cpace.finish(initiator, responder_point, public_context, null);
            std.crypto.secureZero(u8, &key);
        }

        test "calculateGenerator is deterministic and binds both contexts" {
            const base = calculateGenerator(
                "password-related-string",
                "public-context",
                "secret-context",
            );
            const repeated = calculateGenerator(
                "password-related-string",
                "public-context",
                "secret-context",
            );
            const changed_public = calculateGenerator(
                "password-related-string",
                "other-public",
                "secret-context",
            );
            const changed_secret = calculateGenerator(
                "password-related-string",
                "public-context",
                "other-secret",
            );
            try std.testing.expectEqual(base.toBytes(), repeated.toBytes());
            try std.testing.expect(!std.mem.eql(u8, &base.toBytes(), &changed_public.toBytes()));
            try std.testing.expect(!std.mem.eql(u8, &base.toBytes(), &changed_secret.toBytes()));
        }

        test "CPace-21 X25519 published generator and multiplication vectors" {
            // CPace-21 Appendices B.1.1-B.1.4. These are published, independent values.
            const public_context = hex("7e4b4791d6a8ef019b936c79fb7f2c57");
            const expected_generator = hex(
                "d04bf6d41f6a289632a2e929fa29bebd51092512a7829fdde7d314b62f05a73f",
            );
            const generator = calculateGenerator(
                "Password",
                &public_context,
                "\x0bA_initiator\x0bB_responder",
            );
            try std.testing.expectEqual(expected_generator, generator.toBytes());
            const scalar_a = hex(
                "21b4f4bd9e64ed355c3eb676a28ebedaf6d8f17bdc365995b319097153044080",
            );
            const scalar_b = hex(
                "848b0779ff415f0af4ea14df9dd1d3c29ac41d836c7808896c4eba19c51ac40a",
            );
            const point_a = hex("1d13c89278cdadd826f6d8d7f887701430f8380ddc17611cdd6dc989ce0c9f32");
            const point_b = hex("248cccf6d5cdc3646f0ad593f9e6cef4e69d4945f8372e623512ecea32185623");
            const shared = hex("5b067effbdc0b2a0e1d907b21ebb25cfedb96a852179a847c37e43ee71322c6b");
            var actual: [point_len]u8 = undefined;
            try multiply(&scalar_a, generator.toBytes(), &actual);
            try std.testing.expectEqual(point_a, actual);
            try multiply(&scalar_b, generator.toBytes(), &actual);
            try std.testing.expectEqual(point_b, actual);
            try multiply(&scalar_a, point_b, &actual);
            try std.testing.expectEqual(shared, actual);
            try multiply(&scalar_b, point_a, &actual);
            try std.testing.expectEqual(shared, actual);
        }

        test "CPace-21 X25519 low-order and non-canonical published vectors" {
            // CPace-21 Appendix B.1.10 requires all twelve results, including the
            // non-zero cases that detect incorrectly retained high coordinate bits.
            const scalar = hex("af46e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449aff");
            const low_order = [_][point_len]u8{
                hex("0000000000000000000000000000000000000000000000000000000000000000"),
                hex("0100000000000000000000000000000000000000000000000000000000000000"),
                hex("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
                hex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
                hex("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
                hex("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
                hex("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
            };
            var response: ResponseState align(64) = undefined;
            defer cpace.wipe(&response);
            const response_bytes = std.mem.asBytes(&response);
            @memset(response_bytes, 0x5a);
            for (low_order) |point| {
                const untouched: [point_len]u8 = @splat(0x5a);
                var output = untouched;
                var state: InitiatorState = .{
                    .is_live = true,
                    .discrete_logarithm_ya = scalar,
                    .public_point_Ya = @splat(9),
                    .public_context_digest = hashPublicContext(""),
                };
                defer cpace.wipe(&state);
                try std.testing.expectError(
                    error.InvalidMessage,
                    multiply(&scalar, point, &output),
                );
                try std.testing.expectEqual(untouched, output);
                const untouched_key: [key_len]u8 = @splat(0x5a);
                var key = untouched_key;
                defer std.crypto.secureZero(u8, &key);
                try std.testing.expectError(
                    error.InvalidMessage,
                    cpace.finish(&state, &point, "", &key),
                );
                try std.testing.expectEqual(untouched_key, key);
                try std.testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&state), 0));
                try std.testing.expectError(
                    error.InvalidState,
                    cpace.finish(&state, &point, "", &key),
                );
                try std.testing.expectEqual(untouched_key, key);
                try std.testing.expectError(error.InvalidMessage, cpace.respond(
                    std.testing.io,
                    point,
                    "password",
                    "",
                    "",
                    &response,
                ));
                try std.testing.expect(std.mem.allEqual(u8, response_bytes, 0x5a));
                var high_bit = point;
                high_bit[31] |= 0x80;
                try std.testing.expectError(
                    error.InvalidMessage,
                    multiply(&scalar, high_bit, &output),
                );
                try std.testing.expectEqual(untouched, output);
            }
            const noncanonical = [_]struct { point: [point_len]u8, shared: [point_len]u8 }{
                .{
                    .point = hex(
                        "daffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                    ),
                    .shared = hex(
                        "d8e2c776bbacd510d09fd9278b7edcd25fc5ae9adfba3b6e040e8d3b71b21806",
                    ),
                },
                .{
                    .point = hex(
                        "dbffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                    ),
                    .shared = hex(
                        "c85c655ebe8be44ba9c0ffde69f2fe10194458d137f09bbff725ce58803cdb38",
                    ),
                },
                .{
                    .point = hex(
                        "d9ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                    ),
                    .shared = hex(
                        "db64dafa9b8fdd136914e61461935fe92aa372cb056314e1231bc4ec12417456",
                    ),
                },
                .{
                    .point = hex(
                        "cdeb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b880",
                    ),
                    .shared = hex(
                        "e062dcd5376d58297be2618c7498f55baa07d7e03184e8aada20bca28888bf7a",
                    ),
                },
                .{
                    .point = hex(
                        "4c9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f11d7",
                    ),
                    .shared = hex(
                        "993c6ad11c4c29da9a56f7691fd0ff8d732e49de6250b6c2e80003ff4629a175",
                    ),
                },
            };
            for (noncanonical) |vector| {
                var shared: [point_len]u8 = undefined;
                try multiply(&scalar, vector.point, &shared);
                try std.testing.expectEqual(vector.shared, shared);
            }
        }

        test "CPace ISK agreement and context binding" {
            const public_context = "public";
            const Scenario = enum { matching, public_mismatch, secret_mismatch };
            for ([_]Scenario{ .matching, .public_mismatch, .secret_mismatch }) |scenario| {
                var context_buffer = public_context.*;
                var initiator = try cpace.init(
                    std.testing.io,
                    "password",
                    &context_buffer,
                    "secret",
                    null,
                );
                defer cpace.wipe(&initiator);
                var responder = try cpace.respond(
                    std.testing.io,
                    initiator.public_point_Ya,
                    "password",
                    if (scenario == .public_mismatch) "changed-public" else public_context,
                    if (scenario == .secret_mismatch) "changed-secret" else "secret",
                    null,
                );
                defer cpace.wipe(&responder);
                context_buffer[0] ^= 1;
                var key = try cpace.finish(
                    &initiator,
                    &responder.public_point_Yb,
                    public_context,
                    null,
                );
                defer std.crypto.secureZero(u8, &key);
                try std.testing.expectEqual(
                    scenario == .matching,
                    std.mem.eql(u8, &responder.established_shared_secret_ISK, &key),
                );
                try std.testing.expect(!initiator.is_live);
                try std.testing.expect(std.mem.allEqual(u8, &initiator.discrete_logarithm_ya, 0));
                try std.testing.expect(std.mem.allEqual(u8, &initiator.public_point_Ya, 0));
                try std.testing.expectError(
                    error.InvalidState,
                    finishDiscardKey(&initiator, &responder.public_point_Yb, public_context),
                );
            }
        }

        test "CPace Finish rejects changed public context bytes and consumes state" {
            const public_context = "public";
            for ([_]bool{ false, true }) |mutate_context| {
                var context_buffer = public_context.*;
                var initiator = try cpace.init(
                    std.testing.io,
                    "password",
                    &context_buffer,
                    "",
                    null,
                );
                defer cpace.wipe(&initiator);
                const responder_point = Curve25519.basePoint.toBytes();
                if (mutate_context) context_buffer[0] ^= 1;
                const changed_context: []const u8 = if (mutate_context)
                    &context_buffer
                else
                    "public!";
                const untouched: [key_len]u8 = @splat(0x5a);
                var key = untouched;
                defer std.crypto.secureZero(u8, &key);
                try std.testing.expectError(
                    error.ContextMismatch,
                    cpace.finish(&initiator, &responder_point, changed_context, &key),
                );
                try std.testing.expectEqual(untouched, key);
                try std.testing.expect(!initiator.is_live);
                try std.testing.expect(std.mem.allEqual(u8, &initiator.discrete_logarithm_ya, 0));
                try std.testing.expect(std.mem.allEqual(u8, &initiator.public_point_Ya, 0));
                try std.testing.expect(std.mem.allEqual(u8, &initiator.public_context_digest, 0));
                try std.testing.expectError(
                    error.InvalidState,
                    finishDiscardKey(&initiator, &responder_point, public_context),
                );
            }
        }

        test "CPace context bound and wiped state rejection" {
            const context: [encoding.max_public_context_len + 1]u8 = @splat(0x42);
            const maximum = context[0..encoding.max_public_context_len];
            var initiator: InitiatorState align(64) = std.mem.zeroes(InitiatorState);
            defer cpace.wipe(&initiator);
            try cpace.init(std.testing.io, "password", maximum, "", &initiator);
            var responder: ResponseState align(64) = std.mem.zeroes(ResponseState);
            defer cpace.wipe(&responder);
            try cpace.respond(
                std.testing.io,
                initiator.public_point_Ya,
                "password",
                maximum,
                "",
                &responder,
            );
            var key = try cpace.finish(&initiator, &responder.public_point_Yb, maximum, null);
            defer std.crypto.secureZero(u8, &key);
            try std.testing.expect(std.mem.eql(u8, &responder.established_shared_secret_ISK, &key));

            var rejected_initiator: InitiatorState align(64) = undefined;
            defer cpace.wipe(&rejected_initiator);
            const initiator_bytes = std.mem.asBytes(&rejected_initiator);
            @memset(initiator_bytes, 1);
            try std.testing.expectError(
                error.BufferTooSmall,
                cpace.init(std.Io.failing, "password", &context, "", &rejected_initiator),
            );
            try std.testing.expect(std.mem.allEqual(u8, initiator_bytes, 1));

            var rejected_responder: ResponseState align(64) = undefined;
            defer cpace.wipe(&rejected_responder);
            const responder_bytes = std.mem.asBytes(&rejected_responder);
            @memset(responder_bytes, 0x5a);
            try std.testing.expectError(error.BufferTooSmall, cpace.respond(
                std.Io.failing,
                initiator.public_point_Ya,
                "password",
                &context,
                "",
                &rejected_responder,
            ));
            try std.testing.expect(std.mem.allEqual(u8, responder_bytes, 0x5a));

            var oversized = try cpace.init(std.testing.io, "password", maximum, "", null);
            defer cpace.wipe(&oversized);
            try std.testing.expectError(
                error.BufferTooSmall,
                finishDiscardKey(&oversized, &responder.public_point_Yb, &context),
            );
            try std.testing.expect(!oversized.is_live);
            try std.testing.expectEqual(
                @as([point_len]u8, @splat(0)),
                oversized.discrete_logarithm_ya,
            );
            try std.testing.expectError(
                error.InvalidState,
                finishDiscardKey(&oversized, &responder.public_point_Yb, maximum),
            );
            cpace.wipe(&initiator);
            try std.testing.expectError(
                error.InvalidState,
                finishDiscardKey(&initiator, &responder.public_point_Yb, maximum),
            );
        }

        test "PQPAKE-04 Appendix E.4 CPace full ISK and empty AD transcript" {
            // The published E.4 CPaceOQUAKE vector exercises both empty AD prefixes.
            const context = hex(
                "000000105f02c05f74ddc40c6a72580fcca6c10e00000006636c69656e740000" ++
                    "0006736572766572",
            );
            const scalar_a = hex(
                "1e2c3bbc8e3792c29232575e35cc4d80393fb8c42bd3987f4cb43c36b21021c0",
            );
            const scalar_b = hex(
                "1babee87af38b812ab8e4dd164b09624e38ee28b250755061e2d9d4d494d43a7",
            );
            const point_a = hex("bcb5882fe0e6dd63cc591f6395c2bed43267ece198751e3a3cfb57af04f07137");
            const point_b = hex("8fcefc32c6872b6fdc6294c7f1616d5e79cc06557fb1b7fba54f1a533821187b");
            const expected = hex(
                "76068b5b5bb45cd2ba4ebc558057af5d371c23a59d271de8c4ca8d589f5549e0" ++
                    "548e84c13d9c3c9dc7f33707edfcc6dfcba16113298b0282d0c531c800e04814",
            );
            const generator = calculateGenerator("password", &context, "");
            var public_point: [point_len]u8 = undefined;
            try multiply(&scalar_a, generator.toBytes(), &public_point);
            try std.testing.expectEqual(point_a, public_point);
            try multiply(&scalar_b, generator.toBytes(), &public_point);
            try std.testing.expectEqual(point_b, public_point);
            const untouched: [key_len]u8 = @splat(0x5a);
            for ([_]bool{ false, true }) |write_into| {
                var initiator: InitiatorState = .{
                    .is_live = true,
                    .discrete_logarithm_ya = scalar_a,
                    .public_point_Ya = point_a,
                    .public_context_digest = hashPublicContext(&context),
                };
                defer cpace.wipe(&initiator);
                var key: [key_len]u8 align(64) = untouched;
                defer std.crypto.secureZero(u8, &key);
                if (write_into) {
                    try cpace.finish(&initiator, &point_b, &context, &key);
                } else {
                    key = try cpace.finish(&initiator, &point_b, &context, null);
                }
                try std.testing.expectEqual(expected, key);
                try std.testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&initiator), 0));
                var rejected_key = untouched;
                defer std.crypto.secureZero(u8, &rejected_key);
                try std.testing.expectError(
                    error.InvalidState,
                    cpace.finish(&initiator, &point_b, &context, &rejected_key),
                );
                try std.testing.expectEqual(untouched, rejected_key);
            }
        }
    };
}
