const std = @import("std");
const oquake = @import("CpaceOQUAKEplus").oquake;
const encoding = @import("CpaceOQUAKEplus").encoding;
const ml_bua_skem = @import("CpaceOQUAKEplus").ml_bua_skem;

const key_len = oquake.key_len;
const confirm_len = oquake.confirm_len;
const masked_secret_len = oquake.masked_secret_len;
const max_initiation2_message_len = oquake.max_initiation2_message_len;
const max_response2_message_len = oquake.max_response2_message_len;
const max_public_context_len = oquake.max_public_context_len;
const max_secret_context_len = oquake.max_secret_context_len;
const HkdfSha256 = std.crypto.kdf.hkdf.HkdfSha256;
const MlBuaSkem1024 = ml_bua_skem.MlBuaSkem1024;

comptime {
    _ = oquake;
}

pub fn Suite(
    comptime effectivePrs: anytype,
    comptime mask: anytype,
    comptime sessionPrk: anytype,
) type {
    return struct {
        test "OQUAKE draft-04 recommended lengths and independent KDF fixture" {
            // Python 3 hashlib/hmac over the Section 6 formulas, independently from
            // Zig's HKDF and this implementation. Unlike the retired draft-02 hashes,
            // these expectations include LV contexts, rho, Nkc=32, and direct key expansion.
            try std.testing.expectEqual(@as(usize, 64), masked_secret_len);
            try std.testing.expectEqual(@as(usize, 32), confirm_len);
            try std.testing.expectEqual(@as(usize, 1660), max_initiation2_message_len);
            try std.testing.expectEqual(@as(usize, 1600), max_response2_message_len);
            const domain_separation_tag = hexBytes(
                "7de162c387ba1bad9c790e7e56bd245d6753d045185cbc3972eba34ddac1a9db",
            );
            var effective_prs = effectivePrs("password", "a", "bc");
            defer std.crypto.secureZero(u8, &effective_prs);
            try std.testing.expectEqualSlices(u8, &hexBytes(
                "ebcecb840dfef1df5ade68dd7f9bb06880c2e41b152f81fa0d0ee002cfeeee5f",
            ), &effective_prs);
            var other_effective_prs = effectivePrs("password", "ab", "c");
            defer std.crypto.secureZero(u8, &other_effective_prs);
            try std.testing.expect(!std.mem.eql(u8, &effective_prs, &other_effective_prs));

            const rho: [32]u8 = @splat(0x22);
            const nonce: [64]u8 = @splat(0x33);
            var public_key: [MlBuaSkem1024.public_key_length]u8 = undefined;
            const uniform_prefix = public_key[0..MlBuaSkem1024.ut_length];
            for (uniform_prefix, 0..) |*coefficient, index| coefficient.* = @truncate(index);
            @memcpy(public_key[MlBuaSkem1024.ut_length..], &rho);
            var masked_t: [MlBuaSkem1024.ut_length]u8 = undefined;
            mask(
                &masked_t,
                &effective_prs,
                &rho,
                &nonce,
                "T_pad",
                uniform_prefix,
            );
            var masked_secret: [masked_secret_len]u8 = undefined;
            mask(
                &masked_secret,
                &effective_prs,
                &rho,
                &masked_t,
                "s_pad",
                &nonce,
            );
            var digest: [32]u8 = undefined;
            std.crypto.hash.sha2.Sha256.hash(&masked_t, &digest, .{});
            try std.testing.expectEqualSlices(u8, &hexBytes(
                "ec21fffa14dfbde5b6566be6b4f31a5f57ec6cddabfb4e2ea12aa41e5a35ed82",
            ), &digest);
            try std.testing.expectEqualSlices(u8, &hexBytes(
                "11363d381f4b8e96c96a4f6deb06ab1200ee0f8c234a67fc8db6c864f07026e0" ++
                    "12ca91b339cdff392b306ab0382b37ac08ecd91173c7aebc6db95fe3eba62cbb",
            ), &masked_secret);
            const ciphertext: [1568]u8 = @splat(0x55);
            const kem_secret: [32]u8 = @splat(0x66);
            var session_prk = sessionPrk(
                &effective_prs,
                &masked_secret,
                &masked_t,
                &rho,
                &public_key,
                &ciphertext,
                &kem_secret,
            );
            defer std.crypto.secureZero(u8, &session_prk);
            try std.testing.expectEqualSlices(u8, &hexBytes(
                "002fae1de541625e5fc90dc91be4aa28b19a478ba1496d406494bbda7351fadf",
            ), &session_prk);
            var confirmation: [confirm_len]u8 = undefined;
            HkdfSha256.expand(&confirmation, domain_separation_tag ++ "confirm", session_prk);
            try std.testing.expectEqualSlices(u8, &hexBytes(
                "58dc948d740cfe7aa57244b8c52971bbf8b90400c162695b522bf527f4f462d8",
            ), &confirmation);
            var key: [key_len]u8 = undefined;
            defer std.crypto.secureZero(u8, &key);
            HkdfSha256.expand(&key, domain_separation_tag ++ "key", session_prk);
            try std.testing.expectEqualSlices(u8, &hexBytes(
                "dd73a92336e04ad1ea13406921f61948ec6290d94d331a0bc7757dbdb0f1d2d2",
            ), &key);
            const transcript_hash = try encoding.transcriptHash(
                "OQUAKE",
                &.{ "a", &masked_secret, &masked_t, &rho, &ciphertext, &confirmation },
            );
            try std.testing.expectEqualSlices(u8, &hexBytes(
                "cbe7bf26be1efb4169cb2d65ca21d5d4f779182e3337ee8a03b82074e2ef030a",
            ), &transcript_hash);
        }

        fn hexBytes(comptime encoded: []const u8) [encoded.len / 2]u8 {
            var result: [encoded.len / 2]u8 = undefined;
            _ = std.fmt.hexToBytes(&result, encoded) catch unreachable;
            return result;
        }

        // Correctness example: matching PRS and contexts produce equal session keys,
        // as required by draft-04 Section 6.
        // https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-6
        test "OQUAKE init respond finish derives matching keys" {
            const password_related_string: [key_len]u8 = @splat(0x42);
            const public_context = "session|alice|bob";
            const secret_context = "first-stage-key";

            var initiator_state = try oquake.init(
                std.testing.io,
                &password_related_string,
                public_context,
                secret_context,
                null,
            );
            defer oquake.wipe(&initiator_state);

            const initiation_message = &initiator_state.initiation2_message_bytes;
            var response_state = try oquake.respond(
                std.testing.io,
                initiation_message,
                password_related_string[0..],
                public_context,
                secret_context,
                null,
            );
            defer oquake.wipe(&response_state);

            const response_message = &response_state.response_message_bytes;
            var finished_shared_secret = try oquake.finish(
                std.testing.io,
                &initiator_state,
                response_message,
                null,
            );
            defer oquake.wipe(&finished_shared_secret);

            try std.testing.expectEqualSlices(
                u8,
                response_state.shared_secret[0..],
                finished_shared_secret.shared_secret[0..],
            );
            try std.testing.expectEqualSlices(
                u8,
                &response_state.transcript_hash,
                &finished_shared_secret.transcript_hash,
            );
            try std.testing.expectEqual(@as(u16, 0), initiator_state.initiation2_message_len);
            try std.testing.expectError(error.InvalidState, oquake.finish(
                std.testing.io,
                &initiator_state,
                response_message,
                null,
            ));
        }

        // These fixed-buffer limits are local; draft-04 Section 5 permits arbitrary
        // optional contexts. Exercise both input checks independently in each role.
        test "OQUAKE accepts exact context limits and rejects oversized contexts" {
            const password_related_string: [key_len]u8 = @splat(0x42);
            const public_context: [max_public_context_len + 1]u8 = @splat(0x31);
            const secret_context: [max_secret_context_len + 1]u8 = @splat(0x32);

            var initiator_state: oquake.InitiatorState align(64) = undefined;
            try oquake.init(
                std.testing.io,
                &password_related_string,
                public_context[0..max_public_context_len],
                secret_context[0..max_secret_context_len],
                &initiator_state,
            );
            defer oquake.wipe(&initiator_state);
            try std.testing.expectEqualSlices(
                u8,
                public_context[0..max_public_context_len],
                initiator_state.public_context[0..initiator_state.public_context_len],
            );

            const initiation_message = &initiator_state.initiation2_message_bytes;
            var response_state: oquake.ResponseState align(64) = undefined;
            try oquake.respond(
                std.testing.io,
                initiation_message,
                &password_related_string,
                public_context[0..max_public_context_len],
                secret_context[0..max_secret_context_len],
                &response_state,
            );
            defer oquake.wipe(&response_state);

            var rejected_initiator: oquake.InitiatorState align(64) = undefined;
            defer oquake.wipe(&rejected_initiator);
            const rejected_initiator_bytes = std.mem.asBytes(&rejected_initiator);
            @memset(rejected_initiator_bytes, 0x5a);
            var rejected_responder: oquake.ResponseState align(64) = undefined;
            defer oquake.wipe(&rejected_responder);
            const rejected_responder_bytes = std.mem.asBytes(&rejected_responder);
            @memset(rejected_responder_bytes, 0x5a);
            for ([_]bool{ false, true }) |oversized_public| {
                const public_len = max_public_context_len + @as(
                    usize,
                    @intFromBool(oversized_public),
                );
                const secret_len = max_secret_context_len + @as(
                    usize,
                    @intFromBool(!oversized_public),
                );
                const public = public_context[0..public_len];
                const secret = secret_context[0..secret_len];
                try std.testing.expectError(error.ContextTooLong, oquake.init(
                    std.testing.io,
                    &password_related_string,
                    public,
                    secret,
                    &rejected_initiator,
                ));
                try std.testing.expect(std.mem.allEqual(u8, rejected_initiator_bytes, 0x5a));
                try std.testing.expectError(error.ContextTooLong, oquake.respond(
                    std.testing.io,
                    initiation_message,
                    &password_related_string,
                    public,
                    secret,
                    &rejected_responder,
                ));
                try std.testing.expect(std.mem.allEqual(u8, rejected_responder_bytes, 0x5a));
            }

            var shared_secret = try oquake.finish(
                std.testing.io,
                &initiator_state,
                response_state.response_message_bytes[0..response_state.response_message_len],
                null,
            );
            defer oquake.wipe(&shared_secret);
            try std.testing.expectEqualSlices(
                u8,
                &response_state.shared_secret,
                &shared_secret.shared_secret,
            );
        }

        // The draft permits implicit errors for messages whose sizes are invalid.
        // https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-10
        test "OQUAKE rejects invalid message lengths" {
            const password_related_string: [key_len]u8 = @splat(0x42);
            const public_context = "session|alice|bob";
            const secret_context = "first-stage-key";

            const initiation_message: [max_initiation2_message_len + 1]u8 = @splat(0);
            var response_state: oquake.ResponseState align(64) = undefined;
            defer oquake.wipe(&response_state);
            const response_bytes = std.mem.asBytes(&response_state);
            @memset(response_bytes, 0x5a);
            for ([_]usize{ max_initiation2_message_len - 1, initiation_message.len }) |length| {
                try std.testing.expectError(error.InvalidMessage, oquake.respond(
                    std.testing.io,
                    initiation_message[0..length],
                    &password_related_string,
                    public_context,
                    secret_context,
                    &response_state,
                ));
                try std.testing.expect(std.mem.allEqual(u8, response_bytes, 0x5a));
            }

            const response_message: [max_response2_message_len + 1]u8 = @splat(0);
            var finished: oquake.FinishState = undefined;
            defer oquake.wipe(&finished);
            const finished_bytes = std.mem.asBytes(&finished);
            @memset(finished_bytes, 0x5a);
            for ([_]usize{ max_response2_message_len - 1, response_message.len }) |length| {
                var initiator = try oquake.init(
                    std.testing.io,
                    &password_related_string,
                    public_context,
                    secret_context,
                    null,
                );
                defer oquake.wipe(&initiator);

                try std.testing.expectError(error.InvalidMessage, oquake.finish(
                    std.testing.io,
                    &initiator,
                    response_message[0..length],
                    &finished,
                ));
                try std.testing.expect(std.mem.allEqual(u8, finished_bytes, 0x5a));
                try std.testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&initiator), 0));
            }
        }

        test "OQUAKE rejects corrupted and consumed state" {
            var initiator = try oquake.init(
                std.testing.io,
                "password",
                "public",
                "secret",
                null,
            );
            defer oquake.wipe(&initiator);
            var responder = try oquake.respond(
                std.testing.io,
                &initiator.initiation2_message_bytes,
                "password",
                "public",
                "secret",
                null,
            );
            defer oquake.wipe(&responder);
            var finished: oquake.FinishState = undefined;
            defer oquake.wipe(&finished);
            const finished_bytes = std.mem.asBytes(&finished);
            @memset(finished_bytes, 0x5a);

            const public_context_len = initiator.public_context_len;
            initiator.public_context_len = std.math.maxInt(u16);
            try std.testing.expectError(error.InvalidState, oquake.finish(
                std.testing.io,
                &initiator,
                &responder.response_message_bytes,
                &finished,
            ));
            try std.testing.expect(std.mem.allEqual(u8, finished_bytes, 0x5a));

            initiator.public_context_len = public_context_len;
            try oquake.finish(
                std.testing.io,
                &initiator,
                &responder.response_message_bytes,
                &finished,
            );
            try std.testing.expectEqualSlices(u8, &responder.shared_secret, &finished.shared_secret);
            try std.testing.expectEqualSlices(u8, &responder.transcript_hash, &finished.transcript_hash);
            try std.testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&initiator), 0));

            @memset(finished_bytes, 0x5a);
            try std.testing.expectError(error.InvalidState, oquake.finish(
                std.testing.io,
                &initiator,
                &responder.response_message_bytes,
                &finished,
            ));
            try std.testing.expect(std.mem.allEqual(u8, finished_bytes, 0x5a));
            oquake.wipe(&responder);
            try std.testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&responder), 0));
        }

        test "OQUAKE accepts empty PRS and contexts" {
            var initiator = try oquake.init(
                std.testing.io,
                "",
                "",
                "",
                null,
            );
            defer oquake.wipe(&initiator);
            var responder = try oquake.respond(
                std.testing.io,
                &initiator.initiation2_message_bytes,
                "",
                "",
                "",
                null,
            );
            defer oquake.wipe(&responder);
            var completed = try oquake.finish(
                std.testing.io,
                &initiator,
                &responder.response_message_bytes,
                null,
            );
            defer oquake.wipe(&completed);
            try std.testing.expectEqualSlices(
                u8,
                &responder.shared_secret,
                &completed.shared_secret,
            );
            try std.testing.expectEqualSlices(
                u8,
                &responder.transcript_hash,
                &completed.transcript_hash,
            );
        }

        test "OQUAKE tampered initiation fields and ciphertext prevent matching keys" {
            const offsets = [_]usize{ 0, masked_secret_len, max_initiation2_message_len - 1 };
            for (offsets) |offset| {
                var initiator = try oquake.init(
                    std.testing.io,
                    "password",
                    "public",
                    "secret",
                    null,
                );
                defer oquake.wipe(&initiator);
                var tampered = initiator.initiation2_message_bytes;
                tampered[offset] ^= 1;
                var responder = try oquake.respond(
                    std.testing.io,
                    &tampered,
                    "password",
                    "public",
                    "secret",
                    null,
                );
                defer oquake.wipe(&responder);
                var completed = try oquake.finish(
                    std.testing.io,
                    &initiator,
                    &responder.response_message_bytes,
                    null,
                );
                defer oquake.wipe(&completed);
                try std.testing.expect(
                    !std.mem.eql(u8, &responder.shared_secret, &completed.shared_secret),
                );
                try std.testing.expect(
                    !std.mem.eql(u8, &responder.transcript_hash, &completed.transcript_hash),
                );
            }
            var initiator = try oquake.init(
                std.testing.io,
                "password",
                "public",
                "secret",
                null,
            );
            defer oquake.wipe(&initiator);
            var responder = try oquake.respond(
                std.testing.io,
                &initiator.initiation2_message_bytes,
                "password",
                "public",
                "secret",
                null,
            );
            defer oquake.wipe(&responder);
            var tampered = responder.response_message_bytes;
            tampered[0] ^= 1;
            var completed = try oquake.finish(
                std.testing.io,
                &initiator,
                &tampered,
                null,
            );
            defer oquake.wipe(&completed);
            try std.testing.expect(
                !std.mem.eql(u8, &responder.shared_secret, &completed.shared_secret),
            );
            try std.testing.expect(
                !std.mem.eql(u8, &responder.transcript_hash, &completed.transcript_hash),
            );
        }

        // Security behavior: a modified confirmation yields a random key rather than
        // the responder key, without a distinct authentication oracle.
        // https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-6.3
        test "OQUAKE tampered confirmation returns random key" {
            const password_related_string: [key_len]u8 = @splat(0x42);
            const public_context = "session|alice|bob";
            const secret_context = "first-stage-key";

            var initiator_state = try oquake.init(
                std.testing.io,
                &password_related_string,
                public_context,
                secret_context,
                null,
            );
            defer oquake.wipe(&initiator_state);

            const initiation_message = &initiator_state.initiation2_message_bytes;
            var response_state = try oquake.respond(
                std.testing.io,
                initiation_message,
                password_related_string[0..],
                public_context,
                secret_context,
                null,
            );
            defer oquake.wipe(&response_state);

            try std.testing.expectEqual(
                @as(u16, max_response2_message_len),
                response_state.response_message_len,
            );

            var tampered_response_message = response_state.response_message_bytes;
            tampered_response_message[tampered_response_message.len - 1] ^= 0x01;

            var tampered_shared_secret = try oquake.finish(
                std.testing.io,
                &initiator_state,
                tampered_response_message[0..],
                null,
            );
            defer oquake.wipe(&tampered_shared_secret);

            try std.testing.expect(!std.mem.eql(
                u8,
                response_state.shared_secret[0..],
                tampered_shared_secret.shared_secret[0..],
            ));
            try std.testing.expectEqual(@as(u16, 0), initiator_state.initiation2_message_len);
            try std.testing.expect(!std.mem.eql(
                u8,
                &response_state.transcript_hash,
                &tampered_shared_secret.transcript_hash,
            ));
        }

        // Security behavior: disagreement on any bound input prevents matching keys
        // while preserving the response wire shape.
        // https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-6
        test "OQUAKE mismatched PRS or context returns shaped random session" {
            const initiator_password_related_string: [key_len]u8 = @splat(0x42);
            const responder_password_related_string: [key_len]u8 = @splat(0x43);
            const public_context = "session|alice|bob";
            const secret_context = "first-stage-key";
            const mismatch_cases = [_]struct {
                password_related_string: [key_len]u8,
                public_context: []const u8,
                secret_context: []const u8,
            }{
                .{
                    .password_related_string = responder_password_related_string,
                    .public_context = public_context,
                    .secret_context = secret_context,
                },
                .{
                    .password_related_string = initiator_password_related_string,
                    .public_context = "other-session|alice|bob",
                    .secret_context = secret_context,
                },
                .{
                    .password_related_string = initiator_password_related_string,
                    .public_context = public_context,
                    .secret_context = "other-first-stage-key",
                },
            };

            for (mismatch_cases) |mismatch| {
                var initiator_state = try oquake.init(
                    std.testing.io,
                    &initiator_password_related_string,
                    public_context,
                    secret_context,
                    null,
                );
                defer oquake.wipe(&initiator_state);

                const initiation_message = &initiator_state.initiation2_message_bytes;
                var response_state = try oquake.respond(
                    std.testing.io,
                    initiation_message,
                    mismatch.password_related_string[0..],
                    mismatch.public_context,
                    mismatch.secret_context,
                    null,
                );
                defer oquake.wipe(&response_state);

                try std.testing.expectEqual(
                    @as(u16, max_response2_message_len),
                    response_state.response_message_len,
                );

                const response_message = &response_state.response_message_bytes;
                var finished_shared_secret = try oquake.finish(
                    std.testing.io,
                    &initiator_state,
                    response_message,
                    null,
                );
                defer oquake.wipe(&finished_shared_secret);

                try std.testing.expect(!std.mem.eql(
                    u8,
                    response_state.shared_secret[0..],
                    finished_shared_secret.shared_secret[0..],
                ));
            }
        }
    };
}
