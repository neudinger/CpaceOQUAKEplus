const std = @import("std");
const oquake_plus = @import("CpaceOQUAKEplus").oquake_plus;
const verifiers = @import("CpaceOQUAKEplus").verifiers;
const domain_separation_tag = @import("CpaceOQUAKEplus").domain_separation_tag;

const key_len = oquake_plus.key_len;
const ciphertext_len = oquake_plus.ciphertext_len;
const encrypted_len = oquake_plus.encrypted_len;
const challenge_len = oquake_plus.challenge_len;
const ChallengeState = oquake_plus.ChallengeState;
const ConfirmationState = oquake_plus.ConfirmationState;
const VerifiedState = oquake_plus.VerifiedState;
const InitiatorState = oquake_plus.InitiatorState;
const RespondState = oquake_plus.RespondState;
const FinishState = oquake_plus.FinishState;
const VerifyState = oquake_plus.VerifyState;
const XWing = std.crypto.kem.hybrid.MlKem768X25519;
const MlKem768 = std.crypto.kem.ml_kem.MLKem768;
const X25519 = std.crypto.dh.X25519;
const Hkdf = std.crypto.kdf.hkdf.HkdfSha256;

comptime {
    _ = oquake_plus;
}

pub fn Suite(comptime testDecl: anytype) type {
    return struct {
        const low_order_x25519 = testDecl(oquake_plus, "low_order_x25519");
        const xwingScalarProduct = testDecl(oquake_plus, "xwingScalarProduct");
        const xwingSelectCoordinate = testDecl(oquake_plus, "xwingSelectCoordinate");
        const xwingMaskProduct = testDecl(oquake_plus, "xwingMaskProduct");
        const decapsulateXWing = testDecl(oquake_plus, "decapsulateXWing");

        const TestRegistration = struct {
            seed: [verifiers.password_confirmation_seed_len]u8 = @splat(0x53),
            kem_blind: [32]u8 = @splat(0x64),
            verifier: [32]u8 = @splat(0x42),

            fn publicKey(self: *const @This()) ![XWing.PublicKey.encoded_length]u8 {
                var kem_seed: [verifiers.password_confirmation_seed_len]u8 = undefined;
                defer std.crypto.secureZero(u8, &kem_seed);
                verifiers.deriveKEMSeed(
                    &kem_seed,
                    &self.seed,
                    &self.kem_blind,
                );
                var key_pair = try XWing.KeyPair.generateDeterministic(kem_seed);
                defer std.crypto.secureZero(u8, std.mem.asBytes(&key_pair.secret_key));
                return key_pair.public_key.toBytes();
            }
        };

        test "X-Wing low-order adapter preserves all RFC 7748 aliases" {
            const scalar = @as([X25519.secret_length]u8, @splat(0x51));
            const zero = @as([X25519.shared_length]u8, @splat(0));
            // CPace-21 Appendix B.1.10 separately verifies that these encodings
            // trigger Zig's identity error in the ordinary X25519 API.
            for (low_order_x25519) |point| {
                var alias = point;
                alias[31] |= 0x80;
                try std.testing.expectError(
                    error.IdentityElement,
                    X25519.scalarmult(scalar, point),
                );
                try std.testing.expectError(
                    error.IdentityElement,
                    X25519.scalarmult(scalar, alias),
                );
                try std.testing.expectEqual(zero, try xwingScalarProduct(&scalar, &point));
                try std.testing.expectEqual(zero, try xwingScalarProduct(&scalar, &alias));
            }

            const base = [_]u8{9} ++ @as([31]u8, @splat(0));
            const base_alias = [_]u8{0xf6} ++ @as([30]u8, @splat(0xff)) ++ [_]u8{0xff};
            const ordinary = try X25519.scalarmult(scalar, base);
            try std.testing.expectEqual(ordinary, try xwingScalarProduct(&scalar, &base));
            try std.testing.expectEqual(ordinary, try xwingScalarProduct(&scalar, &base_alias));
        }

        test "X-Wing classified coordinate selection and output mask" {
            const base = [_]u8{9} ++ @as([31]u8, @splat(0));
            const ordinary = [_]u8{3} ++ @as([31]u8, @splat(0));
            const result = @as([X25519.shared_length]u8, @splat(0xa7));
            const zero = @as([X25519.shared_length]u8, @splat(0));
            for ([_][X25519.public_length]u8{
                @splat(0),
                low_order_x25519[2],
                low_order_x25519[5],
                ordinary,
            }, 0..) |point, index| {
                var coordinate = point;
                var masked = result;
                std.crypto.timing_safe.classify(&coordinate);
                std.crypto.timing_safe.classify(&masked);
                const keep = xwingSelectCoordinate(&coordinate);
                xwingMaskProduct(&masked, keep);
                std.crypto.timing_safe.declassify(&coordinate);
                std.crypto.timing_safe.declassify(&masked);
                try std.testing.expectEqual(if (index < 3) base else ordinary, coordinate);
                try std.testing.expectEqual(if (index < 3) zero else result, masked);
            }
        }

        test "draft-04 X-Wing combines low-order ciphertexts with ML-KEM implicit rejection" {
            const kem_seed: [verifiers.password_confirmation_seed_len]u8 = @splat(7);
            var ciphertext: [ciphertext_len]u8 = @splat(0);
            // Known answers from Go 1.27 crypto/mlkem, crypto/ecdh and crypto/sha3,
            // with ss_X = 0. The high bit is ignored by X25519 and bound by the combiner.
            const expected_hex = [_][]const u8{
                "5e1a51146b2c96215774828ff0aad1ae7e6887bed7e8eae73c7f0dd3578628b3",
                "ff8a2f89a183518bbab23070cfed819abff7e4b7a6e123ccc5d04139ec8e81d5",
            };
            for ([_]u8{ 0, 0x80 }, expected_hex) |last_byte, hex| {
                ciphertext[ciphertext.len - 1] = last_byte;
                var actual: [XWing.EncapsulatedSecret.shared_length]u8 = undefined;
                defer std.crypto.secureZero(u8, &actual);
                try decapsulateXWing(&kem_seed, &ciphertext, &actual);
                var expected: [key_len]u8 = undefined;
                _ = try std.fmt.hexToBytes(&expected, hex);
                try std.testing.expectEqualSlices(u8, &expected, &actual);
            }
        }

        test "draft-04 PC verifies confirmation with a low-order X-Wing ciphertext" {
            const registration: TestRegistration = .{};
            const shared_key: [key_len]u8 = @splat(0x85);
            const transcript: [32]u8 = @splat(0x96);
            const recipient = XWing.PublicKey.fromBytes(&try registration.publicKey());
            const randomness: [XWing.encaps_seed_length]u8 = @splat(5);
            var encapsulated = try recipient.encapsDeterministic(&randomness);
            defer std.crypto.secureZero(u8, std.mem.asBytes(&encapsulated));
            // Keep a valid ML-KEM component, and use the low-order X25519 coordinate 1.
            const x25519_ciphertext = encapsulated.ciphertext[MlKem768.ciphertext_length..];
            @memset(x25519_ciphertext, 0);
            x25519_ciphertext[0] = 1;

            var challenge: [challenge_len]u8 = undefined;
            var foreign_challenge: [challenge_len]u8 = undefined;
            const foreign_domain: [32]u8 = @splat(0x31);
            // Go 1.27 generated both confirmation values independently for this
            // registration, with the preferred and a foreign PC domain tag.
            inline for (.{
                .{ &challenge, domain_separation_tag, "73daa8d8a2bf3c739188b82ed7dcaa8f2a3f0e2d5cc389aede449a9229fdc4e2" },
                .{ &foreign_challenge, foreign_domain, "04b1b96770e4ad9fb3d5ad3730de310dac915f8e0258f04483c0f793204e22d7" },
            }) |vector| {
                const message = vector[0];
                Hkdf.expand(message[0..encrypted_len], vector[1] ++ "OTP", shared_key);
                for (message[0..ciphertext_len], encapsulated.ciphertext) |*byte, ciphertext| {
                    byte.* ^= ciphertext;
                }
                for (message[ciphertext_len..encrypted_len], registration.kem_blind) |*byte, blind| {
                    byte.* ^= blind;
                }
                _ = try std.fmt.hexToBytes(message[encrypted_len..], vector[2]);
            }
            var confirmation = try oquake_plus.respondToChallenge(
                &shared_key,
                &transcript,
                &registration.seed,
                &challenge,
                null,
            );
            defer oquake_plus.wipe(&confirmation);
            var client_key: [key_len]u8 = undefined;
            defer std.crypto.secureZero(u8, &client_key);
            try oquake_plus.takeKey(&confirmation, &client_key);
            inline for (.{
                .{
                    &client_key,
                    "394484ac880cbacb9660f729dcbcd5795d89c417b94212dce514f2d3a430f7f4",
                },
                .{
                    &confirmation.response_message_bytes,
                    "58c3d95039a4aabc4b860a754de6db0aeb64cd663e2c85a25932f1bcacae520c",
                },
                .{
                    &confirmation.transcript_hash,
                    "598939a00b36bb2a2c6808a3ee22a7f9cecf9b8d456855f8f20c3e72d7b9af65",
                },
            }) |vector| {
                var expected: [32]u8 = undefined;
                _ = try std.fmt.hexToBytes(&expected, vector[1]);
                try std.testing.expectEqualSlices(u8, &expected, vector[0]);
            }

            challenge[encrypted_len] ^= 1;
            var previous = confirmation;
            defer oquake_plus.wipe(&previous);
            try std.testing.expectError(
                error.AuthenticationError,
                oquake_plus.respondToChallenge(
                    &shared_key,
                    &transcript,
                    &registration.seed,
                    &foreign_challenge,
                    &confirmation,
                ),
            );
            try std.testing.expect(std.meta.eql(previous, confirmation));
            try std.testing.expectError(
                error.AuthenticationError,
                oquake_plus.respondToChallenge(
                    &shared_key,
                    &transcript,
                    &registration.seed,
                    &challenge,
                    &confirmation,
                ),
            );
            try std.testing.expect(std.meta.eql(previous, confirmation));
            try std.testing.expectError(
                error.InvalidMessage,
                oquake_plus.respondToChallenge(
                    &shared_key,
                    &transcript,
                    &registration.seed,
                    challenge[0 .. challenge.len - 1],
                    &confirmation,
                ),
            );
            try std.testing.expect(std.meta.eql(previous, confirmation));
        }

        test "draft-04 PC confirms key and transcript and transfers each key once" {
            const registration: TestRegistration = .{};
            const public_key = try registration.publicKey();
            const shared_key: [32]u8 = @splat(0x85);
            const transcript: [32]u8 = @splat(0x96);
            var challenge = try oquake_plus.challenge(
                std.testing.io,
                &shared_key,
                &transcript,
                &public_key,
                &registration.kem_blind,
                null,
            );
            defer oquake_plus.wipe(&challenge);
            const challenge_message = oquake_plus.challengeMessage(&challenge);
            var confirmation: ConfirmationState align(64) = undefined;
            defer oquake_plus.wipe(&confirmation);
            try oquake_plus.respondToChallenge(
                &shared_key,
                &transcript,
                &registration.seed,
                challenge_message,
                &confirmation,
            );
            {
                var value_confirmation = try oquake_plus.respondToChallenge(
                    &shared_key,
                    &transcript,
                    &registration.seed,
                    challenge_message,
                    null,
                );
                defer oquake_plus.wipe(&value_confirmation);
                try std.testing.expect(std.meta.eql(value_confirmation, confirmation));
            }
            // Use identical inputs to compare the two targets. Each call consumes its challenge.
            var value_challenge = challenge;
            defer oquake_plus.wipe(&value_challenge);
            const response = &confirmation.response_message_bytes;
            var by_value = try oquake_plus.verifyConfirmation(
                &value_challenge,
                response,
                null,
            );
            defer oquake_plus.wipe(&by_value);
            var verified: VerifiedState align(64) = undefined;
            defer oquake_plus.wipe(&verified);
            try oquake_plus.verifyConfirmation(
                &challenge,
                response,
                &verified,
            );
            try std.testing.expect(std.meta.eql(by_value, verified));
            try std.testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&value_challenge), 0));
            try std.testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&challenge), 0));
            try std.testing.expectEqualSlices(
                u8,
                &confirmation.transcript_hash,
                &verified.transcript_hash,
            );
            var client_key: [key_len]u8 align(64) = undefined;
            defer std.crypto.secureZero(u8, &client_key);
            try oquake_plus.takeKey(&confirmation, &client_key);
            var server_key = try oquake_plus.takeKey(&verified, null);
            defer std.crypto.secureZero(u8, &server_key);
            try std.testing.expectEqualSlices(u8, &client_key, &server_key);
            try std.testing.expect(std.mem.allEqual(u8, &confirmation.client_key, 0));
            try std.testing.expect(std.mem.allEqual(u8, &verified.server_key, 0));
            inline for (.{ &confirmation, &verified }) |state| {
                try std.testing.expect(!state.key_available);
                var unavailable: [key_len]u8 = @splat(0x5a);
                try std.testing.expectError(
                    error.InvalidState,
                    oquake_plus.takeKey(state, &unavailable),
                );
                try std.testing.expect(std.mem.allEqual(u8, &unavailable, 0x5a));
                try std.testing.expectError(
                    error.InvalidState,
                    oquake_plus.takeKey(state, null),
                );
            }
        }

        test "draft-04 PC transfers an available all-zero key once" {
            var confirmation = std.mem.zeroes(ConfirmationState);
            defer oquake_plus.wipe(&confirmation);
            confirmation.key_available = true;

            var key = try oquake_plus.takeKey(&confirmation, null);
            defer std.crypto.secureZero(u8, &key);
            try std.testing.expect(std.mem.allEqual(u8, &key, 0));
            var unavailable_key: [key_len]u8 = @splat(0x5a);
            try std.testing.expectError(
                error.InvalidState,
                oquake_plus.takeKey(&confirmation, &unavailable_key),
            );
            try std.testing.expect(std.mem.allEqual(u8, &unavailable_key, 0x5a));
        }

        test "draft-04 PC rejects every challenge field, wrong key, transcript, and seed" {
            const registration: TestRegistration = .{};
            const public_key = try registration.publicKey();
            const shared_key: [32]u8 = @splat(0x85);
            const transcript: [32]u8 = @splat(0x96);
            var challenge = try oquake_plus.challenge(
                std.testing.io,
                &shared_key,
                &transcript,
                &public_key,
                &registration.kem_blind,
                null,
            );
            defer oquake_plus.wipe(&challenge);
            const message = oquake_plus.challengeMessage(&challenge);
            for ([_]usize{ 0, ciphertext_len, encrypted_len }) |offset| {
                var altered = message[0..challenge_len].*;
                altered[offset] ^= 1;
                try std.testing.expectError(
                    error.AuthenticationError,
                    oquake_plus.respondToChallenge(
                        &shared_key,
                        &transcript,
                        &registration.seed,
                        &altered,
                        null,
                    ),
                );
            }
            const wrong: [32]u8 = @splat(0xbb);
            try std.testing.expectError(
                error.AuthenticationError,
                oquake_plus.respondToChallenge(
                    &wrong,
                    &transcript,
                    &registration.seed,
                    message,
                    null,
                ),
            );
            try std.testing.expectError(
                error.AuthenticationError,
                oquake_plus.respondToChallenge(
                    &shared_key,
                    &wrong,
                    &registration.seed,
                    message,
                    null,
                ),
            );
            try std.testing.expectError(
                error.AuthenticationError,
                oquake_plus.respondToChallenge(
                    &shared_key,
                    &transcript,
                    &wrong,
                    message,
                    null,
                ),
            );
            try std.testing.expectError(
                error.InvalidMessage,
                oquake_plus.respondToChallenge(
                    &shared_key,
                    &transcript,
                    &registration.seed,
                    message[0 .. message.len - 1],
                    null,
                ),
            );
            const trailing = message[0..challenge_len].* ++ [_]u8{0};
            try std.testing.expectError(
                error.InvalidMessage,
                oquake_plus.respondToChallenge(
                    &shared_key,
                    &transcript,
                    &registration.seed,
                    &trailing,
                    null,
                ),
            );
        }

        test "draft-04 PC server key stays inaccessible after invalid response or wiped state" {
            const registration: TestRegistration = .{};
            const public_key = try registration.publicKey();
            const shared_key: [32]u8 = @splat(0x85);
            const transcript: [32]u8 = @splat(0x96);
            var challenge = try oquake_plus.challenge(
                std.testing.io,
                &shared_key,
                &transcript,
                &public_key,
                &registration.kem_blind,
                null,
            );
            defer oquake_plus.wipe(&challenge);
            var confirmation = try oquake_plus.respondToChallenge(
                &shared_key,
                &transcript,
                &registration.seed,
                oquake_plus.challengeMessage(&challenge),
                null,
            );
            defer oquake_plus.wipe(&confirmation);
            var altered = confirmation.response_message_bytes;
            altered[0] ^= 1;
            const previous: VerifiedState = .{
                .server_key = @splat(0x5a),
                .key_available = false,
                .transcript_hash = @splat(0x5a),
            };
            var verified = previous;
            defer oquake_plus.wipe(&verified);
            try std.testing.expectError(
                error.AuthenticationError,
                oquake_plus.verifyConfirmation(
                    &challenge,
                    &altered,
                    &verified,
                ),
            );
            try std.testing.expect(std.meta.eql(previous, verified));
            try std.testing.expectEqual(0, oquake_plus.challengeMessage(&challenge).len);
            try std.testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&challenge), 0));
            for (0..2) |malformed_index| {
                var fresh = try oquake_plus.challenge(
                    std.testing.io,
                    &shared_key,
                    &transcript,
                    &public_key,
                    &registration.kem_blind,
                    null,
                );
                defer oquake_plus.wipe(&fresh);
                const trailing = altered ++ [_]u8{0};
                const malformed: []const u8 = if (malformed_index == 0)
                    altered[0..31]
                else
                    &trailing;
                try std.testing.expectError(
                    error.InvalidMessage,
                    oquake_plus.verifyConfirmation(
                        &fresh,
                        malformed,
                        null,
                    ),
                );
                try std.testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&fresh), 0));
            }
            oquake_plus.wipe(&challenge);
            inline for (.{ null, &verified }) |output| {
                try std.testing.expectError(
                    error.InvalidState,
                    oquake_plus.verifyConfirmation(
                        &challenge,
                        &confirmation.response_message_bytes,
                        output,
                    ),
                );
            }
            try std.testing.expect(std.meta.eql(previous, verified));
            try std.testing.expect(!@hasField(ChallengeState, "server_key"));
            try std.testing.expect(!@hasField(@FieldType(ChallengeState, "opaque_storage"), "server_key"));
        }

        test "draft-04 OQUAKE+ init preserves its destination on allocation failure" {
            const salt: [verifiers.salt_len]u8 = @splat(0x53);
            var initiation: InitiatorState = undefined;
            defer oquake_plus.wipe(&initiation);
            const destination = std.mem.asBytes(&initiation);
            @memset(destination, 0x5a);
            inline for (.{ null, &initiation }) |target| {
                try std.testing.expectError(error.OutOfMemory, oquake_plus.init(
                    std.testing.io,
                    std.testing.failing_allocator,
                    "password",
                    &salt,
                    "client",
                    "server",
                    "session",
                    "secret",
                    target,
                ));
                try std.testing.expect(std.mem.allEqual(u8, destination, 0x5a));
            }
        }

        test "draft-04 OQUAKE+ cached initiation preserves its destination on invalid context" {
            const registration: TestRegistration = .{};
            const material: verifiers.MaterialState = .{
                .verifier = registration.verifier,
                .seed = registration.seed,
            };
            const oquake = @import("CpaceOQUAKEplus").oquake;
            const oversized_context: [oquake.max_public_context_len + 1]u8 = @splat(0x42);
            var initiation: InitiatorState align(64) = undefined;
            defer oquake_plus.wipe(&initiation);
            const destination = std.mem.asBytes(&initiation);
            @memset(destination, 0x5a);
            try std.testing.expectError(error.ContextTooLong, oquake_plus.initWithMaterial(
                std.testing.io,
                &material,
                &oversized_context,
                "secret",
                &initiation,
            ));
            try std.testing.expect(std.mem.allEqual(u8, destination, 0x5a));
        }

        test "draft-04 OQUAKE+ respond preserves its destination on failure" {
            const registration: TestRegistration = .{};
            var public_key = try registration.publicKey();
            @memset(public_key[public_key.len - X25519.public_length ..], 0);
            const material: verifiers.MaterialState = .{
                .verifier = registration.verifier,
                .seed = registration.seed,
            };
            var initiation = try oquake_plus.initWithMaterial(
                std.testing.io,
                &material,
                "session",
                "secret",
                null,
            );
            defer oquake_plus.wipe(&initiation);
            const message = oquake_plus.initiationMessage(&initiation);

            var response: RespondState = undefined;
            defer oquake_plus.wipe(&response);
            const destination = std.mem.asBytes(&response);
            @memset(destination, 1); // Keep the bool fields valid.
            for ([_]struct { message: []const u8, expected_error: anyerror }{
                .{ .message = message[0 .. message.len - 1], .expected_error = error.InvalidMessage },
                .{ .message = message, .expected_error = error.IdentityElement },
            }) |input| {
                try std.testing.expectError(input.expected_error, oquake_plus.respond(
                    std.testing.io,
                    &registration.verifier,
                    "session",
                    "secret",
                    input.message,
                    &public_key,
                    &registration.kem_blind,
                    &response,
                ));
                try std.testing.expect(std.mem.allEqual(u8, destination, 1));
            }
        }

        test "draft-04 OQUAKE+ wrapper completes and consumes states" {
            const registration: TestRegistration = .{};
            const public_key = try registration.publicKey();
            const material: verifiers.MaterialState = .{
                .verifier = registration.verifier,
                .seed = registration.seed,
            };
            var initiation: InitiatorState = try oquake_plus.initWithMaterial(
                std.testing.io,
                &material,
                "session",
                "secret",
                null,
            );
            defer oquake_plus.wipe(&initiation);
            var response: RespondState align(64) = undefined;
            defer oquake_plus.wipe(&response);
            try oquake_plus.respond(
                std.testing.io,
                &registration.verifier,
                "session",
                "secret",
                oquake_plus.initiationMessage(&initiation),
                &public_key,
                &registration.kem_blind,
                &response,
            );
            var finish: FinishState align(64) = try oquake_plus.finish(
                std.testing.io,
                &initiation,
                oquake_plus.responseMessage(&response),
                null,
            );
            defer oquake_plus.wipe(&finish);
            try std.testing.expectEqual(0, oquake_plus.initiationMessage(&initiation).len);
            const finished: *align(64) const FinishState = &finish;
            try std.testing.expectEqual(oquake_plus.final_response_len, oquake_plus.responseMessage(finished).len);
            try std.testing.expectError(
                error.InvalidState,
                oquake_plus.finish(
                    std.testing.io,
                    &initiation,
                    oquake_plus.responseMessage(&response),
                    null,
                ),
            );
            var verified: VerifyState align(64) = undefined;
            try oquake_plus.verify(
                &response,
                oquake_plus.responseMessage(&finish),
                &verified,
            );
            defer oquake_plus.wipe(&verified);
            try std.testing.expectEqual(0, oquake_plus.responseMessage(&response).len);
            try std.testing.expectError(
                error.InvalidState,
                oquake_plus.verify(
                    &response,
                    oquake_plus.responseMessage(&finish),
                    null,
                ),
            );
            var client_key = try oquake_plus.takeKey(&finish, null);
            defer std.crypto.secureZero(u8, &client_key);
            var server_key: [key_len]u8 align(64) = undefined;
            defer std.crypto.secureZero(u8, &server_key);
            try oquake_plus.takeKey(&verified, &server_key);
            try std.testing.expect(std.crypto.timing_safe.eql([key_len]u8, client_key, server_key));
            try std.testing.expect(std.mem.allEqual(u8, &finish.confirmation.client_key, 0));
            try std.testing.expect(std.mem.allEqual(u8, &verified.confirmation.server_key, 0));
            inline for (.{ &finish, &verified }) |state| {
                try std.testing.expect(!state.confirmation.key_available);
                var unavailable_key: [key_len]u8 = @splat(0x5a);
                try std.testing.expectError(
                    error.InvalidState,
                    oquake_plus.takeKey(state, &unavailable_key),
                );
                try std.testing.expect(std.mem.allEqual(u8, &unavailable_key, 0x5a));
                try std.testing.expectError(
                    error.InvalidState,
                    oquake_plus.takeKey(state, null),
                );
                try std.testing.expectError(
                    error.InvalidState,
                    oquake_plus.takeKey(&state.confirmation, null),
                );
            }
            try std.testing.expectEqualSlices(
                u8,
                &finish.confirmation.transcript_hash,
                &verified.confirmation.transcript_hash,
            );
        }

        test "draft-04 OQUAKE+ verification preserves output and consumes rejected response state" {
            const registration: TestRegistration = .{};
            const public_key = try registration.publicKey();
            const material: verifiers.MaterialState = .{
                .verifier = registration.verifier,
                .seed = registration.seed,
            };
            var initiation = try oquake_plus.initWithMaterial(
                std.testing.io,
                &material,
                "session",
                "secret",
                null,
            );
            defer oquake_plus.wipe(&initiation);
            var response = try oquake_plus.respond(
                std.testing.io,
                &registration.verifier,
                "session",
                "secret",
                oquake_plus.initiationMessage(&initiation),
                &public_key,
                &registration.kem_blind,
                null,
            );
            defer oquake_plus.wipe(&response);
            var altered = response.confirmation.opaque_storage.server_confirm;
            defer std.crypto.secureZero(u8, &altered);
            altered[0] ^= 1;

            var verified: VerifyState align(64) = undefined;
            defer oquake_plus.wipe(&verified);
            const destination = std.mem.asBytes(&verified);
            @memset(destination, 0x5a);
            verified.confirmation.key_available = false;
            const previous = destination.*;
            for ([_]anyerror{ error.AuthenticationError, error.InvalidState }) |expected_error| {
                try std.testing.expectError(
                    expected_error,
                    oquake_plus.verify(
                        &response,
                        &altered,
                        &verified,
                    ),
                );
                try std.testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&response), 0));
                try std.testing.expect(std.mem.eql(u8, &previous, destination));
            }
            try std.testing.expectError(error.InvalidState, oquake_plus.takeKey(&verified, null));
        }

        test "OQUAKE+ accessors reject invalid native message lengths" {
            var initiation = std.mem.zeroes(InitiatorState);
            var finish = std.mem.zeroes(FinishState);

            initiation.oquake_state.initiation2_message_len = std.math.maxInt(u16);
            finish.confirmation.response_message_len = std.math.maxInt(u16);
            try std.testing.expectEqual(0, oquake_plus.initiationMessage(&initiation).len);
            try std.testing.expectEqual(0, oquake_plus.responseMessage(&finish).len);
        }

        test "draft-04 OQUAKE+ secret-context mismatch prevents confirmation" {
            const registration: TestRegistration = .{};
            const public_key = try registration.publicKey();
            const material: verifiers.MaterialState = .{
                .verifier = registration.verifier,
                .seed = registration.seed,
            };
            var initiation = try oquake_plus.initWithMaterial(
                std.testing.io,
                &material,
                "session",
                "client-secret",
                null,
            );
            defer oquake_plus.wipe(&initiation);
            var response = try oquake_plus.respond(
                std.testing.io,
                &registration.verifier,
                "session",
                "server-secret",
                oquake_plus.initiationMessage(&initiation),
                &public_key,
                &registration.kem_blind,
                null,
            );
            defer oquake_plus.wipe(&response);
            var finish: FinishState align(64) = undefined;
            defer oquake_plus.wipe(&finish);
            const destination = std.mem.asBytes(&finish);
            @memset(destination, 1);
            const response_message = oquake_plus.responseMessage(&response);
            for ([_]anyerror{ error.AuthenticationError, error.InvalidState }) |expected_error| {
                try std.testing.expectError(
                    expected_error,
                    oquake_plus.finish(
                        std.testing.io,
                        &initiation,
                        response_message,
                        &finish,
                    ),
                );
                try std.testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&initiation), 0));
                try std.testing.expect(std.mem.allEqual(u8, destination, 1));
            }
        }

        test "draft-04 PC challenge preserves output on invalid registered public keys" {
            const registration: TestRegistration = .{};
            const shared_key: [32]u8 = @splat(0x85);
            const transcript: [32]u8 = @splat(0x96);
            var challenge: ChallengeState align(64) = undefined;
            defer oquake_plus.wipe(&challenge);
            const destination = std.mem.asBytes(&challenge);
            @memset(destination, 1);
            var public_key = try registration.publicKey();
            @memset(public_key[0..1184], 0xff);
            try std.testing.expectError(error.NonCanonical, oquake_plus.challenge(
                std.testing.io,
                &shared_key,
                &transcript,
                &public_key,
                &registration.kem_blind,
                &challenge,
            ));
            try std.testing.expect(std.mem.allEqual(u8, destination, 1));
            public_key = try registration.publicKey();
            @memset(public_key[1184..], 0);
            try std.testing.expectError(error.IdentityElement, oquake_plus.challenge(
                std.testing.io,
                &shared_key,
                &transcript,
                &public_key,
                &registration.kem_blind,
                &challenge,
            ));
            try std.testing.expect(std.mem.allEqual(u8, destination, 1));
        }
    };
}
