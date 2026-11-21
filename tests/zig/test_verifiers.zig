const std = @import("std");
const verifiers = @import("CpaceOQUAKEplus").verifiers;

const salt_len = verifiers.salt_len;
const verifier_len = verifiers.verifier_len;
const kem_blind_len = verifiers.kem_blind_len;
const password_confirmation_seed_len = verifiers.password_confirmation_seed_len;
const verifier_seed_len = verifiers.verifier_seed_len;
const scrypt_params = verifiers.scrypt_params;
const deriveKEMSeed = verifiers.deriveKEMSeed;
const MaterialState = verifiers.MaterialState;
const RegistrationMaterial = verifiers.RegistrationMaterial;
const XWing = std.crypto.kem.hybrid.MlKem768X25519;

comptime {
    _ = verifiers;
}

pub fn Suite(
    comptime WipingAllocator: type,
    comptime wipingAllocator: fn (*WipingAllocator) std.mem.Allocator,
) type {
    return struct {
        fn hexBytes(comptime hex: []const u8) [hex.len / 2]u8 {
            var result: [hex.len / 2]u8 = undefined;
            _ = std.fmt.hexToBytes(&result, hex) catch unreachable;
            return result;
        }

        const test_scrypt_params: std.crypto.pwhash.scrypt.Params = .{ .ln = 4, .r = 1, .p = 1 };

        fn testMaterial(
            password: []const u8,
            salt: *const [salt_len]u8,
            client_identifier: []const u8,
            server_identifier: []const u8,
        ) !MaterialState {
            return verifiers.initMaterial(
                std.testing.allocator,
                password,
                salt,
                client_identifier,
                server_identifier,
                test_scrypt_params,
                null,
            );
        }

        test "draft-04 verifier constants match Section 9.5.1" {
            try std.testing.expectEqual(32, salt_len);
            try std.testing.expectEqual(32, verifier_len);
            try std.testing.expectEqual(32, kem_blind_len);
            try std.testing.expectEqual(32, password_confirmation_seed_len);
            try std.testing.expectEqual(64, verifier_seed_len);
            try std.testing.expectEqual(15, scrypt_params.ln);
            try std.testing.expectEqual(8, scrypt_params.r);
            try std.testing.expectEqual(1, scrypt_params.p);
            try std.testing.expect(!@hasField(MaterialState, "verifier_seed"));
            try std.testing.expect(!@hasField(RegistrationMaterial, "seed"));
        }

        test "draft-04 GenVerifierMaterial matches published Appendix E.5.1" {
            const salt = hexBytes(
                "d06cadf597f5edbe49665a45e5fc64a4edd0548f8f5bf378af6c36716f3ad1b8",
            );
            var material: MaterialState align(64) = undefined;
            try verifiers.initMaterial(
                std.testing.allocator,
                "password",
                &salt,
                "client",
                "server",
                scrypt_params,
                &material,
            );
            defer verifiers.wipe(&material);
            const expected_verifier = hexBytes(
                "a37ca5142da5199502f083958b11c6a71bd46984c4a827ccc820409b6ecebb03",
            );
            const expected_seed = hexBytes(
                "9448e7b1c350695493e7b6089a04e47611016c83f9a9ec8da8dce61af053e033",
            );
            try std.testing.expectEqualSlices(u8, &expected_verifier, &material.verifier);
            try std.testing.expectEqualSlices(u8, &expected_seed, &material.seed);
        }

        test "draft-04 DeriveKEMSeed writes the blinded seed to caller-owned storage" {
            const seed = hexBytes(
                "9448e7b1c350695493e7b6089a04e47611016c83f9a9ec8da8dce61af053e033",
            );
            const blind = hexBytes(
                "d8f4938d02f56defce1bc453ea277a9dc5721b9ca4824a9f4512e6a95c06497e",
            );
            // Python HMAC-SHA256, with seed and kem_blind from Appendix E.5.1.
            const expected = hexBytes(
                "d5ba5d56eb1d323fa894b876c63df02c4bac9c18550829ccb813c06d051f6e84",
            );
            var result: [password_confirmation_seed_len]u8 = undefined;
            defer std.crypto.secureZero(u8, &result);
            deriveKEMSeed(&result, &seed, &blind);
            try std.testing.expectEqualSlices(u8, &expected, &result);
        }

        test "draft-04 verifier framing distinguishes concatenation collisions and salt changes" {
            var salt: [salt_len]u8 = @splat(0x11);
            var first = try testMaterial("ab", &salt, "c", "d");
            defer verifiers.wipe(&first);
            var repeated = try testMaterial("ab", &salt, "c", "d");
            defer verifiers.wipe(&repeated);
            try std.testing.expectEqualSlices(u8, &first.verifier, &repeated.verifier);
            try std.testing.expectEqualSlices(u8, &first.seed, &repeated.seed);
            var colliding = try testMaterial("a", &salt, "bc", "d");
            defer verifiers.wipe(&colliding);
            try std.testing.expect(!std.mem.eql(u8, &first.verifier, &colliding.verifier));
            salt[0] ^= 1;
            var salted = try testMaterial("ab", &salt, "c", "d");
            defer verifiers.wipe(&salted);
            try std.testing.expect(!std.mem.eql(u8, &first.verifier, &salted.verifier));
        }

        test "draft-04 verifier seed blinding and registration shape" {
            const salt: [salt_len]u8 = @splat(0x12);
            var material = try testMaterial("password", &salt, "client", "server");
            defer verifiers.wipe(&material);
            var verifier = try verifiers.initVerifier(
                std.testing.io,
                std.testing.allocator,
                "password",
                &salt,
                "client",
                "server",
                test_scrypt_params,
                null,
            );
            defer verifiers.wipe(&verifier);
            var kem_seed: [password_confirmation_seed_len]u8 = undefined;
            defer std.crypto.secureZero(u8, &kem_seed);
            deriveKEMSeed(&kem_seed, &material.seed, &verifier.kem_blind);
            var key_pair = try XWing.KeyPair.generateDeterministic(kem_seed);
            defer std.crypto.secureZero(u8, std.mem.asBytes(&key_pair.secret_key));
            const public_key = key_pair.public_key.toBytes();
            try std.testing.expectEqualSlices(u8, &public_key, &verifier.public_key);
            try std.testing.expectEqualSlices(u8, &material.verifier, &verifier.verifier);
            var changed_blind = verifier.kem_blind;
            changed_blind[0] ^= 1;
            var other_seed: [password_confirmation_seed_len]u8 = undefined;
            defer std.crypto.secureZero(u8, &other_seed);
            deriveKEMSeed(&other_seed, &material.seed, &changed_blind);
            try std.testing.expect(!std.mem.eql(u8, &kem_seed, &other_seed));
            try std.testing.expectEqual(
                4,
                @typeInfo(RegistrationMaterial).@"struct".field_names.len,
            );
        }

        test "draft-04 registration encoding has exact C.6 framing" {
            var registration: RegistrationMaterial = .{
                .salt = @splat(0x11),
                .verifier = @splat(0x22),
                .public_key = @splat(0x33),
                .kem_blind = @splat(0x44),
            };
            defer verifiers.wipe(&registration);
            var output: [verifiers.fixed_encoded_len + 12]u8 = undefined;
            const encoded = try verifiers.encodeRegistration(&registration, &output, "alice", "bob");
            try std.testing.expectEqualSlices(
                u8,
                &.{ 0, 5, 'a', 'l', 'i', 'c', 'e', 0, 3, 'b', 'o', 'b' },
                encoded[verifiers.fixed_encoded_len..],
            );
            var decoded = try verifiers.decodeRegistration(encoded);
            defer verifiers.wipe(&decoded.material);
            try std.testing.expectEqual(registration, decoded.material);
            try std.testing.expectEqualSlices(u8, "alice", decoded.client_identifier);
            try std.testing.expectEqualSlices(u8, "bob", decoded.server_identifier);
            try std.testing.expectEqual(
                @intFromPtr(&output[verifiers.fixed_encoded_len + 2]),
                @intFromPtr(decoded.client_identifier.ptr),
            );
            try std.testing.expectError(
                error.InvalidMessage,
                verifiers.decodeRegistration(encoded[0 .. encoded.len - 1]),
            );
            const trailing = output ++ [_]u8{0};
            try std.testing.expectError(
                error.InvalidMessage,
                verifiers.decodeRegistration(&trailing),
            );
            var sentinel: [3]u8 = @splat(0xab);
            try std.testing.expectError(
                error.BufferTooSmall,
                verifiers.encodeRegistration(&registration, &sentinel, "", ""),
            );
            try std.testing.expect(std.mem.allEqual(u8, &sentinel, 0xab));
            verifiers.wipe(&decoded.material);
            try std.testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&decoded.material), 0));
            try std.testing.expectEqual(0x22, encoded[salt_len]);
        }

        test "draft-04 verifier input length boundaries" {
            const salt: [salt_len]u8 = @splat(0);
            const maximum: [65536]u8 = @splat('a');
            for (0..3) |field_index| {
                var fields = [_][]const u8{ "", "", "" };
                fields[field_index] = maximum[0..65535];
                var material = try testMaterial(fields[0], &salt, fields[1], fields[2]);
                verifiers.wipe(&material);
                fields[field_index] = &maximum;
                try std.testing.expectError(
                    error.LengthTooLarge,
                    testMaterial(fields[0], &salt, fields[1], fields[2]),
                );
            }
        }

        fn allocationFailureCase(allocator: std.mem.Allocator) !void {
            const salt: [salt_len]u8 = @splat(0);
            var material: MaterialState = undefined;
            defer verifiers.wipe(&material);
            @memset(std.mem.asBytes(&material), 0xa5);
            verifiers.initMaterial(
                allocator,
                "password",
                &salt,
                "client",
                "server",
                test_scrypt_params,
                &material,
            ) catch |err| {
                try std.testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&material), 0xa5));
                return err;
            };
        }

        test "draft-04 scrypt allocation failures unwind and preserve caller storage" {
            try std.testing.checkAllAllocationFailures(
                std.testing.allocator,
                allocationFailureCase,
                .{},
            );
        }

        test "draft-04 scrypt scratch is wiped before every free including failure" {
            const Observer = struct {
                allocations: usize = 0,
                frees: usize = 0,
                fail_at: usize,
                saw_uncleared: bool = false,

                fn allocator(self: *@This()) std.mem.Allocator {
                    return .{ .ptr = self, .vtable = &.{
                        .alloc = alloc,
                        .resize = std.mem.Allocator.noResize,
                        .remap = std.mem.Allocator.noRemap,
                        .free = free,
                    } };
                }

                fn alloc(
                    context: *anyopaque,
                    len: usize,
                    alignment: std.mem.Alignment,
                    address: usize,
                ) ?[*]u8 {
                    const self: *@This() = @ptrCast(@alignCast(context));
                    if (self.allocations == self.fail_at) return null;
                    const memory = std.testing.allocator.rawAlloc(
                        len,
                        alignment,
                        address,
                    ) orelse return null;
                    self.allocations += 1;
                    @memset(memory[0..len], 0xa5);
                    return memory;
                }

                fn free(
                    context: *anyopaque,
                    memory: []u8,
                    alignment: std.mem.Alignment,
                    address: usize,
                ) void {
                    const self: *@This() = @ptrCast(@alignCast(context));
                    self.saw_uncleared = self.saw_uncleared or !std.mem.allEqual(u8, memory, 0);
                    self.frees += 1;
                    std.testing.allocator.rawFree(memory, alignment, address);
                }
            };
            for (0..4) |failure| {
                var observer: Observer = .{ .fail_at = failure };
                var wiping_allocator: WipingAllocator = .{ .child = observer.allocator() };
                var output: [64]u8 = undefined;
                defer std.crypto.secureZero(u8, &output);
                const result = std.crypto.pwhash.scrypt.kdf(
                    wipingAllocator(&wiping_allocator),
                    &output,
                    "password",
                    "salt",
                    test_scrypt_params,
                );
                if (failure < 3) {
                    try std.testing.expectError(error.OutOfMemory, result);
                } else {
                    try result;
                }
                try std.testing.expectEqual(observer.allocations, observer.frees);
                try std.testing.expect(!observer.saw_uncleared);
            }
        }

        test "draft-04 registration identities accept framing maximum and reject overflow" {
            try std.testing.expectEqual(132_386, verifiers.max_encoded_len);
            var registration: RegistrationMaterial = .{
                .salt = @splat(0x11),
                .verifier = @splat(0x22),
                .public_key = @splat(0x33),
                .kem_blind = @splat(0x44),
            };
            defer verifiers.wipe(&registration);
            const identity = try std.testing.allocator.alloc(u8, 65536);
            defer std.testing.allocator.free(identity);
            @memset(identity, 'a');
            const output = try std.testing.allocator.alloc(u8, verifiers.max_encoded_len);
            defer std.testing.allocator.free(output);
            defer std.crypto.secureZero(u8, output);
            const empty_ids = try verifiers.encodeRegistration(
                &registration,
                output[0..verifiers.min_encoded_len],
                "",
                "",
            );
            try std.testing.expectEqual(1_316, empty_ids.len);
            const encoded = try verifiers.encodeRegistration(
                &registration,
                output,
                identity[0..65535],
                identity[0..65535],
            );
            try std.testing.expectEqual(output.len, encoded.len);
            var decoded = try verifiers.decodeRegistration(encoded);
            defer verifiers.wipe(&decoded.material);
            try std.testing.expectEqual(65535, decoded.client_identifier.len);
            try std.testing.expectEqual(65535, decoded.server_identifier.len);
            for (0..2) |field_index| {
                @memset(output, 0xa5);
                const client = if (field_index == 0) identity else "";
                const server = if (field_index == 1) identity else "";
                try std.testing.expectError(
                    error.LengthTooLarge,
                    verifiers.encodeRegistration(&registration, output, client, server),
                );
                try std.testing.expect(std.mem.allEqual(u8, output, 0xa5));
            }
        }
    };
}
