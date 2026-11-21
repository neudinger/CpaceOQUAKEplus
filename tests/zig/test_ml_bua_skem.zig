const std = @import("std");
const ml_bua_skem = @import("CpaceOQUAKEplus").ml_bua_skem;

const MlBuaSkem1024 = ml_bua_skem.MlBuaSkem1024;
const kemeleon_sec_param = ml_bua_skem.kemeleon_sec_param;
const crypto = std.crypto;
const errors = crypto.errors;
const testing = std.testing;
const MlKem1024 = crypto.kem.ml_kem.MLKem1024;
const Sha3_256 = crypto.hash.sha3.Sha3_256;

comptime {
    _ = ml_bua_skem;
}

pub fn Suite(comptime testDecl: anytype) type {
    return struct {
        const coefficient_modulus = testDecl(ml_bua_skem, "coefficient_modulus");
        const degree = testDecl(ml_bua_skem, "degree");
        const rank = testDecl(ml_bua_skem, "rank");
        const mlkem_public_key_length = testDecl(ml_bua_skem, "mlkem_public_key_length");
        const mlkem_t_length = testDecl(ml_bua_skem, "mlkem_t_length");
        const encoded_poly_length = testDecl(ml_bua_skem, "encoded_poly_length");
        const bua_ut_length = testDecl(ml_bua_skem, "bua_ut_length");
        const bua_public_key_length = testDecl(ml_bua_skem, "bua_public_key_length");
        const q_pow_n_bits = testDecl(ml_bua_skem, "q_pow_n_bits");
        const encoded_vector_bits = testDecl(ml_bua_skem, "encoded_vector_bits");
        const kemeleon_vector_slack_bits = testDecl(ml_bua_skem, "kemeleon_vector_slack_bits");
        const limb_bits = testDecl(ml_bua_skem, "limb_bits");
        const fixed_int_limb_count = testDecl(ml_bua_skem, "fixed_int_limb_count");
        const padding_limb_count = testDecl(ml_bua_skem, "padding_limb_count");
        const sampler_bits = testDecl(ml_bua_skem, "sampler_bits");
        const sampler_limb_count = testDecl(ml_bua_skem, "sampler_limb_count");
        const q_pow_n = testDecl(ml_bua_skem, "q_pow_n");
        const max_encoded_vector = testDecl(ml_bua_skem, "max_encoded_vector");
        const max_padding = testDecl(ml_bua_skem, "max_padding");
        const power_remainder = testDecl(ml_bua_skem, "power_remainder");
        const kemeleonEncodeT = testDecl(ml_bua_skem, "kemeleonEncodeT");
        const kemeleonDecodeT = testDecl(ml_bua_skem, "kemeleonDecodeT");
        const paddingSampleAccepted = testDecl(ml_bua_skem, "paddingSampleAccepted");
        const samplePadding = testDecl(ml_bua_skem, "samplePadding");
        const derivePaddingSample = testDecl(ml_bua_skem, "derivePaddingSample");
        const reduceModQPowN = testDecl(ml_bua_skem, "reduceModQPowN");
        const storeBits = testDecl(ml_bua_skem, "storeBits");
        const FixedInt = testDecl(ml_bua_skem, "FixedInt");
        const PaddingInt = testDecl(ml_bua_skem, "PaddingInt");
        const divRemWord = testDecl(ml_bua_skem, "divRemWord");
        const fixedZero = testDecl(FixedInt, "zero");
        const fixedFromU64 = testDecl(FixedInt, "fromU64");
        const fixedGreaterThan = testDecl(FixedInt, "greaterThan");
        const fixedMulSmallAdd = testDecl(FixedInt, "mulSmallAdd");
        const fixedAddMul = testDecl(FixedInt, "addMul");
        const paddingZero = testDecl(PaddingInt, "zero");
        const paddingWipe = testDecl(PaddingInt, "wipe");
        const paddingAddOne = testDecl(PaddingInt, "addOne");
        const paddingSubOneIf = testDecl(PaddingInt, "subOneIf");
        const WideInt = testDecl(ml_bua_skem, "WideInt");
        const wideFromBytesLittle = testDecl(WideInt, "fromBytesLittle");
        const wideWipe = testDecl(WideInt, "wipe");

        test "ML-BUA-sKEM1024 per-polynomial size constants" {
            // Keep the deterministic constructors' error unions stable for existing callers.
            comptime {
                std.debug.assert(@TypeOf(MlBuaSkem1024.KeyPair.generateDeterministic) ==
                    fn ([64]u8) errors.NonCanonicalError!MlBuaSkem1024.KeyPair);
                std.debug.assert(@TypeOf(MlBuaSkem1024.KeyPair.generateWithRandomness) ==
                    fn ([64]u8, *const [4][72]u8) errors.NonCanonicalError!MlBuaSkem1024.KeyPair);
            }
            try testing.expectEqual(@as(usize, 64), MlBuaSkem1024.seed_length);
            try testing.expectEqual(@as(usize, 32), MlBuaSkem1024.shared_length);
            try testing.expectEqual(@as(usize, 1568), MlBuaSkem1024.ciphertext_length);
            try testing.expectEqual(@as(usize, 1564), MlBuaSkem1024.ut_length);
            try testing.expectEqual(@as(usize, 32), MlBuaSkem1024.rho_length);
            try testing.expectEqual(@as(usize, 1596), MlBuaSkem1024.PublicKey.encoded_length);
            try testing.expectEqual(@as(usize, 3168), MlBuaSkem1024.SecretKey.encoded_length);
            try testing.expectEqual(@as(usize, 132), kemeleon_sec_param);
            try testing.expectEqual(@as(usize, 132), kemeleon_vector_slack_bits);
            try testing.expectEqual(@as(usize, 2996), q_pow_n_bits);
            try testing.expectEqual(@as(usize, 3128), encoded_vector_bits);
            try testing.expectEqual(@as(usize, 576), sampler_bits);
        }

        test "ML-BUA-sKEM1024 deterministic key generation is stable" {
            const seed: [MlBuaSkem1024.seed_length]u8 = @splat(0x11);

            const first = try MlBuaSkem1024.KeyPair.generateDeterministic(seed);
            const second = try MlBuaSkem1024.KeyPair.generateDeterministic(seed);

            try testing.expectEqualSlices(
                u8,
                &first.public_key.toBytes(),
                &second.public_key.toBytes(),
            );
            try testing.expectEqualSlices(
                u8,
                &first.secret_key.toBytes(),
                &second.secret_key.toBytes(),
            );
        }

        // Public-key hash uses the Python per-polynomial reference and historical ML-KEM inputs.
        test "ML-BUA-sKEM1024 fixed seed output hashes match regression vector" {
            const Sha256 = crypto.hash.sha2.Sha256;
            const key_seed: [MlBuaSkem1024.seed_length]u8 = @splat(0x77);
            const encaps_seed: [MlBuaSkem1024.encaps_seed_length]u8 = @splat(0x88);
            const key_pair = try MlBuaSkem1024.KeyPair.generateDeterministic(key_seed);
            const public_key_bytes = key_pair.public_key.toBytes();
            const secret_key_bytes = key_pair.secret_key.toBytes();
            const encapsulated = key_pair.public_key.encapsDeterministic(&encaps_seed);

            var digest: [Sha256.digest_length]u8 = undefined;
            var expected: [Sha256.digest_length]u8 = undefined;

            Sha256.hash(&public_key_bytes, &digest, .{});
            _ = try std.fmt.hexToBytes(
                &expected,
                "82b0f1fdb7cfdd3100186f0949032055704c5d6ce5b947469c46d0124c0bc352",
            );
            try testing.expectEqualSlices(u8, &expected, &digest);

            Sha256.hash(&secret_key_bytes, &digest, .{});
            _ = try std.fmt.hexToBytes(
                &expected,
                "a0717faf9ef4508464e366644f92101ae5716f6580137b6a27b643f78c367e62",
            );
            try testing.expectEqualSlices(u8, &expected, &digest);

            Sha256.hash(&encapsulated.ciphertext, &digest, .{});
            _ = try std.fmt.hexToBytes(
                &expected,
                "c72ad00633c4fbe1316ec15fabd4792c92b2e1ca152a62f20ed08329b50e73dd",
            );
            try testing.expectEqualSlices(u8, &expected, &digest);

            Sha256.hash(&encapsulated.shared_secret, &digest, .{});
            _ = try std.fmt.hexToBytes(
                &expected,
                "9a5283535c05ce3fb801cbe49fd1316dcaf04bad3c551829d25d68eccc05a0ae",
            );
            try testing.expectEqualSlices(u8, &expected, &digest);
        }

        test "ML-BUA-sKEM1024 public key split boundary is ut followed by rho" {
            var public_key_bytes: [MlBuaSkem1024.PublicKey.encoded_length]u8 = undefined;
            @memset(public_key_bytes[0..MlBuaSkem1024.ut_length], 0xa5);
            @memset(public_key_bytes[MlBuaSkem1024.ut_length..], 0x5a);

            const public_key = try MlBuaSkem1024.PublicKey.fromBytes(&public_key_bytes);
            const roundtrip_public_key_bytes = public_key.toBytes();
            const mlkem_public_key_bytes = public_key.mlkem_public_key.toBytes();

            try testing.expectEqualSlices(u8, &public_key_bytes, &roundtrip_public_key_bytes);
            try testing.expectEqual(
                @as(u8, 0xa5),
                roundtrip_public_key_bytes[MlBuaSkem1024.ut_length - 1],
            );
            try testing.expectEqual(
                @as(u8, 0x5a),
                roundtrip_public_key_bytes[MlBuaSkem1024.ut_length],
            );
            try testing.expectEqualSlices(
                u8,
                public_key_bytes[MlBuaSkem1024.ut_length..],
                mlkem_public_key_bytes[MlBuaSkem1024.t_length..],
            );
        }

        test "Kemeleon VectorEncode t encoding roundtrips generated ML-KEM public key prefix" {
            const seed: [MlBuaSkem1024.seed_length]u8 = @splat(0x99);
            const mlkem_key_pair = try MlKem1024.KeyPair.generateDeterministic(seed);
            const mlkem_public_key_bytes = mlkem_key_pair.public_key.toBytes();

            var ut: [bua_ut_length]u8 = undefined;
            const samples = testSamples(&seed);
            kemeleonEncodeT(&ut, mlkem_public_key_bytes[0..mlkem_t_length], &samples);

            var decoded_t: [mlkem_t_length]u8 = undefined;
            kemeleonDecodeT(&decoded_t, &ut);
            try testing.expectEqualSlices(
                u8,
                mlkem_public_key_bytes[0..mlkem_t_length],
                &decoded_t,
            );
        }

        test "Kemeleon little-endian ordering preserves polynomial boundaries" {
            // A single nonzero coefficient at i has integer representation coefficient_modulus^i.
            // Cover both ends and both sides of each independently encoded polynomial.
            for ([_]usize{ 0, 255, 256, 511, 512, 767, 768, 1023 }) |index| {
                var integer = fixedFromU64(1);
                for (0..index % degree) |_| fixedMulSmallAdd(&integer, coefficient_modulus, 0);
                var encoded: [bua_ut_length]u8 = @splat(0);
                const poly_offset = index / degree * encoded_poly_length;
                storeBits(encoded[poly_offset..][0..encoded_poly_length], integer);
                var decoded: [mlkem_t_length]u8 = undefined;
                kemeleonDecodeT(&decoded, &encoded);
                var expected: [mlkem_t_length]u8 = @splat(0);
                expected[index / 2 * 3 + index % 2] = if (index % 2 == 0) 1 else 16;
                try testing.expectEqualSlices(u8, &expected, &decoded);
            }
        }

        test "Kemeleon per-polynomial zero and maximum coefficients roundtrip" {
            const seed: [MlBuaSkem1024.seed_length]u8 = @splat(0x66);
            for ([_]u16{ 0, coefficient_modulus - 1 }) |coefficient| {
                var t: [mlkem_t_length]u8 = undefined;
                for (0..rank * degree / 2) |pair| {
                    t[pair * 3] = @truncate(coefficient);
                    t[pair * 3 + 1] = @as(u8, @truncate(coefficient >> 8)) |
                        @as(u8, @truncate(coefficient << 4));
                    t[pair * 3 + 2] = @truncate(coefficient >> 4);
                }
                var encoded: [bua_ut_length]u8 = undefined;
                const samples = testSamples(&seed);
                kemeleonEncodeT(&encoded, &t, &samples);
                var decoded: [mlkem_t_length]u8 = undefined;
                kemeleonDecodeT(&decoded, &encoded);
                try testing.expectEqualSlices(u8, &t, &decoded);
            }
        }

        test "ML-BUA-sKEM1024 public and secret key serialization roundtrip" {
            const seed: [MlBuaSkem1024.seed_length]u8 = @splat(0x22);
            var key_pair = try MlBuaSkem1024.KeyPair.generateDeterministic(seed);
            defer crypto.secureZero(u8, std.mem.asBytes(&key_pair));

            const public_key_bytes = key_pair.public_key.toBytes();
            const public_key = try MlBuaSkem1024.PublicKey.fromBytes(&public_key_bytes);
            try testing.expectEqualSlices(u8, &public_key_bytes, &public_key.toBytes());

            var secret_key_bytes = key_pair.secret_key.toBytes();
            defer crypto.secureZero(u8, &secret_key_bytes);
            var secret_key = try MlBuaSkem1024.SecretKey.fromBytes(&secret_key_bytes);
            defer crypto.secureZero(u8, std.mem.asBytes(&secret_key));
            var roundtrip = secret_key.toBytes();
            defer crypto.secureZero(u8, &roundtrip);
            try testing.expect(std.mem.eql(u8, &secret_key_bytes, &roundtrip));

            const encaps_seed: [MlBuaSkem1024.encaps_seed_length]u8 = @splat(0x55);
            var encapsulated = public_key.encapsDeterministic(&encaps_seed);
            defer crypto.secureZero(u8, &encapsulated.shared_secret);
            var decapsulated = try secret_key.decaps(&encapsulated.ciphertext);
            defer crypto.secureZero(u8, &decapsulated);
            try testing.expect(std.mem.eql(u8, &encapsulated.shared_secret, &decapsulated));
        }

        test "ML-BUA-sKEM1024 secret key import validates the encapsulation key and hash" {
            const seed: [MlBuaSkem1024.seed_length]u8 = @splat(0x23);
            var key_pair = try MlKem1024.KeyPair.generateDeterministic(seed);
            defer crypto.secureZero(u8, std.mem.asBytes(&key_pair));
            var secret_key_bytes = key_pair.secret_key.toBytes();
            defer crypto.secureZero(u8, &secret_key_bytes);

            // FIPS 203 §7.3 for k = 4: the last byte of ek is in rho and the next
            // byte starts H(ek). Flipping rho retains the embedded key's canonical encoding.
            const public_key_last = 3103;
            const stored_hash_first = 3104;
            for ([_]usize{ stored_hash_first, public_key_last }) |offset| {
                secret_key_bytes[offset] ^= 1;
                if (MlBuaSkem1024.SecretKey.fromBytes(&secret_key_bytes)) |_| {
                    return error.TestExpectedError;
                } else |err| {
                    try testing.expectEqual(error.NonCanonical, err);
                }
                secret_key_bytes[offset] ^= 1;
            }

            // Encode the first coefficient as 4095, which exceeds the modulus.
            const public_key_first = 1536;
            secret_key_bytes[public_key_first] = 0xff;
            secret_key_bytes[public_key_first + 1] |= 0x0f;
            Sha3_256.hash(
                secret_key_bytes[public_key_first..stored_hash_first],
                secret_key_bytes[stored_hash_first..][0..Sha3_256.digest_length],
                .{},
            );
            if (MlBuaSkem1024.SecretKey.fromBytes(&secret_key_bytes)) |_| {
                return error.TestExpectedError;
            } else |err| {
                try testing.expectEqual(error.NonCanonical, err);
            }
        }

        test "ML-BUA-sKEM1024 accepts arbitrary uniform public-key bytes" {
            var public_key_bytes: [MlBuaSkem1024.PublicKey.encoded_length]u8 = @splat(0);

            const zero_public_key = try MlBuaSkem1024.PublicKey.fromBytes(&public_key_bytes);
            try testing.expectEqualSlices(u8, &public_key_bytes, &zero_public_key.toBytes());

            public_key_bytes = @splat(0xff);
            const ff_public_key = try MlBuaSkem1024.PublicKey.fromBytes(&public_key_bytes);
            try testing.expectEqualSlices(u8, &public_key_bytes, &ff_public_key.toBytes());

            for (&public_key_bytes, 0..) |*byte, byte_index| {
                byte.* = if ((byte_index & 1) == 0) 0xaa else 0x55;
            }
            const alternating_public_key = try MlBuaSkem1024.PublicKey.fromBytes(&public_key_bytes);
            try testing.expectEqualSlices(u8, &public_key_bytes, &alternating_public_key.toBytes());

            for (&public_key_bytes, 0..) |*byte, byte_index| {
                byte.* = if ((byte_index & 1) == 0) 0x55 else 0xaa;
            }
            const inverse_alternating_public_key = try MlBuaSkem1024.PublicKey.fromBytes(
                &public_key_bytes,
            );
            try testing.expectEqualSlices(
                u8,
                &public_key_bytes,
                &inverse_alternating_public_key.toBytes(),
            );

            var state: u64 = 0x243f_6a88_85a3_08d3;
            for (0..8) |sample_index| {
                for (&public_key_bytes, 0..) |*byte, byte_index| {
                    state = state *% 0x9e37_79b9_7f4a_7c15 +%
                        0xbf58_476d_1ce4_e5b9 +% sample_index +% byte_index;
                    byte.* = @truncate(state >> 56);
                }
                const public_key = try MlBuaSkem1024.PublicKey.fromBytes(&public_key_bytes);
                try testing.expectEqualSlices(u8, &public_key_bytes, &public_key.toBytes());
            }
        }

        test "ML-BUA-sKEM1024 random encapsulation decapsulates" {
            const seed: [MlBuaSkem1024.seed_length]u8 = @splat(0x33);
            const key_pair = try MlBuaSkem1024.KeyPair.generateDeterministic(seed);

            const encapsulated = try key_pair.public_key.encaps(testing.io);
            const decapsulated = try key_pair.secret_key.decaps(&encapsulated.ciphertext);

            try testing.expectEqualSlices(u8, &encapsulated.shared_secret, &decapsulated);
        }

        test "ML-BUA-sKEM1024 deterministic encapsulation decapsulates" {
            const key_seed: [MlBuaSkem1024.seed_length]u8 = @splat(0x44);
            const encaps_seed: [MlBuaSkem1024.encaps_seed_length]u8 = @splat(0x55);
            const key_pair = try MlBuaSkem1024.KeyPair.generateDeterministic(key_seed);

            const first = key_pair.public_key.encapsDeterministic(&encaps_seed);
            const second = key_pair.public_key.encapsDeterministic(&encaps_seed);
            const decapsulated = try key_pair.secret_key.decaps(&first.ciphertext);

            try testing.expectEqualSlices(u8, &first.ciphertext, &second.ciphertext);
            try testing.expectEqualSlices(u8, &first.shared_secret, &second.shared_secret);
            try testing.expectEqualSlices(u8, &first.shared_secret, &decapsulated);
        }

        test "ML-BUA-sKEM1024 requires secure entropy for key generation and encapsulation" {
            if (MlBuaSkem1024.KeyPair.generate(std.Io.failing)) |_| {
                return error.TestExpectedError;
            } else |err| {
                try testing.expectEqual(error.EntropyUnavailable, err);
            }

            const seed: [MlBuaSkem1024.seed_length]u8 = @splat(0x33);
            var key_pair = try MlBuaSkem1024.KeyPair.generateDeterministic(seed);
            defer crypto.secureZero(u8, std.mem.asBytes(&key_pair.secret_key));
            if (key_pair.public_key.encaps(std.Io.failing)) |_| {
                return error.TestExpectedError;
            } else |err| {
                try testing.expectEqual(error.EntropyUnavailable, err);
            }
        }

        test "Kemeleon secret polynomial inputs match the independent encoding fixture" {
            var coefficients: [mlkem_t_length]u8 = undefined;
            for (0..rank * degree / 2) |pair_index| {
                const even: u16 = @intCast(pair_index * 17 % coefficient_modulus);
                const odd = coefficient_modulus - 1 - even;
                coefficients[pair_index * 3] = @truncate(even);
                coefficients[pair_index * 3 + 1] = @truncate((even >> 8) | (odd << 4));
                coefficients[pair_index * 3 + 2] = @truncate(odd >> 4);
            }
            var samples: [rank][sampler_bits / 8]u8 = @splat(@splat(0xff));
            for (&samples, 0..) |*sample, index| sample[0] = @intCast(index);

            // Memcheck can detect secret-dependent branches or memory addresses.
            // This fixture covers both interval sizes and near-maximum 576-bit samples.
            var encoded: [bua_ut_length]u8 = undefined;
            crypto.timing_safe.classify(&coefficients);
            crypto.timing_safe.classify(&samples);
            kemeleonEncodeT(&encoded, &coefficients, &samples);
            var decoded: [mlkem_t_length]u8 = undefined;
            kemeleonDecodeT(&decoded, &encoded);
            crypto.timing_safe.declassify(&encoded);
            crypto.timing_safe.declassify(&decoded);
            crypto.timing_safe.declassify(&coefficients);
            try testing.expectEqual(coefficients, decoded);

            // Python big-integer oracle: each canonical polynomial integer plus the
            // sample modulo the interval size times 3329^256, serialized in 391 bytes.
            const expected = [_]u8{
                0xfb, 0xaf, 0xc6, 0xde, 0x5f, 0x2b, 0xe2, 0x84,
                0xf8, 0xe6, 0x81, 0x0c, 0xd2, 0x72, 0x09, 0xb0,
                0x48, 0x88, 0xd9, 0x75, 0xcb, 0xa1, 0xfa, 0x8d,
                0xed, 0x42, 0x79, 0xff, 0xe5, 0xf4, 0x26, 0xfc,
            };
            var digest: [expected.len]u8 = undefined;
            crypto.hash.sha2.Sha256.hash(&encoded, &digest, .{});
            try testing.expectEqual(expected, digest);
        }

        test "Kemeleon makes every uniform key canonical before ML-KEM validation" {
            var mlkem_bytes: [mlkem_public_key_length]u8 = @splat(0);
            mlkem_bytes[0] = 1;
            mlkem_bytes[1] = 13; // 0x0d01 = 3329, the first invalid raw ML-KEM coefficient.
            try testing.expectError(
                error.NonCanonical,
                MlKem1024.PublicKey.fromBytes(&mlkem_bytes),
            );

            var uniform: [bua_public_key_length]u8 = @splat(0);
            uniform[0] = 1;
            uniform[1] = 13; // Kemeleon integer 3329 represents c0 = 0, c1 = 1.
            const decoded = try MlBuaSkem1024.PublicKey.fromBytes(&uniform);
            mlkem_bytes = @splat(0);
            mlkem_bytes[1] = 16;
            try testing.expectEqual(mlkem_bytes, decoded.mlkem_public_key.toBytes());
        }

        test "Kemeleon fixed integer comparison propagates a borrow across every limb" {
            for (0..fixed_int_limb_count) |limb_index| {
                var greater = fixedZero();
                greater.limbs[limb_index] = 1;
                var lesser = fixedZero();
                @memset(lesser.limbs[0..limb_index], std.math.maxInt(u64));

                try testing.expect(fixedGreaterThan(&greater, &lesser));
                try testing.expect(!fixedGreaterThan(&lesser, &greater));
                try testing.expect(!fixedGreaterThan(&greater, &greater));
            }
        }

        test "Kemeleon reduction handles q^n boundary" {
            const zero = fixedZero();
            var below = q_pow_n;
            below.limbs[0] -%= 1;
            const at = q_pow_n;
            var above = q_pow_n;
            fixedMulSmallAdd(&above, 1, 1);

            const reduced_zero = reduceModQPowN(zero);
            const reduced_below = reduceModQPowN(below);
            const reduced_at = reduceModQPowN(at);
            const reduced_above = reduceModQPowN(above);
            const reduced_maximum = reduceModQPowN(max_encoded_vector);

            var one = fixedZero();
            one.limbs[0] = 1;
            try testing.expectEqualSlices(u64, zero.limbs[0..], reduced_zero.limbs[0..]);
            try testing.expectEqualSlices(u64, below.limbs[0..], reduced_below.limbs[0..]);
            try testing.expectEqualSlices(u64, fixedZero().limbs[0..], reduced_at.limbs[0..]);
            try testing.expectEqualSlices(u64, one.limbs[0..], reduced_above.limbs[0..]);
            try testing.expectEqualSlices(
                u64,
                power_remainder.limbs[0..],
                reduced_maximum.limbs[0..],
            );
        }

        test "Kemeleon padding interval covers minimum maximum and remainder boundary" {
            const zero_padding = paddingZero();

            var encoded_zero = fixedZero();
            fixedAddMul(&encoded_zero, &q_pow_n, zero_padding);
            try testing.expectEqualSlices(u64, fixedZero().limbs[0..], encoded_zero.limbs[0..]);

            var maximum_at_boundary = power_remainder;
            fixedAddMul(&maximum_at_boundary, &q_pow_n, max_padding);
            try testing.expectEqualSlices(
                u64,
                max_encoded_vector.limbs[0..],
                maximum_at_boundary.limbs[0..],
            );

            var above_boundary = power_remainder;
            fixedMulSmallAdd(&above_boundary, 1, 1);
            try testing.expect(fixedGreaterThan(&q_pow_n, &above_boundary));

            var maximum_bound = max_padding;
            paddingSubOneIf(&maximum_bound, fixedGreaterThan(&above_boundary, &power_remainder));
            var expected_bound = max_padding;
            paddingSubOneIf(&expected_bound, true);
            try testing.expectEqualSlices(u64, expected_bound.limbs[0..], maximum_bound.limbs[0..]);

            var overflow = above_boundary;
            fixedAddMul(&overflow, &q_pow_n, max_padding);
            try testing.expect(fixedGreaterThan(&overflow, &max_encoded_vector));

            var admissible = above_boundary;
            fixedAddMul(&admissible, &q_pow_n, expected_bound);
            try testing.expect(!fixedGreaterThan(&admissible, &max_encoded_vector));
        }

        fn testSamples(seed: *const [MlBuaSkem1024.seed_length]u8) [rank][sampler_bits / 8]u8 {
            var samples: [rank][sampler_bits / 8]u8 = undefined;
            for (&samples, 0..) |*sample, index| derivePaddingSample(sample, seed, @intCast(index));
            return samples;
        }

        test "Kemeleon sampler storage wipes and polynomials use distinct randomness" {
            const seed: [MlBuaSkem1024.seed_length]u8 = @splat(0x77);
            const samples = testSamples(&seed);
            try testing.expect(!std.mem.eql(u8, &samples[0], &samples[1]));
            var sample = wideFromBytesLittle(&samples[0]);
            wideWipe(&sample);
            for (sample.limbs) |limb| try testing.expectEqual(@as(u64, 0), limb);
        }

        // Python: let M = (2**3128 - 1) // (3329**256). The subtrahend is
        // (2**576 % (M * (M + 1))) - 1.
        const sampler_cutoff_fixture: u576 = std.math.maxInt(u576) -
            0x228_397e_4cfb_233d_265e_ecee_2a0e_c904_6b56_ee05_854f_2d1e_28da_3089_9342_1370_8303;

        test "Kemeleon production cutoff checks every limb" {
            const Case = struct { candidate: u576, accepted: bool };
            var below_cutoff: [sampler_limb_count]Case = undefined;
            for (&below_cutoff, 0..) |*case, index| {
                // Decrease just this limb of the cutoff and set all lower limbs to ones.
                const low_mask = (@as(u576, 1) << @intCast(index * limb_bits)) - 1;
                case.* = .{
                    .candidate = (sampler_cutoff_fixture & ~low_mask) - 1,
                    .accepted = true,
                };
            }
            for (below_cutoff ++ [_]Case{
                .{ .candidate = 0, .accepted = true },
                .{ .candidate = sampler_cutoff_fixture, .accepted = false },
                .{ .candidate = sampler_cutoff_fixture + 1, .accepted = false },
                .{ .candidate = std.math.maxInt(u576), .accepted = false },
            }) |case| {
                var sample: [sampler_bits / 8]u8 = undefined;
                std.mem.writeInt(u576, &sample, case.candidate, .little);
                crypto.timing_safe.classify(&sample);
                var accepted = paddingSampleAccepted(&sample);
                crypto.timing_safe.declassify(&accepted);
                try testing.expectEqual(case.accepted, accepted);
            }
        }

        test "Kemeleon padding selection matches independent interval boundary vectors" {
            // Python: M = 2**3128 - 1; Q = 3329**256; r = M % Q.
            // For x <= r, the interval size is (M // Q) + 1; otherwise M // Q.
            const large_interval_modulus: u576 = 8118856714346871820631629920661822349524;
            var above = power_remainder;
            fixedMulSmallAdd(&above, 1, 1);
            var last = q_pow_n;
            last.limbs[0] -%= 1; // q^n is odd.
            const values = [_]FixedInt{ fixedZero(), power_remainder, above, last };
            for (values, 0..) |r, index| {
                const interval_modulus = large_interval_modulus - @as(
                    u576,
                    @intFromBool(index >= 2),
                );
                try testing.expectEqual(@as(u576, 0), sampler_cutoff_fixture % interval_modulus);
                // Exercise both sides of the reduction boundary and the full XOF width.
                const inputs = [_]u576{
                    0,                     1,                    interval_modulus - 1,
                    interval_modulus,      interval_modulus + 1, sampler_cutoff_fixture - 1,
                    std.math.maxInt(u576),
                };
                for (inputs) |input| {
                    var bytes: [sampler_bits / 8]u8 = undefined;
                    std.mem.writeInt(u576, &bytes, input, .little);
                    var wide = wideFromBytesLittle(&bytes);
                    defer wideWipe(&wide);
                    var padding = samplePadding(&wide, &r);
                    defer paddingWipe(&padding);
                    const expected = input % interval_modulus;
                    for (padding.limbs, 0..) |limb, i| {
                        const expected_limb: u64 = @truncate(expected >> @intCast(i * limb_bits));
                        try testing.expectEqual(expected_limb, limb);
                    }
                }
            }
        }

        test "Kemeleon padding subtraction propagates across every limb" {
            var zero = paddingZero();
            paddingSubOneIf(&zero, false);
            try testing.expectEqualSlices(u64, paddingZero().limbs[0..], zero.limbs[0..]);

            for (0..padding_limb_count) |limb_index| {
                var value = paddingZero();
                value.limbs[limb_index] = 1;
                const original = value;
                paddingSubOneIf(&value, false);
                try testing.expectEqualSlices(u64, original.limbs[0..], value.limbs[0..]);
                paddingSubOneIf(&value, true);
                for (value.limbs, 0..) |limb, i| {
                    try testing.expectEqual(
                        if (i < limb_index) std.math.maxInt(u64) else @as(u64, 0),
                        limb,
                    );
                }
                paddingAddOne(&value);
                try testing.expectEqualSlices(u64, original.limbs[0..], value.limbs[0..]);
            }
        }

        test "Kemeleon fixed divisor word division matches builtin division" {
            var prng = std.Random.DefaultPrng.init(0x6b65_6d65_6c65_6f6e);

            for (0..10_000) |_| {
                const rem: u16 = prng.random().uintLessThan(u16, coefficient_modulus);
                const word = prng.random().int(u16);
                const numerator = (@as(u32, rem) << 16) | word;
                const div = divRemWord(coefficient_modulus, rem, word);
                try testing.expectEqual(
                    @as(u16, @intCast(numerator / coefficient_modulus)),
                    div.quotient,
                );
                try testing.expectEqual(
                    @as(u16, @intCast(numerator % coefficient_modulus)),
                    div.remainder,
                );
            }

            for ([_]u16{ 0, 1, 0x7fff, 0xffff }) |word| {
                for ([_]u16{ 0, 1, coefficient_modulus / 2, coefficient_modulus - 1 }) |rem| {
                    const numerator = (@as(u32, rem) << 16) | word;
                    const div = divRemWord(coefficient_modulus, rem, word);
                    try testing.expectEqual(
                        @as(u16, @intCast(numerator / coefficient_modulus)),
                        div.quotient,
                    );
                    try testing.expectEqual(
                        @as(u16, @intCast(numerator % coefficient_modulus)),
                        div.remainder,
                    );
                }
            }
        }

        test "ML-BUA-sKEM1024 independent padding changes only its polynomial" {
            const seed: [MlBuaSkem1024.seed_length]u8 = @splat(0x35);
            var samples: [rank][sampler_bits / 8]u8 = @splat(@splat(0));
            var first = try MlBuaSkem1024.KeyPair.generateWithRandomness(seed, &samples);
            defer crypto.secureZero(u8, std.mem.asBytes(&first.secret_key));
            samples[2][0] = 1;
            var second = try MlBuaSkem1024.KeyPair.generateWithRandomness(seed, &samples);
            defer crypto.secureZero(u8, std.mem.asBytes(&second.secret_key));
            const first_bytes = first.public_key.toBytes();
            const second_bytes = second.public_key.toBytes();
            try testing.expectEqualSlices(
                u8,
                first_bytes[0 .. 2 * 391],
                second_bytes[0 .. 2 * 391],
            );
            try testing.expect(!std.mem.eql(
                u8,
                first_bytes[2 * 391 .. 3 * 391],
                second_bytes[2 * 391 .. 3 * 391],
            ));
            try testing.expectEqualSlices(u8, first_bytes[3 * 391 ..], second_bytes[3 * 391 ..]);
            try testing.expectEqualSlices(
                u8,
                &first.public_key.mlkem_public_key.toBytes(),
                &second.public_key.mlkem_public_key.toBytes(),
            );
        }

        test "ML-BUA-sKEM1024 production key generation retries rejected padding candidates" {
            const seed: [MlBuaSkem1024.seed_length]u8 = @splat(0x35);
            const accepted = [_]u576{ 0, sampler_cutoff_fixture - 1, 2, 3 };
            const candidates = [_]u576{
                sampler_cutoff_fixture,     accepted[0], std.math.maxInt(u576),
                sampler_cutoff_fixture + 1, accepted[1], accepted[2],
                sampler_cutoff_fixture,     accepted[3],
            };
            const ScriptedEntropy = struct {
                reads: usize = 0,
                fail_at_read: ?usize = null,

                const vtable: std.Io.VTable = entropy_blk: {
                    var result = std.Io.failing.vtable.*;
                    result.randomSecure = randomSecure;
                    break :entropy_blk result;
                };

                fn randomSecure(userdata: ?*anyopaque, output: []u8) std.Io.RandomSecureError!void {
                    const self: *@This() = @ptrCast(@alignCast(userdata.?));
                    const index = self.reads;
                    self.reads += 1;
                    if (index == 0) {
                        @memcpy(output, &seed);
                        return;
                    }
                    if (index > candidates.len or output.len != sampler_bits / 8) {
                        @panic("unexpected Kemeleon entropy read");
                    }
                    if (self.fail_at_read == index) {
                        @memset(output[0 .. output.len / 2], 0x55);
                        return error.Canceled;
                    }
                    const sample = output[0 .. sampler_bits / 8];
                    std.mem.writeInt(u576, sample, candidates[index - 1], .little);
                    crypto.timing_safe.classify(sample);
                }
            };

            var entropy: ScriptedEntropy = .{};
            const io: std.Io = .{
                .userdata = &entropy,
                .vtable = &ScriptedEntropy.vtable,
            };
            var actual = try MlBuaSkem1024.KeyPair.generate(io);
            defer crypto.secureZero(u8, std.mem.asBytes(&actual.secret_key));
            try testing.expectEqual(candidates.len + 1, entropy.reads);

            var samples: [rank][sampler_bits / 8]u8 = undefined;
            for (&samples, accepted) |*sample, candidate| {
                std.mem.writeInt(u576, sample, candidate, .little);
            }
            var expected = try MlBuaSkem1024.KeyPair.generateWithRandomness(seed, &samples);
            defer crypto.secureZero(u8, std.mem.asBytes(&expected.secret_key));

            var actual_bytes = actual.public_key.toBytes();
            crypto.timing_safe.declassify(&actual_bytes);
            try testing.expectEqual(expected.public_key.toBytes(), actual_bytes);

            // Cancel a retry after an earlier polynomial has accepted its sample.
            entropy = .{ .fail_at_read = 4 };
            if (MlBuaSkem1024.KeyPair.generate(io)) |_| {
                return error.TestExpectedError;
            } else |err| {
                try testing.expectEqual(error.Canceled, err);
            }
            try testing.expectEqual(@as(usize, 5), entropy.reads);
        }

        test "ML-BUA-sKEM1024 production key generation roundtrips" {
            var key_pair = try MlBuaSkem1024.KeyPair.generate(testing.io);
            defer crypto.secureZero(u8, std.mem.asBytes(&key_pair.secret_key));
            const encoded = key_pair.public_key.toBytes();
            const public_key = try MlBuaSkem1024.PublicKey.fromBytes(&encoded);
            var encapsulated = try public_key.encaps(testing.io);
            defer crypto.secureZero(u8, &encapsulated.shared_secret);
            var secret = try key_pair.secret_key.decaps(&encapsulated.ciphertext);
            defer crypto.secureZero(u8, &secret);
            try testing.expectEqualSlices(u8, &encapsulated.shared_secret, &secret);
        }
    };
}
