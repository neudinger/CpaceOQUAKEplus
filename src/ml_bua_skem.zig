//! ML-BUA-sKEM-1024 from PQPAKE draft-04 Section 4.2.1.
//!
//! KeyGen generates ML-KEM-1024 keys and independently randomizes each of the
//! four 256-coefficient polynomials with Kemeleon-02 VectorEncode, t = 132.
//! Each integer occupies 391 little-endian bytes; the unchanged 32-byte rho
//! suffix gives a 1,596-byte uniform public key. Encaps decodes that key and
//! invokes ML-KEM. Decaps is unchanged ML-KEM decapsulation.
//!
//! ```text
//! KeyGen():
//!   (ek, dk) = ML-KEM.KeyGen()
//!   upk = Kemeleon.EncodeEk(ek)
//!   return dk, upk
//! Encaps(upk):
//!   return ML-KEM.Encaps(Kemeleon.DecodeEk(upk))
//! Decaps(ct, sk):
//!   return ML-KEM.Decaps(ct, sk)
//! ```
//!
//! KeyPair.generate, PublicKey.fromBytes/encaps and SecretKey.decaps implement
//! these operations. Deterministic entry points expose test randomness only.
//! Secret keys and returned shared secrets belong to the caller and must be
//! wiped. Temporary sampler and arithmetic storage is wiped within this module.
//!
//! Production KeyGen draws independent 576-bit samples below a public cutoff
//! before generating the ML-KEM key. This permits uniform reduction for both
//! admissible padding interval sizes. Retry timing depends only on acceptance
//! of the fresh random candidates. The encoder uses fixed-work arithmetic.
//! The interval ends at 2^3128 - 1, the largest representable 391-byte value,
//! resolving Kemeleon-02's inclusive 2^3128 endpoint. See draft-conformance.md.
//!
//! https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-4.2.1
//! https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-kemeleon-02#section-4.1

const std = @import("std");
const errors = @import("error.zig");

const crypto = std.crypto;
const MlKem1024 = crypto.kem.ml_kem.MLKem1024;
const Sha3_256 = crypto.hash.sha3.Sha3_256;
const Shake256 = crypto.hash.sha3.Shake256;

/// ML-BUA-sKEM1024 from draft-04 Section 4.2.1, with the per-polynomial encoding.
pub const MlBuaSkem1024 = MlBuaSkem(.{
    .name = "ML-BUA-sKEM1024",
    .Kem = MlKem1024,
});

/// Compile-time parameters for the `MlBuaSkem` algorithm constructor.
///
/// This is Zig configuration plumbing, not a separate draft structure.
const Params = struct {
    /// Human-readable algorithm name exposed by the generated KEM type.
    name: []const u8,
    /// Underlying splittable ML-KEM implementation from PQPAKE-04 Section 4.2.1.
    Kem: type,
};

const coefficient_modulus: u16 = 3329;
const degree: usize = 256;
const rank: usize = 4;
const mlkem_rho_length: usize = 32;

const mlkem_public_key_length: usize = MlKem1024.PublicKey.encoded_length;
const mlkem_t_length: usize = mlkem_public_key_length - mlkem_rho_length;
const poly_t_length: usize = degree / 2 * 3;
const bua_t_length: usize = rank * poly_t_length;
const encoded_poly_length: usize = (q_pow_n_bits + kemeleon_sec_param + 7) / 8;
const bua_ut_length: usize = rank * encoded_poly_length;
const bua_public_key_length: usize = bua_ut_length + mlkem_rho_length;

/// PQPAKE-04 Section 9.5.1's required Kemeleon security parameter.
pub const kemeleon_sec_param: usize = 132;

const q_power = power_blk: {
    var result: comptime_int = 1;
    for (0..degree) |_| result *= coefficient_modulus;
    break :power_blk result;
};
const q_pow_n_bits = @bitSizeOf(std.math.IntFittingRange(0, q_power));
const encoded_vector_bits: usize = encoded_poly_length * 8;
const kemeleon_vector_slack_bits: usize = encoded_vector_bits - q_pow_n_bits;
const limb_bits: usize = 64;
const fixed_int_limb_count: usize = (encoded_vector_bits + limb_bits - 1) / limb_bits;
const padding_bits: usize = kemeleon_vector_slack_bits + 1;
const padding_limb_count: usize = (padding_bits + limb_bits - 1) / limb_bits;

const sampler_bits: usize = 576;
const sampler_limb_count: usize = sampler_bits / limb_bits;

comptime {
    std.debug.assert(coefficient_modulus == 3329);
    std.debug.assert(degree == 256);
    std.debug.assert(rank == 4);
    std.debug.assert(mlkem_rho_length == 32);
    std.debug.assert(poly_t_length == 384);
    std.debug.assert(bua_t_length == 1536);
    std.debug.assert(mlkem_t_length == bua_t_length);
    std.debug.assert(mlkem_public_key_length == 1568);
    std.debug.assert(encoded_poly_length == 391);
    std.debug.assert(bua_ut_length == 1564);
    std.debug.assert(bua_public_key_length == 1596);
    std.debug.assert(encoded_vector_bits == 3128);
    std.debug.assert(q_pow_n_bits == 2996);
    std.debug.assert(fixed_int_limb_count == 49);
    std.debug.assert(padding_limb_count == 3);
    std.debug.assert(sampler_bits % limb_bits == 0);
    std.debug.assert(sampler_bits > 2 * padding_bits);
}

// Use the largest representable integer so the inclusive interval fits the wire.
const max_encoded_value = (1 << encoded_vector_bits) - 1;
// The quotient is the largest usable padding multiplier at residue zero.
const max_padding_value = max_encoded_value / q_power;
const q_pow_n: FixedInt = .{ .limbs = limbsFromInt(fixed_int_limb_count, q_power) };
const max_encoded_vector: FixedInt = .{
    .limbs = limbsFromInt(fixed_int_limb_count, max_encoded_value),
};
const max_padding: PaddingInt = .{
    .limbs = limbsFromInt(padding_limb_count, max_padding_value),
};
const power_remainder: FixedInt = .{
    .limbs = limbsFromInt(fixed_int_limb_count, max_encoded_value % q_power),
};

// The two interval sizes are max_padding and max_padding + 1. Keep only a
// whole number of periods divisible by both, independent of the polynomial.
const sampler_cutoff: WideInt = cutoff_blk: {
    const period = max_padding_value * (max_padding_value + 1);
    const sample_space = 1 << sampler_bits;
    const cutoff = sample_space - sample_space % period;
    break :cutoff_blk .{ .limbs = limbsFromInt(sampler_limb_count, cutoff) };
};

fn limbsFromInt(comptime limb_count: usize, comptime value: comptime_int) [limb_count]u64 {
    comptime std.debug.assert(value >= 0 and value >> (limb_count * limb_bits) == 0);
    var limbs: [limb_count]u64 = undefined;
    inline for (&limbs, 0..) |*limb, index| {
        limb.* = (value >> (index * limb_bits)) & std.math.maxInt(u64);
    }
    return limbs;
}

/// Builds the std.crypto-style type implementing PQPAKE-04 Section 4.2.1.
///
/// https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-4.2.1
fn MlBuaSkem(comptime params: Params) type {
    return struct {
        const Self = @This();

        /// Algorithm name.
        pub const name = params.name;
        /// Length, in bytes, of a seed for deterministic key generation.
        pub const seed_length = params.Kem.seed_length;
        /// Length, in bytes, of a seed for deterministic encapsulation.
        pub const encaps_seed_length = params.Kem.encaps_seed_length;
        /// Length, in bytes, of a shared secret.
        pub const shared_length = params.Kem.shared_length;
        /// Length, in bytes, of a ciphertext.
        pub const ciphertext_length = params.Kem.ciphertext_length;
        /// Length, in bytes, of the uniform public key.
        pub const public_key_length = bua_public_key_length;
        /// Length, in bytes, of the Kemeleon-encoded `t` portion.
        pub const ut_length = bua_ut_length;
        /// Length, in bytes, of the ML-KEM public matrix seed.
        pub const rho_length = mlkem_rho_length;
        /// Length, in bytes, of the unencoded ML-KEM `t` portion.
        pub const t_length = bua_t_length;

        comptime {
            std.debug.assert(seed_length == 64);
            std.debug.assert(encaps_seed_length == 32);
            std.debug.assert(shared_length == 32);
            std.debug.assert(ciphertext_length == 1568);
            std.debug.assert(params.Kem.PublicKey.encoded_length == mlkem_public_key_length);
            std.debug.assert(params.Kem.SecretKey.encoded_length == 3168);
        }

        /// Result of PQPAKE-04 Section 4.2.1 encapsulation.
        ///
        /// Pseudocode: `return (shared_secret, ciphertext)` after ML-KEM
        /// encapsulates to the decoded `t || rho` key.
        /// https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-4.2.1
        pub const EncapsulatedSecret = struct {
            /// Secret output shared with successful decapsulation.
            shared_secret: [shared_length]u8,
            /// ML-KEM ciphertext transmitted by OQUAKE.
            ciphertext: [ciphertext_length]u8,
        };

        /// An ML-BUA-sKEM public key encoded as `ut || rho`.
        pub const PublicKey = struct {
            /// ML-BUA-sKEM public wire key, serialized as `ut || rho`.
            encoded: [encoded_length]u8,
            /// Decoded ML-KEM public key used only for ML-KEM encapsulation.
            ///
            /// Do not serialize this field as an ML-BUA-sKEM public key; use
            /// `toBytes`, which returns the uniform `ut || rho` encoding.
            mlkem_public_key: params.Kem.PublicKey,

            /// Size of a serialized representation of the key, in bytes.
            pub const encoded_length = public_key_length;

            /// Generates a shared secret, encapsulated for the public key,
            /// using secure entropy from `io`.
            ///
            /// Pseudocode mapping: decode has already produced `t || rho` in
            /// `mlkem_public_key`; this method performs `ML-KEM.Encaps(t || rho)`.
            /// https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-4.2.1
            pub fn encaps(
                public_key: PublicKey,
                io: std.Io,
            ) errors.SecureEntropy!EncapsulatedSecret {
                var seed: [encaps_seed_length]u8 = undefined;
                defer crypto.secureZero(u8, &seed);
                // ML-KEM's random encapsulation uses io.random with a fallback.
                try io.randomSecure(&seed);
                return public_key.encapsDeterministic(&seed);
            }

            /// Generates a shared secret, encapsulated for the public key,
            /// using the provided seed.
            ///
            /// Calling `encaps` instead is recommended outside tests.
            /// This deterministic form maps to the same Section 4.2.1 operation
            /// with caller-supplied test randomness.
            /// https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-4.2.1
            pub fn encapsDeterministic(
                pk: PublicKey,
                seed: *const [encaps_seed_length]u8,
            ) EncapsulatedSecret {
                var encapsulated = pk.mlkem_public_key.encapsDeterministic(seed);
                defer crypto.secureZero(u8, &encapsulated.shared_secret);
                return .{
                    .shared_secret = encapsulated.shared_secret,
                    .ciphertext = encapsulated.ciphertext,
                };
            }

            /// Serializes the Section 4.2.1 public key as `ut || rho`.
            /// https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-4.2.1
            pub fn toBytes(pk: PublicKey) [encoded_length]u8 {
                return pk.encoded;
            }

            /// Deserializes the Section 4.2.1 uniform public key `ut || rho`.
            ///
            /// PQPAKE-04 Section 4.2.1 decodes `ut`, recombines `t || rho`, and
            /// calls ML-KEM encapsulation on the resulting public key.
            pub fn fromBytes(buf: *const [encoded_length]u8) errors.NonCanonical!PublicKey {
                var mlkem_public_key_bytes: [mlkem_public_key_length]u8 = undefined;
                defer crypto.secureZero(u8, &mlkem_public_key_bytes);
                decodeUniformPublicKey(&mlkem_public_key_bytes, buf);
                return .{
                    .encoded = buf.*,
                    .mlkem_public_key = try params.Kem.PublicKey.fromBytes(&mlkem_public_key_bytes),
                };
            }
        };

        /// An ML-BUA-sKEM secret key.
        pub const SecretKey = struct {
            /// Decoded ML-KEM secret key used for decapsulation.
            ///
            /// This is the underlying ML-KEM secret representation. Keep it
            /// secret and use `PublicKey.toBytes` for the ML-BUA-sKEM public
            /// wire format.
            sk: params.Kem.SecretKey,

            /// Size of a serialized representation of the key, in bytes.
            pub const encoded_length = params.Kem.SecretKey.encoded_length;

            /// Decapsulates the shared secret within `ct`.
            ///
            /// PQPAKE-04 Section 4.2.1 specifies ML-BUA-sKEM decapsulation as
            /// exactly ML-KEM decapsulation.
            /// https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-4.2.1
            pub fn decaps(
                sk: SecretKey,
                ct: *const [ciphertext_length]u8,
            ) errors.MlKemDecaps![shared_length]u8 {
                return try sk.sk.decaps(ct);
            }

            /// Borrows the decoded key and writes the shared secret into caller storage.
            pub fn decapsInto(
                secret_key: *const SecretKey,
                ciphertext: *const [ciphertext_length]u8,
                shared_secret: *[shared_length]u8,
            ) errors.MlKemDecaps!void {
                var decapsulated = try secret_key.sk.decaps(ciphertext);
                defer crypto.secureZero(u8, &decapsulated);
                shared_secret.* = decapsulated;
            }

            /// Serializes the underlying ML-KEM secret key.
            ///
            /// Secret-key serialization is a Zig API facility; Section 4.2.1
            /// consumes the resulting `sk` but defines no new wire encoding.
            pub fn toBytes(sk: SecretKey) [encoded_length]u8 {
                return sk.sk.toBytes();
            }

            /// Imports the expanded ML-KEM key used by Section 4.2.1.
            /// Returns `error.NonCanonical` if its embedded encapsulation key is
            /// non-canonical or its stored hash fails the FIPS 203 Section 7.3 check.
            /// https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf#page=46
            pub fn fromBytes(buf: *const [encoded_length]u8) errors.NonCanonical!SecretKey {
                var secret_key: SecretKey = undefined;
                defer crypto.secureZero(u8, std.mem.asBytes(&secret_key));
                try fromBytesInto(buf, &secret_key);
                return secret_key;
            }

            /// Validates and imports the expanded key into caller storage.
            pub fn fromBytesInto(
                buf: *const [encoded_length]u8,
                secret_key: *SecretKey,
            ) errors.NonCanonical!void {
                // FIPS 203 Algorithms 16 and 21: dkPKE || ek || H(ek) || z.
                const public_key_offset = poly_t_length * rank;
                const hash_offset = public_key_offset + mlkem_public_key_length;
                comptime std.debug.assert(
                    hash_offset + Sha3_256.digest_length + 32 == encoded_length,
                );
                var hasher = Sha3_256.init(.{});
                defer crypto.secureZero(u8, std.mem.asBytes(&hasher));
                hasher.update(buf[public_key_offset..hash_offset]);
                var expected_hash: [Sha3_256.digest_length]u8 = undefined;
                defer crypto.secureZero(u8, &expected_hash);
                hasher.final(&expected_hash);
                const stored_hash = buf[hash_offset..][0..Sha3_256.digest_length];
                if (!crypto.timing_safe.eql(@TypeOf(expected_hash), expected_hash, stored_hash.*)) {
                    return error.NonCanonical;
                }
                // The decoder handles private coefficients before it validates the embedded key.
                var decoded = params.Kem.SecretKey.fromBytes(buf);
                defer crypto.secureZero(u8, std.mem.asBytes(&decoded));
                secret_key.sk = try decoded;
            }
        };

        /// PQPAKE-04 Section 4.2.1 ML-BUA-sKEM key pair.
        ///
        /// Named fields represent the draft's `(sk, upk)` output pair.
        /// https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-4.2.1
        pub const KeyPair = struct {
            /// Underlying ML-KEM secret key returned by `KeyGen`.
            secret_key: SecretKey,
            /// Uniform `ut || rho` public key returned by `KeyGen`.
            public_key: PublicKey,

            /// Reproducible test convenience; production callers use `generate`.
            /// Padding samples are domain-separated from the ML-KEM seed.
            pub fn generateDeterministic(seed: [seed_length]u8) errors.NonCanonical!KeyPair {
                var samples: [rank][sampler_bits / 8]u8 = undefined;
                defer crypto.secureZero(u8, std.mem.asBytes(&samples));
                for (&samples, 0..) |*sample, index| {
                    derivePaddingSample(sample, &seed, @intCast(index));
                }
                return generateFromRandomness(&seed, &samples);
            }

            /// Injects ML-KEM and independent Kemeleon randomness, for published vectors.
            /// Each sample is reduced to its polynomial's admissible padding interval.
            /// Keep both inputs secret and erase them after use. The error set is
            /// retained for callers. ML-KEM key generation supplies canonical bytes.
            pub fn generateWithRandomness(
                seed: [seed_length]u8,
                samples: *const [rank][sampler_bits / 8]u8,
            ) errors.NonCanonical!KeyPair {
                return generateFromRandomness(&seed, samples);
            }

            fn generateFromRandomness(
                seed: *const [seed_length]u8,
                samples: *const [rank][sampler_bits / 8]u8,
            ) errors.NonCanonical!KeyPair {
                var mlkem_key_pair = try params.Kem.KeyPair.generateDeterministic(seed.*);
                defer crypto.secureZero(u8, std.mem.asBytes(&mlkem_key_pair));
                var mlkem_public_key_bytes = mlkem_key_pair.public_key.toBytes();
                defer crypto.secureZero(u8, &mlkem_public_key_bytes);

                var uniform_public_key: [PublicKey.encoded_length]u8 = undefined;
                defer crypto.secureZero(u8, &uniform_public_key);
                encodeUniformPublicKey(&uniform_public_key, &mlkem_public_key_bytes, samples);
                return .{
                    .secret_key = .{ .sk = mlkem_key_pair.secret_key },
                    .public_key = .{
                        .encoded = uniform_public_key,
                        .mlkem_public_key = mlkem_key_pair.public_key,
                    },
                };
            }

            /// Draft-04 KeyGen with fresh ML-KEM and secret Kemeleon entropy from `io`.
            pub fn generate(io: std.Io) errors.SecureEntropy!KeyPair {
                var random_seed: [seed_length]u8 = undefined;
                defer crypto.secureZero(u8, &random_seed);
                var samples: [rank][sampler_bits / 8]u8 = undefined;
                defer crypto.secureZero(u8, std.mem.asBytes(&samples));
                try io.randomSecure(&random_seed);
                for (&samples) |*sample| {
                    while (true) {
                        try io.randomSecure(sample);
                        var accepted = paddingSampleAccepted(sample);
                        // Retry timing may reveal this bit. The candidate stays secret.
                        crypto.timing_safe.declassify(&accepted);
                        if (accepted) break;
                        crypto.secureZero(u8, sample);
                    }
                }
                // ML-KEM key generation and encoding cannot fail for these inputs.
                return generateFromRandomness(&random_seed, &samples) catch unreachable;
            }
        };

        /// Implements the Section 4.2.1 transformation `t || rho -> ut || rho`.
        /// https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-4.2.1
        fn encodeUniformPublicKey(
            out: *[PublicKey.encoded_length]u8,
            mlkem_public_key: *const [mlkem_public_key_length]u8,
            samples: *const [rank][sampler_bits / 8]u8,
        ) void {
            const t = mlkem_public_key[0..mlkem_t_length];
            const rho = mlkem_public_key[mlkem_t_length..mlkem_public_key_length];

            kemeleonEncodeT(out[0..bua_ut_length], t, samples);
            @memcpy(out[bua_ut_length..], rho);
        }

        /// Implements the Section 4.2.1 inverse transformation `ut || rho -> t || rho`.
        /// https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-4.2.1
        fn decodeUniformPublicKey(
            out: *[mlkem_public_key_length]u8,
            uniform_public_key: *const [PublicKey.encoded_length]u8,
        ) void {
            const ut = uniform_public_key[0..bua_ut_length];
            const rho = uniform_public_key[bua_ut_length..PublicKey.encoded_length];

            kemeleonDecodeT(out[0..mlkem_t_length], ut);
            @memcpy(out[mlkem_t_length..], rho);
        }

        comptime {
            _ = Self;
        }
    };
}

/// Encodes four independent polynomial integers using Kemeleon-02 VectorEncode.
/// The ML-KEM key generator supplies canonical coefficients; there is no raw-key
/// parser or coefficient-dependent validation in this encoder.
fn kemeleonEncodeT(
    out: *[bua_ut_length]u8,
    source: *const [mlkem_t_length]u8,
    samples: *const [rank][sampler_bits / 8]u8,
) void {
    for (samples, 0..) |*sample, index| {
        var value = encodeVector(source[index * poly_t_length ..][0..poly_t_length]);
        defer value.wipe();
        var wide = WideInt.fromBytesLittle(sample);
        defer wide.wipe();
        var padding = samplePadding(&wide, &value);
        defer padding.wipe();
        value.addMul(&q_pow_n, padding);
        storeBits(out[index * encoded_poly_length ..][0..encoded_poly_length], value);
    }
}

/// Decodes each 391-byte integer modulo coefficient_modulus^256. Every byte string is valid.
fn kemeleonDecodeT(out: *[mlkem_t_length]u8, encoded: *const [bua_ut_length]u8) void {
    for (0..rank) |index| {
        var value = loadBits(encoded[index * encoded_poly_length ..][0..encoded_poly_length]);
        defer value.wipe();
        var reduced = reduceModQPowN(value);
        defer reduced.wipe();
        decodeVector(out[index * poly_t_length ..][0..poly_t_length], &reduced);
    }
}

/// Accumulates canonical 12-bit coefficients in descending degree order.
/// https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-kemeleon-02#section-4.2
fn encodeVector(source: *const [poly_t_length]u8) FixedInt {
    var value = FixedInt.zero();
    var pair_index = degree / 2;
    while (pair_index > 0) {
        pair_index -= 1;
        const offset = pair_index * 3;
        const middle = @as(u16, source[offset + 1]);
        const upper = (middle >> 4) | (@as(u16, source[offset + 2]) << 4);
        const lower = @as(u16, source[offset]) | ((middle & 0x0f) << 8);
        value.mulSmallAdd(coefficient_modulus, upper);
        value.mulSmallAdd(coefficient_modulus, lower);
    }
    return value;
}

/// Recovers all ML-KEM coefficients by repeated base-`coefficient_modulus` decomposition.
/// https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-kemeleon-02#section-4.1
fn decodeVector(
    out: *[poly_t_length]u8,
    reduced: *FixedInt,
) void {
    for (0..degree / 2) |pair_index| {
        const c0 = reduced.divRemSmall(coefficient_modulus);
        const c1 = reduced.divRemSmall(coefficient_modulus);
        const base = pair_index * 3;
        out[base] = @truncate(c0);
        out[base + 1] = @as(u8, @truncate(c0 >> 8)) | @as(u8, @truncate(c1 << 4));
        out[base + 2] = @truncate(c1 >> 4);
    }
}

/// Checks the public cutoff using the borrow across all nine limbs.
noinline fn paddingSampleAccepted(sample: *const [sampler_bits / 8]u8) bool {
    var wide = WideInt.fromBytesLittle(sample);
    defer wide.wipe();
    var difference: [sampler_limb_count]u64 = undefined;
    defer crypto.secureZero(u64, &difference);
    const accepted = crypto.timing_safe.sub(
        u64,
        &wide.limbs,
        &sampler_cutoff.limbs,
        &difference,
        .little,
    );
    // Keep the full subtraction live even though only the final borrow escapes.
    std.mem.doNotOptimizeAway(&difference);
    return accepted;
}

/// Reduces secret randomness into the polynomial's padding interval.
/// Accepted production samples give uniform outputs for either interval size.
/// Fixture callers can supply arbitrary 576-bit samples.
/// https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-kemeleon-02#section-4.1
fn samplePadding(
    wide: *const WideInt,
    value: *const FixedInt,
) PaddingInt {
    var interval_modulus = max_padding;
    defer interval_modulus.wipe();
    interval_modulus.subOneIf(value.greaterThan(&power_remainder));
    interval_modulus.addOne();

    return reduceWideModPadding(wide, interval_modulus);
}

/// Test-only seed expansion; production KeyGen draws independent random bytes.
fn derivePaddingSample(
    bytes: *[sampler_bits / 8]u8,
    seed: *const [MlBuaSkem1024.seed_length]u8,
    polynomial_index: u8,
) void {
    var xof = Shake256.init(.{});
    defer crypto.secureZero(u8, std.mem.asBytes(&xof));
    xof.update("ML-BUA-sKEM1024/Kemeleon.EncodeEk/padding");
    xof.update(seed);
    xof.update(&.{polynomial_index});
    xof.squeeze(bytes);
}

/// Reduces an encoded per-polynomial integer modulo `coefficient_modulus^degree`.
/// https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-kemeleon-02#section-4.1
fn reduceModQPowN(value: FixedInt) FixedInt {
    var rem = FixedInt.zero();

    var bit_index = encoded_vector_bits;
    while (bit_index > 0) {
        bit_index -= 1;
        rem.shl1();
        rem.limbs[0] |= value.bit(bit_index);
        rem.subAssignIfGe(q_pow_n);
    }

    return rem;
}

/// Reduces a wide sample modulo the admissible padding count.
/// https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-kemeleon-02#section-4.1
fn reduceWideModPadding(value: *const WideInt, interval_modulus: PaddingInt) PaddingInt {
    var rem = PaddingInt.zero();

    var bit_index = sampler_bits;
    while (bit_index > 0) {
        bit_index -= 1;
        rem.shl1();
        rem.limbs[0] |= value.bit(bit_index);
        rem.subAssignIfGe(interval_modulus);
    }

    return rem;
}

/// Stores one VectorEncode integer in draft-04's 391-byte little-endian format.
fn storeBits(out: *[encoded_poly_length]u8, value: FixedInt) void {
    for (out, 0..) |*byte, index| {
        byte.* = @truncate(value.limbs[index / 8] >> @as(u6, @intCast(index % 8 * 8)));
    }
}

/// Loads one 391-byte little-endian VectorDecode integer.
fn loadBits(encoded: *const [encoded_poly_length]u8) FixedInt {
    var value = FixedInt.zero();
    for (encoded, 0..) |byte, index| {
        value.limbs[index / 8] |= @as(u64, byte) << @as(u6, @intCast(index % 8 * 8));
    }
    return value;
}

/// Fixed-width integer holding one encoded Kemeleon vector.
///
/// Its methods are arithmetic support for VectorEncode/VectorDecode, not
/// independent draft functions.
const FixedInt = struct {
    /// Little-endian machine limbs of the fixed-width value.
    limbs: [fixed_int_limb_count]u64,

    /// Returns the additive identity.
    fn zero() FixedInt {
        return .{ .limbs = @splat(0) };
    }

    /// Converts one machine word into the fixed-width representation.
    fn fromU64(value: u64) FixedInt {
        var out = zero();
        out.limbs[0] = value;
        return out;
    }

    /// Clears temporary encoding arithmetic.
    fn wipe(self: *FixedInt) void {
        crypto.secureZero(u64, self.limbs[0..]);
    }

    /// The subtraction borrows exactly when `other < self`. Keep the borrow
    /// as a bit so interval selection can use it without branching on the order.
    fn greaterThan(self: *const FixedInt, other: *const FixedInt) bool {
        var scratch: [fixed_int_limb_count]u64 = undefined;
        defer crypto.secureZero(u64, &scratch);
        return crypto.timing_safe.sub(u64, &other.limbs, &self.limbs, &scratch, .little);
    }

    /// Returns a bit from the little-endian limb representation.
    fn bit(self: FixedInt, bit_index: usize) u1 {
        const limb_index = bit_index / limb_bits;
        const shift: u6 = @intCast(bit_index & 63);
        return @truncate(self.limbs[limb_index] >> shift);
    }

    /// Shifts the complete fixed-width value left by one bit.
    fn shl1(self: *FixedInt) void {
        var carry: u64 = 0;
        for (&self.limbs) |*limb| {
            const next_carry = limb.* >> 63;
            limb.* = (limb.* << 1) | carry;
            carry = next_carry;
        }
    }

    /// Applies the Horner step `self = self * multiplier + addend`.
    fn mulSmallAdd(self: *FixedInt, multiplier: u16, addend: u16) void {
        var carry: u128 = addend;
        // A 64-by-16-bit product plus a 16-bit carry fits in 80 bits.
        // Wrapping operators avoid overflow checks on secret limbs in safe builds.
        for (&self.limbs) |*limb| {
            const value = @as(u128, limb.*) *% multiplier +% carry;
            limb.* = @truncate(value);
            carry = value >> limb_bits;
        }
    }

    /// Divides by a small constant and returns the remainder.
    fn divRemSmall(self: *FixedInt, comptime divisor: u16) u16 {
        var quotient: [fixed_int_limb_count]u64 = @splat(0);
        defer crypto.secureZero(u64, &quotient);
        var rem: u16 = 0;

        var i = fixed_int_limb_count;
        while (i > 0) {
            i -= 1;

            var word_index: usize = 4;
            while (word_index > 0) {
                word_index -= 1;
                const shift: u6 = @intCast(word_index * 16);
                const word: u16 = @truncate(self.limbs[i] >> shift);
                const div = divRemWord(divisor, rem, word);
                quotient[i] |= @as(u64, div.quotient) << shift;
                rem = div.remainder;
            }
        }

        self.limbs = quotient;
        return rem;
    }

    /// Conditionally subtracts `other` using a constant-time selection mask.
    fn subAssignIfGe(self: *FixedInt, other: FixedInt) void {
        var reduced: [fixed_int_limb_count]u64 = undefined;
        defer crypto.secureZero(u64, &reduced);
        const underflow = crypto.timing_safe.sub(
            u64,
            self.limbs[0..],
            other.limbs[0..],
            reduced[0..],
            .little,
        );
        const mask = maskFromBool(!underflow);
        for (&self.limbs, reduced) |*limb, reduced_limb| {
            limb.* = (limb.* & ~mask) | (reduced_limb & mask);
        }
    }

    /// Adds `multiplicand * multiplier` to this value.
    fn addMul(self: *FixedInt, multiplicand: *const FixedInt, multiplier: PaddingInt) void {
        for (multiplicand.limbs, 0..) |a_limb, i| {
            var carry: u128 = 0;

            inline for (0..padding_limb_count) |j| {
                if (i + j < fixed_int_limb_count) {
                    // (2^64 - 1)^2 plus two 64-bit terms fits in 128 bits.
                    const total = @as(u128, self.limbs[i + j]) +%
                        @as(u128, a_limb) *% @as(u128, multiplier.limbs[j]) +% carry;
                    self.limbs[i + j] = @truncate(total);
                    carry = total >> limb_bits;
                }
            }

            var pos = i + padding_limb_count;
            while (pos < fixed_int_limb_count) : (pos += 1) {
                const total = @as(u128, self.limbs[pos]) +% carry;
                self.limbs[pos] = @truncate(total);
                carry = total >> limb_bits;
            }
        }
    }
};

/// Fixed-width integer for the VectorEncode padding interval.
const PaddingInt = struct {
    /// Little-endian machine limbs of the padding value.
    limbs: [padding_limb_count]u64,

    /// Returns zero padding.
    fn zero() PaddingInt {
        return .{ .limbs = @splat(0) };
    }

    /// Clears temporary padding arithmetic.
    fn wipe(self: *PaddingInt) void {
        crypto.secureZero(u64, self.limbs[0..]);
    }

    /// Shifts the padding value left by one bit.
    fn shl1(self: *PaddingInt) void {
        var carry: u64 = 0;
        for (&self.limbs) |*limb| {
            const next_carry = limb.* >> 63;
            limb.* = (limb.* << 1) | carry;
            carry = next_carry;
        }
    }

    /// Adds one with fixed-width carry propagation.
    fn addOne(self: *PaddingInt) void {
        var carry: u64 = 1;
        for (&self.limbs) |*limb| {
            const sum = @addWithOverflow(limb.*, carry);
            limb.* = sum[0];
            carry = sum[1];
        }
    }

    /// Subtracts one under a constant-time boolean mask.
    fn subOneIf(self: *PaddingInt, enabled: bool) void {
        var one = PaddingInt.zero();
        one.limbs[0] = 1;
        var reduced: [padding_limb_count]u64 = undefined;
        defer crypto.secureZero(u64, &reduced);
        _ = crypto.timing_safe.sub(u64, self.limbs[0..], one.limbs[0..], reduced[0..], .little);
        const mask = maskFromBool(enabled);
        for (&self.limbs, reduced) |*limb, reduced_limb| {
            limb.* = (limb.* & ~mask) | (reduced_limb & mask);
        }
    }

    /// Conditionally subtracts `other` using a constant-time selection mask.
    fn subAssignIfGe(self: *PaddingInt, other: PaddingInt) void {
        var reduced: [padding_limb_count]u64 = undefined;
        defer crypto.secureZero(u64, &reduced);
        const underflow = crypto.timing_safe.sub(
            u64,
            self.limbs[0..],
            other.limbs[0..],
            reduced[0..],
            .little,
        );
        const mask = maskFromBool(!underflow);
        for (&self.limbs, reduced) |*limb, reduced_limb| {
            limb.* = (limb.* & ~mask) | (reduced_limb & mask);
        }
    }
};

/// Wide sampler value before reduction into the padding range.
const WideInt = struct {
    /// Little-endian machine limbs of the sampler output.
    limbs: [sampler_limb_count]u64,

    /// Clears the secret sample after use.
    fn wipe(self: *WideInt) void {
        crypto.secureZero(u64, self.limbs[0..]);
    }

    /// Parses a sample as a little-endian integer.
    fn fromBytesLittle(bytes: *const [sampler_bits / 8]u8) WideInt {
        var out: WideInt = undefined;

        for (&out.limbs, 0..) |*limb, index| {
            limb.* = std.mem.readInt(u64, bytes[index * @sizeOf(u64) ..][0..@sizeOf(u64)], .little);
        }

        return out;
    }

    /// Returns one bit from the wide sampler integer.
    fn bit(self: *const WideInt, bit_index: usize) u1 {
        const limb_index = bit_index / limb_bits;
        const shift: u6 = @intCast(bit_index & 63);
        return @truncate(self.limbs[limb_index] >> shift);
    }
};

/// Expands a boolean into an all-zero or all-one 64-bit selection mask.
fn maskFromBool(enabled: bool) u64 {
    // Hide the mask's two-value range so optimized interval selection does
    // not become a secret-dependent branch (PQPAKE-04 Section 4.2.1).
    var mask = [_]u64{0 -% @as(u64, @intFromBool(enabled))};
    defer crypto.secureZero(u64, &mask);
    return @as(*volatile u64, &mask[0]).*;
}

/// Performs one constant-time base-2^16 long-division step.
fn divRemWord(comptime divisor: u16, rem: u16, word: u16) struct { quotient: u16, remainder: u16 } {
    comptime std.debug.assert(divisor > 0);

    const numerator = (@as(u32, rem) << 16) | word;
    const reciprocal = comptime (@as(u64, 1) << 48) / divisor;
    // The reciprocal estimate is at most one below the exact quotient.
    // Since rem < divisor, the corrected quotient fits u16 and the corrected
    // remainder is below divisor. Avoid casts and overflow checks on secret data.
    const estimate: u32 = @truncate((@as(u128, numerator) *% reciprocal) >> 48);
    const remainder = numerator -% (estimate *% divisor);
    const mask: u32 = @truncate(maskFromBool(remainder >= divisor));

    return .{
        .quotient = @truncate(estimate +% (mask & 1)),
        .remainder = @truncate(remainder -% (mask & divisor)),
    };
}

comptime {
    if (@import("builtin").is_test) _ = @import("test_suites").ml_bua_skem.Suite(testDecl);
}

fn testDecl(comptime Owner: type, comptime name: []const u8) @TypeOf(@field(Owner, name)) {
    return @field(Owner, name);
}
