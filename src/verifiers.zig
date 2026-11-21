//! Verifier derivation and registration for PQPAKE draft-04 Sections 8.1.1 and C.6.
//!
//! GenVerifierMaterial stretches DST || lv(PRS) || lv(U) || lv(S), splitting the
//! result into v and seed. GenVerifier samples kem_blind, derives a blinded KEM
//! seed, and registers (salt, v, pk, kem_blind). The server never receives seed.
//! The selected Section 9.5.1 profile uses scrypt(32768,8,1) and X-Wing.
//! Inputs to lv_encode are limited to 65535 bytes by the draft. Returned identity
//! views borrow the encoded registration. Wipe owned secret states with `wipe(&state)`.
//! https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-8.1.1

const std = @import("std");
const errors = @import("error.zig");
const length_value = @import("length_value.zig");
const state_output = @import("output.zig");
const protocol_schema = @import("protocol_schema");

const XWing = std.crypto.kem.hybrid.MlKem768X25519;
const Hkdf = std.crypto.kdf.hkdf.HkdfSha256;

pub const wipe = @import("wipe.zig").wipe;

pub const salt_len = 32;

/// Client-specific salt generated at registration and reused in later logins.
/// https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-8.1.1.2
pub const RegistrationSalt = [salt_len]u8;

pub const verifier_len = 32;
pub const kem_blind_len = 32;
pub const password_confirmation_seed_len = XWing.SecretKey.encoded_length;
pub const verifier_seed_len = verifier_len + password_confirmation_seed_len;
pub const scrypt_params: std.crypto.pwhash.scrypt.Params = .{ .ln = 15, .r = 8, .p = 1 };

/// Fixed public domain separation tag for the selected profile's subprotocols.
/// [§9.5.1](https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-9.5.1)
pub const domain_separation_tag: [32]u8 = tag_blk: {
    var bytes: [32]u8 = undefined;
    _ = std.fmt.hexToBytes(
        &bytes,
        "7de162c387ba1bad9c790e7e56bd245d6753d045185cbc3972eba34ddac1a9db",
    ) catch unreachable;
    break :tag_blk bytes;
};

/// Section 8.1.1.1 DeriveKEMSeed(seed, kem_blind).
/// prk = Extract(seed, DST || "KEMSeed" || kem_blind)
/// output = Expand(prk, DST || "kem_seed", KEM.Nseed)
/// The caller owns and must wipe the output seed.
pub fn deriveKEMSeed(
    output: *[password_confirmation_seed_len]u8,
    seed: *const [password_confirmation_seed_len]u8,
    kem_blind: *const [kem_blind_len]u8,
) void {
    var extractor = Hkdf.extractInit(seed);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&extractor));
    extractor.update(&domain_separation_tag);
    extractor.update("KEMSeed");
    extractor.update(kem_blind);
    var pseudorandom_key: [Hkdf.prk_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &pseudorandom_key);
    extractor.final(&pseudorandom_key);
    Hkdf.expand(output, domain_separation_tag ++ "kem_seed", pseudorandom_key);
}

/// Section 8.1.1.1 GenVerifierMaterial output. Both fields are sensitive.
pub const MaterialState = protocol_schema.VerifierMaterial;

/// Section 8.1.1.1 GenVerifierMaterial. Pass `scrypt_params` for the Section 9.5.1 profile.
/// material = scrypt(DST || lv(PRS) || lv(U) || lv(S), salt, Nv + KEM.Nseed)
/// return material[0:Nv], material[Nv:Nv + KEM.Nseed]
///
/// Pass `null` to return an owned `MaterialState`, or `*MaterialState` to write it.
/// The destination must be disjoint from the inputs and is untouched on error.
/// Wipe the state after use.
/// https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-8.1.1.1
pub fn initMaterial(
    allocator: std.mem.Allocator,
    password_related_string: []const u8,
    client_specific_salt: *const RegistrationSalt,
    client_identifier: []const u8,
    server_identifier: []const u8,
    selected_scrypt_params: std.crypto.pwhash.scrypt.Params,
    target: anytype,
) errors.VerifierMaterial!state_output.Result(MaterialState, @TypeOf(target)) {
    var result = state_output.localOrTarget(MaterialState, target, .uninitialized);
    defer state_output.wipeOwned(&result);

    const fields = [_][]const u8{
        password_related_string, client_identifier, server_identifier,
    };
    var input_len: usize = domain_separation_tag.len;
    for (fields) |field| {
        if (field.len > std.math.maxInt(u16)) return error.LengthTooLarge;
        input_len += 2 + field.len;
    }
    const input = try allocator.alloc(u8, input_len);
    defer allocator.free(input);
    defer std.crypto.secureZero(u8, input);
    @memcpy(input[0..domain_separation_tag.len], &domain_separation_tag);
    var offset: usize = domain_separation_tag.len;
    for (fields) |field| {
        offset += (try length_value.encode(input[offset..], field)).len;
    }
    // Stage the contiguous KSF output until the derivation succeeds.
    var material: [verifier_seed_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &material);
    // Zig's scrypt frees its scratch buffers without clearing them. This
    // adapter wipes every allocation before releasing it to the caller.
    var wiping_allocator: WipingAllocator = .{ .child = allocator };
    try std.crypto.pwhash.scrypt.kdf(
        wiping_allocator.allocator(),
        &material,
        input,
        client_specific_salt,
        selected_scrypt_params,
    );
    result.verifier = material[0..verifier_len].*;
    result.seed = material[verifier_len..].*;
    return state_output.finish(&result);
}

/// Section 8.1.1.1 GenVerifier output. The verifier and kem_blind are sensitive.
pub const State = protocol_schema.VerifierRecord;

/// Section 8.1.1.1 GenVerifier. Pass `scrypt_params` for the Section 9.5.1 profile.
/// v, seed = GenVerifierMaterial(PRS, salt, U, S)
/// kem_blind = random(32)
/// sk, pk = XWing.DeriveKeyPair(DeriveKEMSeed(seed, kem_blind))
/// return v, pk, kem_blind
///
/// Pass `null` to return an owned `State`, or `*State` to write into caller storage.
/// The destination must be disjoint from the inputs and is untouched on error.
/// Wipe the state after use.
/// https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-8.1.1.1
pub fn initVerifier(
    io: std.Io,
    allocator: std.mem.Allocator,
    password_related_string: []const u8,
    client_specific_salt: *const RegistrationSalt,
    client_identifier: []const u8,
    server_identifier: []const u8,
    selected_scrypt_params: std.crypto.pwhash.scrypt.Params,
    target: anytype,
) errors.VerifierRegistration!state_output.Result(State, @TypeOf(target)) {
    var result = state_output.localOrTarget(State, target, .uninitialized);
    defer state_output.wipeOwned(&result);

    var material: MaterialState = undefined;
    try initMaterial(
        allocator,
        password_related_string,
        client_specific_salt,
        client_identifier,
        server_identifier,
        selected_scrypt_params,
        &material,
    );
    defer wipe(&material);
    var kem_blind: [kem_blind_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &kem_blind);
    try io.randomSecure(&kem_blind);
    var kem_seed: [password_confirmation_seed_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &kem_seed);
    deriveKEMSeed(&kem_seed, &material.seed, &kem_blind);
    var key_pair = try XWing.KeyPair.generateDeterministic(kem_seed);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&key_pair.secret_key));
    result.verifier = material.verifier;
    result.public_key = key_pair.public_key.toBytes();
    result.kem_blind = kem_blind;
    return state_output.finish(&result);
}

/// Sections 8.1.1.2 and C.6 stored registration record. Protect verifier and kem_blind.
/// Callers retain the identifiers and supply them separately to `encodeRegistration`.
pub const RegistrationMaterial = protocol_schema.RegistrationMaterial;

pub const fixed_encoded_len = salt_len + verifier_len + XWing.PublicKey.encoded_length +
    kem_blind_len;

/// Encoded C.6 registration length with two empty identifiers, including their length prefixes.
pub const min_encoded_len = fixed_encoded_len + 2 * @sizeOf(u16);

/// Maximum C.6 registration length in bytes, including both uint16-prefixed identifiers.
/// https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#appendix-C.6
pub const max_encoded_len: usize = min_encoded_len + 2 * @as(usize, std.math.maxInt(u16));

/// Samples salt and generates a verifier with the preferred Section 9.5.1 profile.
/// Send the encoded record over a secure registration channel.
/// Pass `null` to return an owned `RegistrationMaterial`, or `*RegistrationMaterial` to write it.
/// The destination must be disjoint from the inputs and is untouched on error.
/// Wipe the record after use.
/// https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-8.1.1.2
pub fn generateRegistration(
    io: std.Io,
    allocator: std.mem.Allocator,
    password_related_string: []const u8,
    client_identifier: []const u8,
    server_identifier: []const u8,
    target: anytype,
) errors.VerifierRegistration!state_output.Result(RegistrationMaterial, @TypeOf(target)) {
    var result = state_output.localOrTarget(RegistrationMaterial, target, .uninitialized);
    defer state_output.wipeOwned(&result);

    var salt: RegistrationSalt = undefined;
    try io.randomSecure(&salt);
    var verifier: State = undefined;
    try initVerifier(
        io,
        allocator,
        password_related_string,
        &salt,
        client_identifier,
        server_identifier,
        scrypt_params,
        &verifier,
    );
    defer wipe(&verifier);
    result.salt = salt;
    result.verifier = verifier.verifier;
    result.public_key = verifier.public_key;
    result.kem_blind = verifier.kem_blind;
    return state_output.finish(&result);
}

/// C.6 registration encoding.
/// salt || v || pk || kem_blind || lv(U) || lv(S)
/// Checks all sizes before writing and returns a borrowed view of caller-owned output.
/// Protect and wipe the encoded record because it contains verifier and kem_blind.
pub fn encodeRegistration(
    material: *const RegistrationMaterial,
    output: []u8,
    client_identifier: []const u8,
    server_identifier: []const u8,
) errors.EncodeLengthValue![]u8 {
    if (client_identifier.len > std.math.maxInt(u16) or
        server_identifier.len > std.math.maxInt(u16)) return error.LengthTooLarge;
    const total = min_encoded_len + client_identifier.len + server_identifier.len;
    if (output.len < total) return error.BufferTooSmall;
    @memcpy(output[0..32], &material.salt);
    @memcpy(output[32..64], &material.verifier);
    @memcpy(output[64..][0..XWing.PublicKey.encoded_length], &material.public_key);
    @memcpy(output[fixed_encoded_len - kem_blind_len .. fixed_encoded_len], &material.kem_blind);
    const encoded_client = try length_value.encode(
        output[fixed_encoded_len..],
        client_identifier,
    );
    _ = try length_value.encode(
        output[fixed_encoded_len + encoded_client.len ..],
        server_identifier,
    );
    return output[0..total];
}

/// Decodes exact C.6 framing. Identity views borrow input until moved or overwritten.
pub fn decodeRegistration(input: []const u8) errors.InvalidMessage!struct {
    material: RegistrationMaterial,
    client_identifier: []const u8,
    server_identifier: []const u8,
} {
    if (input.len < min_encoded_len) return error.InvalidMessage;
    const client = length_value.decode(input[fixed_encoded_len..]) catch
        return error.InvalidMessage;
    const server = length_value.decode(input[fixed_encoded_len + client.consumed ..]) catch
        return error.InvalidMessage;
    if (fixed_encoded_len + client.consumed + server.consumed != input.len)
        return error.InvalidMessage;
    return .{
        .material = .{
            .salt = input[0..32].*,
            .verifier = input[32..64].*,
            .public_key = input[64..][0..XWing.PublicKey.encoded_length].*,
            .kem_blind = input[fixed_encoded_len - kem_blind_len .. fixed_encoded_len].*,
        },
        .client_identifier = client.value,
        .server_identifier = server.value,
    };
}

const WipingAllocator = struct {
    child: std.mem.Allocator,

    fn allocator(self: *@This()) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &.{
            .alloc = alloc,
            .resize = std.mem.Allocator.noResize,
            .remap = std.mem.Allocator.noRemap,
            .free = free,
        } };
    }

    fn alloc(context: *anyopaque, len: usize, alignment: std.mem.Alignment, address: usize) ?[*]u8 {
        const self: *@This() = @ptrCast(@alignCast(context));
        return self.child.rawAlloc(len, alignment, address);
    }

    fn free(context: *anyopaque, memory: []u8, alignment: std.mem.Alignment, address: usize) void {
        const self: *@This() = @ptrCast(@alignCast(context));
        std.crypto.secureZero(u8, memory);
        self.child.rawFree(memory, alignment, address);
    }
};

comptime {
    if (@import("builtin").is_test) {
        _ = @import("test_suites").verifiers.Suite(WipingAllocator, WipingAllocator.allocator);
    }
}
