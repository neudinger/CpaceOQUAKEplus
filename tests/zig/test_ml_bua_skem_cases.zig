//! Emits deterministic Zig results for the independent ML-BUA-sKEM check.
//!
//! This test-only executable is intentionally small: Python owns the
//! arbitrary-precision reference arithmetic, while this file only exposes the
//! existing Zig implementation's bytes for comparison.

const std = @import("std");
const implementation = @import("CpaceOQUAKEplus").ml_bua_skem;

const MlBuaSkem1024 = implementation.MlBuaSkem1024;
const Shake256 = std.crypto.hash.sha3.Shake256;

pub fn main(init: std.process.Init) !void {
    var stdout_buffer: [4096]u8 = undefined;
    var stdout_writer = std.Io.File.stdout().writer(init.io, &stdout_buffer);
    const stdout = &stdout_writer.interface;

    const key_seed_bytes = [_]u8{ 0x00, 0x11, 0x77, 0xff };
    const encapsulation_seed_bytes = [_]u8{ 0x01, 0x22, 0x88, 0xfe };
    for (key_seed_bytes, encapsulation_seed_bytes, 0..) |key_byte, encapsulation_byte, index| {
        const key_seed: [MlBuaSkem1024.seed_length]u8 = @splat(key_byte);
        const encapsulation_seed: [MlBuaSkem1024.encaps_seed_length]u8 = @splat(encapsulation_byte);
        try emitCase(stdout, "F", index, key_seed, &encapsulation_seed);
    }

    for (0..100) |index| {
        const index_bytes = [_]u8{
            @truncate(index >> 24),
            @truncate(index >> 16),
            @truncate(index >> 8),
            @truncate(index),
        };
        var key_seed: [MlBuaSkem1024.seed_length]u8 = undefined;
        var xof = Shake256.init(.{});
        xof.update("pqpake03/ml-bua-skem/differential-key-seed");
        xof.update(&index_bytes);
        xof.squeeze(&key_seed);
        try emitCase(stdout, "D", index, key_seed, null);
    }
    try stdout.flush();
}

fn emitCase(
    stdout: *std.Io.Writer,
    kind: []const u8,
    index: usize,
    key_seed: [MlBuaSkem1024.seed_length]u8,
    encapsulation_seed: ?*const [MlBuaSkem1024.encaps_seed_length]u8,
) !void {
    var key_pair = try MlBuaSkem1024.KeyPair.generateDeterministic(key_seed);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&key_pair.secret_key));

    const ml_kem_public_key = key_pair.public_key.mlkem_public_key.toBytes();
    const ml_bua_public_key = key_pair.public_key.toBytes();
    const decoded = try MlBuaSkem1024.PublicKey.fromBytes(&ml_bua_public_key);
    const decoded_ml_kem_public_key = decoded.mlkem_public_key.toBytes();

    try stdout.print(
        "{s} {d} {x} {x} {x} {x}",
        .{
            kind,               index,                      &key_seed, &ml_kem_public_key,
            &ml_bua_public_key, &decoded_ml_kem_public_key,
        },
    );
    if (encapsulation_seed) |seed| {
        var encapsulated = key_pair.public_key.encapsDeterministic(seed);
        defer std.crypto.secureZero(u8, encapsulated.shared_secret[0..]);
        var decapsulated = try key_pair.secret_key.decaps(&encapsulated.ciphertext);
        defer std.crypto.secureZero(u8, decapsulated[0..]);
        try stdout.print(
            " {x} {x} {x} {x}",
            .{ seed, &encapsulated.ciphertext, &encapsulated.shared_secret, &decapsulated },
        );
    }
    try stdout.writeByte('\n');
}
