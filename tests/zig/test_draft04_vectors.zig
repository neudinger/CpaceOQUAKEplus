//! Independent published known-answer checks for PQPAKE draft-04 Appendix E.
//! Fixtures come from the checked-in specification, never from this implementation.
//! Production scrypt parameters are retained in the registration checks.

const std = @import("std");
const protocol = @import("CpaceOQUAKEplus");
const fixtures = @import("draft04_fixtures.zig");

comptime {
    _ = @import("test_handshake_frame.zig");
    _ = @import("test_peer_exchange.zig");
}

const expectEqualSlices = std.testing.expectEqualSlices;
const verifiers = protocol.verifiers;

// Test entropy for the fallback draw when Appendix E does not specify a key.
const fallback_key: [protocol.oquake.key_len]u8 = "fallback entropy for OQUAKE test".*;

/// Test-only exact entropy source. No production operation can select this source.
const Entropy = struct {
    bytes: []const u8,
    offset: usize = 0,

    const vtable: std.Io.VTable = entropy_blk: {
        var result = std.Io.failing.vtable.*;
        result.randomSecure = randomSecure;
        break :entropy_blk result;
    };

    fn io(self: *Entropy) std.Io {
        return .{ .userdata = self, .vtable = &vtable };
    }

    fn randomSecure(userdata: ?*anyopaque, output: []u8) std.Io.RandomSecureError!void {
        const self: *Entropy = @ptrCast(@alignCast(userdata.?));
        std.debug.assert(output.len <= self.bytes.len - self.offset);
        @memcpy(output, self.bytes[self.offset..][0..output.len]);
        self.offset += output.len;
    }

    fn exhausted(self: *const Entropy) !void {
        try std.testing.expectEqual(self.bytes.len, self.offset);
    }
};

/// In-range published multipliers survive the wide modular sampler unchanged.
fn samples(multipliers: [4]u136) [4][72]u8 {
    var result: [4][72]u8 = undefined;
    for (&result, multipliers) |*sample, multiplier| {
        std.mem.writeInt(u576, sample, multiplier, .little);
    }
    return result;
}

fn paddingBytes(multipliers: [4]u136) [288]u8 {
    return @bitCast(samples(multipliers));
}

test "draft04 Appendix E.1.2 published ML-BUA-sKEM1024 vector" {
    const vector = fixtures.ml_bua_skem1024;
    const Kem = protocol.ml_bua_skem.MlBuaSkem1024;
    const padding_samples = samples(vector.kemeleon_m);
    var key_pair = try Kem.KeyPair.generateWithRandomness(vector.keygen_seed, &padding_samples);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&key_pair));

    try expectEqualSlices(u8, &vector.upk, &key_pair.public_key.toBytes());
    var encapsulated = key_pair.public_key.encapsDeterministic(&vector.encaps_m);
    defer std.crypto.secureZero(u8, &encapsulated.shared_secret);
    try expectEqualSlices(u8, &vector.ct, &encapsulated.ciphertext);
    try expectEqualSlices(u8, &vector.k, &encapsulated.shared_secret);
    var decapsulated = try key_pair.secret_key.decaps(&vector.ct);
    defer std.crypto.secureZero(u8, &decapsulated);
    try expectEqualSlices(u8, &vector.k, &decapsulated);
}

test "draft04 Appendix E.5.1 publishes the OQUAKE intermediate exchange" {
    const vector = fixtures.cpace_plus;
    const oquake = protocol.oquake;
    const initiation_entropy = vector.keygen_seed ++ paddingBytes(vector.kemeleon_m) ++
        vector.oquake_r;
    var initiator_entropy: Entropy = .{ .bytes = &initiation_entropy };
    var initiator: oquake.InitiatorState align(64) = undefined;
    try oquake.init(
        initiator_entropy.io(),
        &vector.v,
        &vector.cpace_th,
        &vector.cpace_isk,
        &initiator,
    );
    defer oquake.wipe(&initiator);
    try initiator_entropy.exhausted();
    try expectEqualSlices(u8, vector.msg2[protocol.cpace_oquake.client_start_len..], &initiator.initiation2_message_bytes);
    try expectEqualSlices(u8, &vector.oquake_upk, &initiator.bua_public_key_bytes);

    const Kem = protocol.ml_bua_skem.MlBuaSkem1024;
    var public_key = try Kem.PublicKey.fromBytes(&initiator.bua_public_key_bytes);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&public_key));
    var encapsulated = public_key.encapsDeterministic(&vector.encaps_m);
    defer std.crypto.secureZero(u8, &encapsulated.shared_secret);
    try expectEqualSlices(u8, &vector.oquake_k, &encapsulated.shared_secret);
    try expectEqualSlices(u8, vector.msg3[0..1568], &encapsulated.ciphertext);

    var responder_entropy: Entropy = .{ .bytes = &vector.encaps_m };
    var responder: oquake.ResponseState align(64) = undefined;
    try oquake.respond(
        responder_entropy.io(),
        &initiator.initiation2_message_bytes,
        &vector.v,
        &vector.cpace_th,
        &vector.cpace_isk,
        &responder,
    );
    defer oquake.wipe(&responder);
    try responder_entropy.exhausted();
    try expectEqualSlices(u8, &vector.msg3, &responder.response_message_bytes);
    try expectEqualSlices(u8, &vector.oquake_key, &responder.shared_secret);
    try expectEqualSlices(u8, &vector.oquake_th, &responder.transcript_hash);

    var finish_entropy: Entropy = .{ .bytes = &(fallback_key ++ fallback_key) };
    // Each finish consumes its initiator. Replay the same published state for both targets.
    var second_initiator = initiator;
    defer oquake.wipe(&second_initiator);
    var returned = try oquake.finish(
        finish_entropy.io(),
        &initiator,
        &responder.response_message_bytes,
        null,
    );
    defer oquake.wipe(&returned);
    var filled: oquake.FinishState align(64) = undefined;
    try oquake.finish(finish_entropy.io(), &second_initiator, &vector.msg3, &filled);
    defer oquake.wipe(&filled);
    try finish_entropy.exhausted();
    for ([_]*const oquake.FinishState{ &returned, &filled }) |result| {
        try expectEqualSlices(u8, &vector.oquake_key, &result.shared_secret);
        try expectEqualSlices(u8, &vector.oquake_th, &result.transcript_hash);
    }
}

test "OQUAKE finish fallback keys for synthetic state corruption" {
    const vector = fixtures.cpace_plus;
    const oquake = protocol.oquake;
    const initiation_bytes = vector.keygen_seed ++ paddingBytes(vector.kemeleon_m) ++
        vector.oquake_r;
    var initiation_entropy: Entropy = .{ .bytes = &initiation_bytes };
    var initial = try oquake.init(
        initiation_entropy.io(),
        &vector.v,
        &vector.cpace_th,
        &vector.cpace_isk,
        null,
    );
    defer oquake.wipe(&initial);
    try initiation_entropy.exhausted();

    // FIPS 203 stores H(ek) and z as the final two 32-byte fields.
    const stored_hash_offset = initial.kem_secret_seeded_sk_bytes.len - 64;
    const corruptions = [_]enum { stored_hash, effective_prs }{ .stored_hash, .effective_prs };
    for (corruptions) |corruption| {
        inline for (.{ false, true }) |in_place| {
            var initiator = initial;
            defer oquake.wipe(&initiator);
            switch (corruption) {
                .stored_hash => initiator.kem_secret_seeded_sk_bytes[stored_hash_offset] ^= 1,
                .effective_prs => initiator.effective_password_related_string[0] ^= 1,
            }

            var entropy: Entropy = .{ .bytes = &fallback_key };
            var stored: oquake.FinishState align(64) = std.mem.zeroes(oquake.FinishState);
            var returned = try oquake.finish(
                entropy.io(),
                &initiator,
                &vector.msg3,
                if (in_place) &stored else null,
            );
            const result = if (in_place) &stored else &returned;
            defer oquake.wipe(result);
            try entropy.exhausted();
            try expectEqualSlices(u8, &fallback_key, &result.shared_secret);
            try expectEqualSlices(u8, &vector.oquake_th, &result.transcript_hash);
            try std.testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&initiator), 0));
        }
    }
}

test "OQUAKE finish fails closed when secure entropy is unavailable" {
    const vector = fixtures.cpace_plus;
    const oquake = protocol.oquake;
    const initiation_bytes = vector.keygen_seed ++ paddingBytes(vector.kemeleon_m) ++
        vector.oquake_r;
    var mismatched_response = vector.msg3;
    mismatched_response[mismatched_response.len - 1] ^= 1;

    for ([_][]const u8{ &vector.msg3, &mismatched_response }) |response| {
        var initiation_entropy: Entropy = .{ .bytes = &initiation_bytes };
        var initiator = try oquake.init(
            initiation_entropy.io(),
            &vector.v,
            &vector.cpace_th,
            &vector.cpace_isk,
            null,
        );
        defer oquake.wipe(&initiator);
        try initiation_entropy.exhausted();

        var finish: oquake.FinishState = undefined;
        defer oquake.wipe(&finish);
        const finish_bytes = std.mem.asBytes(&finish);
        @memset(finish_bytes, 0xa5);

        try std.testing.expectError(
            error.EntropyUnavailable,
            oquake.finish(std.Io.failing, &initiator, response, &finish),
        );
        try std.testing.expect(std.mem.allEqual(u8, finish_bytes, 0xa5));
        try std.testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&initiator), 0));
    }
}

test "draft04 Appendix E.5.1 published CPaceOQUAKE intermediate values" {
    const vector = fixtures.cpace_plus;
    const cpace_oquake = protocol.cpace_oquake;
    const oquake = protocol.oquake;
    var initiator_entropy: Entropy = .{ .bytes = &vector.cpace_ya };
    var initiator: cpace_oquake.InitiatorState align(64) = undefined;
    try cpace_oquake.init(
        initiator_entropy.io(),
        &vector.v,
        &vector.public_context,
        &vector.secret_context,
        &initiator,
    );
    defer cpace_oquake.wipe(&initiator);
    try initiator_entropy.exhausted();
    try expectEqualSlices(u8, &vector.msg1, &initiator.init_message_bytes);

    const response_entropy = vector.cpace_yb ++ vector.keygen_seed ++
        paddingBytes(vector.kemeleon_m) ++ vector.oquake_r;
    var responder_entropy: Entropy = .{ .bytes = &response_entropy };
    var responder: cpace_oquake.ResponderState align(64) = undefined;
    try cpace_oquake.respond(
        responder_entropy.io(),
        &vector.v,
        &initiator.init_message_bytes,
        &vector.public_context,
        &vector.secret_context,
        &responder,
    );
    defer cpace_oquake.wipe(&responder);
    try responder_entropy.exhausted();
    try expectEqualSlices(u8, &vector.msg2, &responder.response_message_bytes);
    try expectEqualSlices(u8, &vector.cpace_isk, &responder.cpace_key);
    const cpace_transcript = try protocol.encoding.transcriptHash(
        "CPace",
        &.{
            &vector.public_context,
            initiator.init_message_bytes[2..],
            responder.response_message_bytes[2..34],
        },
    );
    try expectEqualSlices(u8, &vector.cpace_th, &cpace_transcript);

    try expectEqualSlices(u8, &vector.oquake_upk, &responder.oquake_state.bua_public_key_bytes);
    const Kem = protocol.ml_bua_skem.MlBuaSkem1024;
    var public_key = try Kem.PublicKey.fromBytes(&responder.oquake_state.bua_public_key_bytes);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&public_key));
    var encapsulated = public_key.encapsDeterministic(&vector.encaps_m);
    defer std.crypto.secureZero(u8, &encapsulated.shared_secret);
    try expectEqualSlices(u8, &vector.oquake_k, &encapsulated.shared_secret);
    try expectEqualSlices(u8, vector.msg3[0..1568], &encapsulated.ciphertext);

    var oquake_entropy: Entropy = .{ .bytes = &vector.encaps_m };
    var oquake_response = try oquake.respond(
        oquake_entropy.io(),
        responder.response_message_bytes[34..],
        &vector.v,
        &cpace_transcript,
        &responder.cpace_key,
        null,
    );
    defer oquake.wipe(&oquake_response);
    try oquake_entropy.exhausted();
    try expectEqualSlices(u8, &vector.oquake_key, &oquake_response.shared_secret);
    try expectEqualSlices(u8, &vector.oquake_th, &oquake_response.transcript_hash);

    var client_entropy: Entropy = .{ .bytes = &vector.encaps_m };
    var client_finish: cpace_oquake.InitiatorFinishState align(64) = undefined;
    try cpace_oquake.initiatorFinish(
        client_entropy.io(),
        &vector.v,
        &initiator,
        &responder.response_message_bytes,
        &client_finish,
    );
    defer cpace_oquake.wipe(&client_finish);
    try client_entropy.exhausted();
    try std.testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&initiator), 0));
    try std.testing.expectEqual(@as(u16, vector.msg3.len), client_finish.finish_message_len);
    try expectEqualSlices(u8, &vector.msg3, &client_finish.finish_message_bytes);
    try expectEqualSlices(u8, &vector.cpaceoquake_key, &client_finish.client_key);
    try expectEqualSlices(u8, &vector.oquake_th, &client_finish.transcript_hash);

    var server_entropy: Entropy = .{ .bytes = &fallback_key };
    var server_finish: cpace_oquake.ResponderFinishState align(64) = undefined;
    try cpace_oquake.responderFinish(
        server_entropy.io(),
        &responder,
        &client_finish.finish_message_bytes,
        &server_finish,
    );
    defer cpace_oquake.wipe(&server_finish);
    try server_entropy.exhausted();
    try std.testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&responder), 0));
    try expectEqualSlices(u8, &vector.cpaceoquake_key, &server_finish.server_key);
    try expectEqualSlices(u8, &vector.oquake_th, &server_finish.transcript_hash);
}

test "standalone X-Wing OQUAKE+ output forms reproduce the OQUAKE bytes from Appendix E.5.1" {
    const vector = fixtures.cpace_plus;
    const plus = protocol.oquake_plus;
    const init_entropy = vector.keygen_seed ++ paddingBytes(vector.kemeleon_m) ++ vector.oquake_r;
    const response_entropy = vector.encaps_m ++ vector.kem_encaps_eseed;

    var material: verifiers.MaterialState = .{ .verifier = vector.v, .seed = vector.seed };
    defer verifiers.wipe(&material);
    inline for (.{ false, true }) |in_place| {
        // Section 8.2.2 binds the challenge to the standalone OQUAKE key and transcript.
        var pc_entropy: Entropy = .{ .bytes = &vector.kem_encaps_eseed };
        var challenge_storage: plus.ChallengeState align(64) = undefined;
        var challenge_value = try plus.challenge(
            pc_entropy.io(),
            &vector.oquake_key,
            &vector.oquake_th,
            &vector.pk,
            &vector.kem_blind,
            if (in_place) &challenge_storage else null,
        );
        const challenge = if (in_place) &challenge_storage else &challenge_value;
        defer plus.wipe(challenge);
        try pc_entropy.exhausted();

        // Use E.5.1's CPace transcript and intermediate key as the two OQUAKE contexts.
        var client_entropy: Entropy = .{ .bytes = &init_entropy };
        var client_storage: plus.InitiatorState align(64) = undefined;
        var client_value = try plus.init(
            client_entropy.io(),
            std.testing.allocator,
            &vector.prs,
            &vector.salt,
            &vector.client_identifier,
            &vector.server_identifier,
            &vector.cpace_th,
            &vector.cpace_isk,
            if (in_place) &client_storage else null,
        );
        const client = if (in_place) &client_storage else &client_value;
        defer plus.wipe(client);
        try client_entropy.exhausted();
        try expectEqualSlices(u8, &vector.seed, &client.seed);
        try expectEqualSlices(
            u8,
            vector.msg2[protocol.cpace_oquake.client_start_len..],
            plus.initiationMessage(client),
        );

        var cached_entropy: Entropy = .{ .bytes = &init_entropy };
        var cached_storage: plus.InitiatorState align(64) = undefined;
        var cached_value = try plus.initWithMaterial(
            cached_entropy.io(),
            &material,
            &vector.cpace_th,
            &vector.cpace_isk,
            if (in_place) &cached_storage else null,
        );
        const cached = if (in_place) &cached_storage else &cached_value;
        defer plus.wipe(cached);
        try cached_entropy.exhausted();
        try expectEqualSlices(u8, &vector.seed, &cached.seed);
        try expectEqualSlices(u8, plus.initiationMessage(client), plus.initiationMessage(cached));

        var server_entropy: Entropy = .{ .bytes = &response_entropy };
        var server_storage: plus.RespondState align(64) = undefined;
        var server_value = try plus.respond(
            server_entropy.io(),
            &vector.v,
            &vector.cpace_th,
            &vector.cpace_isk,
            plus.initiationMessage(client),
            &vector.pk,
            &vector.kem_blind,
            if (in_place) &server_storage else null,
        );
        const server = if (in_place) &server_storage else &server_value;
        defer plus.wipe(server);
        try server_entropy.exhausted();
        const message = plus.responseMessage(server);
        try std.testing.expectEqual(vector.msg3.len + plus.challenge_len, message.len);
        try expectEqualSlices(u8, &vector.msg3, message[0..vector.msg3.len]);
        try expectEqualSlices(u8, plus.challengeMessage(challenge), message[vector.msg3.len..]);

        var finish_entropy: Entropy = .{ .bytes = &fallback_key };
        var finish_storage: plus.FinishState align(64) = undefined;
        var finish_value = try plus.finish(
            finish_entropy.io(),
            client,
            message,
            if (in_place) &finish_storage else null,
        );
        const finish = if (in_place) &finish_storage else &finish_value;
        defer plus.wipe(finish);
        try finish_entropy.exhausted();
        try std.testing.expect(std.mem.allEqual(u8, std.mem.asBytes(client), 0));
        const response = plus.responseMessage(finish);
        try expectEqualSlices(u8, &challenge.opaque_storage.server_confirm, response);

        var verify_storage: plus.VerifyState align(64) = undefined;
        var verify_value = try plus.verify(
            server,
            response,
            if (in_place) &verify_storage else null,
        );
        const verified = if (in_place) &verify_storage else &verify_value;
        defer plus.wipe(verified);
        try std.testing.expect(std.mem.allEqual(u8, std.mem.asBytes(server), 0));
        try std.testing.expect(std.crypto.timing_safe.eql(
            [plus.key_len]u8,
            finish.confirmation.client_key,
            verified.confirmation.server_key,
        ));
        try expectEqualSlices(
            u8,
            &finish.confirmation.transcript_hash,
            &verified.confirmation.transcript_hash,
        );
    }
}

test "draft04 Appendix E.5.1 GenVerifier writes the published record" {
    const vector = fixtures.cpace_plus;
    var entropy: Entropy = .{ .bytes = &vector.kem_blind };
    var verifier: verifiers.State align(64) = undefined;
    try verifiers.initVerifier(
        entropy.io(),
        std.testing.allocator,
        &vector.prs,
        &vector.salt,
        &vector.client_identifier,
        &vector.server_identifier,
        verifiers.scrypt_params,
        &verifier,
    );
    defer verifiers.wipe(&verifier);
    try entropy.exhausted();
    try expectEqualSlices(u8, &vector.v, &verifier.verifier);
    try expectEqualSlices(u8, &vector.pk, &verifier.public_key);
    try expectEqualSlices(u8, &vector.kem_blind, &verifier.kem_blind);
}

test "draft04 GenVerifier failure preserves caller storage and skips blinding" {
    const vector = fixtures.cpace_plus;
    var entropy: Entropy = .{ .bytes = "" };
    var verifier: verifiers.State = undefined;
    defer verifiers.wipe(&verifier);
    @memset(std.mem.asBytes(&verifier), 0xa5);
    try std.testing.expectError(
        error.OutOfMemory,
        verifiers.initVerifier(
            entropy.io(),
            std.testing.failing_allocator,
            &vector.prs,
            &vector.salt,
            &vector.client_identifier,
            &vector.server_identifier,
            verifiers.scrypt_params,
            &verifier,
        ),
    );
    try entropy.exhausted();
    try std.testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&verifier), 0xa5));
}

test "draft04 Appendix E.5.1 production scrypt and registration material" {
    const vector = fixtures.cpace_plus;
    var material = try verifiers.initMaterial(
        std.testing.allocator,
        &vector.prs,
        &vector.salt,
        &vector.client_identifier,
        &vector.server_identifier,
        verifiers.scrypt_params,
        null,
    );
    defer verifiers.wipe(&material);
    try expectEqualSlices(u8, &vector.v, &material.verifier);
    try expectEqualSlices(u8, &vector.seed, &material.seed);

    const entropy_bytes = vector.salt ++ vector.kem_blind;
    var entropy: Entropy = .{ .bytes = &entropy_bytes };
    var record: protocol.RegistrationState align(64) = undefined;
    try verifiers.generateRegistration(
        entropy.io(),
        std.testing.allocator,
        &vector.prs,
        &vector.client_identifier,
        &vector.server_identifier,
        &record,
    );
    defer protocol.wipe(&record);
    try entropy.exhausted();
    try expectRegistration(vector, &record);
    try expectEqualSlices(u8, &vector.v, &record.verifier);
    try expectEqualSlices(u8, &vector.pk, &record.public_key);
    try expectEqualSlices(u8, &vector.kem_blind, &record.kem_blind);
    const XWing = std.crypto.kem.hybrid.MlKem768X25519;
    const recipient = XWing.PublicKey.fromBytes(&record.public_key);
    var encapsulated = try recipient.encapsDeterministic(&vector.kem_encaps_eseed);
    defer std.crypto.secureZero(u8, &encapsulated.shared_secret);
    try expectEqualSlices(u8, &vector.pc_k, &encapsulated.shared_secret);
}

fn registration(comptime vector: type) !protocol.RegistrationState {
    const entropy_bytes = vector.salt ++ vector.kem_blind;
    var entropy: Entropy = .{ .bytes = &entropy_bytes };
    var record = try verifiers.generateRegistration(
        entropy.io(),
        std.testing.allocator,
        &vector.prs,
        &vector.client_identifier,
        &vector.server_identifier,
        null,
    );
    errdefer protocol.wipe(&record);
    try entropy.exhausted();
    try expectRegistration(vector, &record);
    return record;
}

fn expectRegistration(comptime vector: type, record: *const protocol.RegistrationState) !void {
    var encoded: [vector.reg_msg.len]u8 = undefined;
    defer std.crypto.secureZero(u8, &encoded);
    const message = try verifiers.encodeRegistration(
        record,
        &encoded,
        &vector.client_identifier,
        &vector.server_identifier,
    );
    try expectEqualSlices(u8, &vector.reg_msg, message);
    var decoded = try verifiers.decodeRegistration(&vector.reg_msg);
    defer verifiers.wipe(&decoded.material);
    try expectEqualSlices(u8, &record.verifier, &decoded.material.verifier);
    try expectEqualSlices(u8, &record.public_key, &decoded.material.public_key);
    try expectEqualSlices(u8, &record.kem_blind, &decoded.material.kem_blind);
    try expectEqualSlices(u8, &vector.client_identifier, decoded.client_identifier);
    try expectEqualSlices(u8, &vector.server_identifier, decoded.server_identifier);
}

test "draft04 generateRegistration preserves caller storage on verifier failure" {
    const vector = fixtures.cpace_plus;
    // Registration samples the salt before deriving the verifier.
    var entropy: Entropy = .{ .bytes = &vector.salt };
    var record: protocol.RegistrationState = undefined;
    defer protocol.wipe(&record);
    @memset(std.mem.asBytes(&record), 0xa5);
    try std.testing.expectError(
        error.OutOfMemory,
        verifiers.generateRegistration(
            entropy.io(),
            std.testing.failing_allocator,
            &vector.prs,
            &vector.client_identifier,
            &vector.server_identifier,
            &record,
        ),
    );
    try entropy.exhausted();
    try std.testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&record), 0xa5));
}

test "draft04 Appendix E.5.1 published five-message authentication" {
    try authenticate(fixtures.cpace_plus, .success);
}

test "draft04 Appendix E.5.2 published incorrect confirmation" {
    try authenticate(fixtures.cpace_plus, .bad_confirmation);
}

test "draft04 Appendix E.5.3 published wrong password" {
    try authenticate(fixtures.wrong_password, .bad_password);
}

// A failed assertion must not print a finish state containing a session key.
fn expectFinishError(expected: anyerror, result: anytype) !void {
    var finish = result catch |err| return std.testing.expectEqual(expected, err);
    protocol.wipe(&finish);
    return error.TestExpectedError;
}

fn authenticate(
    comptime vector: type,
    comptime outcome: enum { success, bad_confirmation, bad_password },
) !void {
    try expectEqualSlices(
        u8,
        &fixtures.cpace_plus_domain,
        &protocol.domain_separation_tag,
    );
    var record = try registration(vector);
    defer protocol.wipe(&record);
    // E.5.1 uses caller storage. E.5.2 and E.5.3 use returned states.
    const use_storage = outcome == .success;
    var client_entropy: Entropy = .{ .bytes = &vector.cpace_ya };
    var client_storage: protocol.InitState align(64) = undefined;
    var client_value = try protocol.init(
        client_entropy.io(),
        std.testing.allocator,
        if (outcome == .bad_password) &vector.client_prs else &vector.prs,
        &record.salt,
        &vector.client_identifier,
        &vector.server_identifier,
        &vector.public_context,
        &vector.secret_context,
        if (use_storage) &client_storage else null,
    );
    const client = if (use_storage) &client_storage else &client_value;
    defer protocol.wipe(client);
    try client_entropy.exhausted();
    try std.testing.expectEqual(@as(u16, vector.msg1.len), client.init_message_len);
    try expectEqualSlices(u8, &vector.msg1, &client.init_message_bytes);

    const response_entropy = vector.cpace_yb ++ vector.keygen_seed ++
        paddingBytes(vector.kemeleon_m) ++ vector.oquake_r;
    var server_entropy: Entropy = .{ .bytes = &response_entropy };
    var server_storage: protocol.RespondState align(64) = undefined;
    var server_value = try protocol.respond(
        server_entropy.io(),
        &record.verifier,
        &client.init_message_bytes,
        &vector.public_context,
        &vector.secret_context,
        if (use_storage) &server_storage else null,
    );
    const server = if (use_storage) &server_storage else &server_value;
    defer protocol.wipe(server);
    try server_entropy.exhausted();
    try std.testing.expectEqual(@as(u16, vector.msg2.len), server.response_message_len);
    try expectEqualSlices(u8, &vector.msg2, &server.response_message_bytes);

    var continuation_entropy: Entropy = .{ .bytes = &vector.encaps_m };
    var client_continue = try protocol.initiatorContinue(
        continuation_entropy.io(),
        client,
        &server.response_message_bytes,
        null,
    );
    defer protocol.wipe(&client_continue);
    try std.testing.expect(std.mem.allEqual(u8, std.mem.asBytes(client), 0));
    try continuation_entropy.exhausted();
    try expectEqualSlices(u8, &vector.msg3, &client_continue.continuation_message_bytes);

    const fallback_bytes = if (outcome == .bad_password) vector.random_key else fallback_key;
    const confirmation_bytes = fallback_bytes ++ vector.kem_encaps_eseed;
    var confirmation_entropy: Entropy = .{ .bytes = &confirmation_bytes };
    var server_continue = try protocol.responderContinue(
        confirmation_entropy.io(),
        server,
        &client_continue.continuation_message_bytes,
        &record.public_key,
        &record.kem_blind,
        null,
    );
    defer protocol.wipe(&server_continue);
    try std.testing.expect(std.mem.allEqual(u8, std.mem.asBytes(server), 0));
    try confirmation_entropy.exhausted();
    try expectEqualSlices(u8, &vector.msg4, &server_continue.continuation_message_bytes);

    if (outcome == .bad_password) {
        try expectFinishError(
            error.AuthenticationError,
            protocol.initiatorFinish(
                &client_continue,
                &server_continue.continuation_message_bytes,
                null,
            ),
        );
        try expectFinishError(
            error.InvalidState,
            protocol.initiatorFinish(
                &client_continue,
                &server_continue.continuation_message_bytes,
                null,
            ),
        );
        return;
    }

    var client_finish = try protocol.initiatorFinish(
        &client_continue,
        &server_continue.continuation_message_bytes,
        null,
    );
    defer protocol.wipe(&client_finish);
    try std.testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&client_continue), 0));
    try std.testing.expectEqual(@as(u16, vector.msg5.len), client_finish.finish_message_len);
    try expectEqualSlices(u8, &vector.msg5, &client_finish.finish_message_bytes);
    try expectEqualSlices(u8, &vector.th, &client_finish.transcript_hash);
    var client_key: [protocol.oquake_plus.key_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &client_key);
    try protocol.takeKey(&client_finish, &client_key);
    try expectEqualSlices(u8, &vector.key, &client_key);

    if (outcome == .bad_confirmation) {
        try expectFinishError(
            error.AuthenticationError,
            protocol.responderFinish(
                &server_continue,
                &fixtures.bad_confirmation.msg5,
                null,
            ),
        );
        try expectFinishError(
            error.InvalidState,
            protocol.responderFinish(&server_continue, &vector.msg5, null),
        );
        return;
    }

    var server_finish = try protocol.responderFinish(
        &server_continue,
        &client_finish.finish_message_bytes,
        null,
    );
    defer protocol.wipe(&server_finish);
    try std.testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&server_continue), 0));
    try expectEqualSlices(u8, &vector.th, &server_finish.transcript_hash);
    var server_key: [protocol.oquake_plus.key_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &server_key);
    try protocol.takeKey(&server_finish, &server_key);
    try expectEqualSlices(u8, &vector.key, &server_key);
}

test "draft04 Appendix E.5.4 published neutral element rejection" {
    const vector = fixtures.cpace_plus;
    var entropy: Entropy = .{ .bytes = &vector.cpace_yb };
    var server: protocol.RespondState align(64) = undefined;
    const server_bytes = std.mem.asBytes(&server);
    // Include padding and use a valid representation for bool fields.
    @memset(server_bytes, 1);
    defer protocol.wipe(&server);
    try std.testing.expectError(
        error.InvalidMessage,
        protocol.respond(
            entropy.io(),
            &vector.v,
            &fixtures.neutral_element.msg1,
            &vector.public_context,
            &vector.secret_context,
            &server,
        ),
    );
    try std.testing.expect(std.mem.allEqual(u8, server_bytes, 1));
}
