//! Password confirmation and OQUAKE+ for the CPaceOQUAKE+ draft-04 X-Wing profile.
//!
//! Sections 8.1.2 and 8.2 map to ChallengeState, ConfirmationState, VerifiedState,
//! and the standalone InitiatorState/RespondState/FinishState/VerifyState wrappers.
//! Uses the X-Wing KEM from Section 9.5.1 and the message encoding in Appendix C.3.
//! Call wipe(&state) on every owned state. Verification derives the server key
//! only after client authentication. Callers own and must wipe extracted keys.
//! https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-8.1.2

const std = @import("std");
const errors = @import("error.zig");
const oquake = @import("oquake.zig");
const verifiers = @import("verifiers.zig");
const encoding = @import("encoding.zig");
const state_output = @import("output.zig");
const protocol_schema = @import("protocol_schema");

pub const wipe = @import("wipe.zig").wipe;

const XWing = std.crypto.kem.hybrid.MlKem768X25519;
const MlKem768 = std.crypto.kem.ml_kem.MLKem768;
const X25519 = std.crypto.dh.X25519;
const Hkdf = std.crypto.kdf.hkdf.HkdfSha256;
const sha3 = std.crypto.hash.sha3;
const domain_separation_tag = verifiers.domain_separation_tag;

pub const key_len = 32;

/// Authenticated session key. Erase the caller-owned bytes after use.
/// https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-9.1
pub const SessionKey = [key_len]u8;

pub const ciphertext_len = XWing.EncapsulatedSecret.ciphertext_length;
pub const confirm_len = 32;
pub const encrypted_len = ciphertext_len + verifiers.kem_blind_len;
pub const challenge_len = encrypted_len + confirm_len;
pub const response_len = oquake.max_response2_message_len + challenge_len;
pub const final_response_len = confirm_len;

/// Section 8.2.1 `OQUAKE+.Init` derives verifier material and initiates OQUAKE.
/// The state retains the seed and owns the message exposed by `initiationMessage`.
/// Pass `null` to return an owned `InitiatorState`, or `*InitiatorState` to write it.
/// The destination must be disjoint from the inputs and is untouched on error.
/// Wipe the state after use.
/// https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-8.2.1
///
/// ```text
/// def Init(PRS, salt, U, S, public_context, secret_context):
///   (v, seed) = GenVerifierMaterial(PRS, salt, U, S)
///   ctx, msg = OQUAKE.Init(v, public_context, secret_context)
///   return State(ctx, seed), msg
/// ```
pub fn init(
    io: std.Io,
    allocator: std.mem.Allocator,
    password_related_string: []const u8,
    salt: *const verifiers.RegistrationSalt,
    client_identifier: []const u8,
    server_identifier: []const u8,
    public_context: []const u8,
    secret_context: []const u8,
    target: anytype,
) errors.OquakePlusInit!state_output.Result(InitiatorState, @TypeOf(target)) {
    var material: verifiers.MaterialState = undefined;
    try verifiers.initMaterial(
        allocator,
        password_related_string,
        salt,
        client_identifier,
        server_identifier,
        verifiers.scrypt_params,
        &material,
    );
    defer wipe(&material);
    return initWithMaterial(io, &material, public_context, secret_context, target);
}

/// Section 8.2.1 initiation using the cached verifier and seed permitted by Section 8.1.1.1.
/// Pass `null` to return an owned `InitiatorState`, or `*InitiatorState` to write it.
/// The destination must be disjoint from the inputs and is untouched on error.
/// The caller retains the cached material. Wipe the output state after use.
/// https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-8.1.1.1
pub fn initWithMaterial(
    io: std.Io,
    material: *const verifiers.MaterialState,
    public_context: []const u8,
    secret_context: []const u8,
    target: anytype,
) errors.OquakeInit!state_output.Result(InitiatorState, @TypeOf(target)) {
    var result = state_output.localOrTarget(InitiatorState, target, .zeroed);
    defer state_output.wipeOwned(&result);

    try oquake.init(
        io,
        &material.verifier,
        public_context,
        secret_context,
        &result.oquake_state,
    );
    result.seed = material.seed;
    return state_output.finish(&result);
}

/// Section 8.2.2 `OQUAKE+.Respond` runs OQUAKE.Respond followed by PC.Challenge.
/// The state owns `oquake_resp || challenge`, exposed by `responseMessage`.
/// Pass `null` to return an owned `RespondState`, or `*RespondState` to write it.
/// The destination must be disjoint from the inputs and is untouched on error.
/// Wipe the state after use. The server key is available only after verification.
/// https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-8.2.2
///
/// ```text
/// def Respond(v, public_context, secret_context, init_msg, pk, kem_blind):
///   oquake_resp, SK, th = OQUAKE.Respond(v, public_context, secret_context, init_msg)
///   state, challenge = PC.Challenge(SK, th, pk, kem_blind)
///   resp_msg = (oquake_resp, challenge)
///   return state, resp_msg
/// ```
pub fn respond(
    io: std.Io,
    verifier: []const u8,
    public_context: []const u8,
    secret_context: []const u8,
    initiation_message: []const u8,
    public_key: *const [XWing.PublicKey.encoded_length]u8,
    kem_blind: *const [verifiers.kem_blind_len]u8,
    target: anytype,
) errors.OquakePlusRespond!state_output.Result(RespondState, @TypeOf(target)) {
    var result = state_output.localOrTarget(RespondState, target, .zeroed);
    defer state_output.wipeOwned(&result);

    var response: oquake.ResponseState = undefined;
    try oquake.respond(
        io,
        initiation_message,
        verifier,
        public_context,
        secret_context,
        &response,
    );
    defer wipe(&response);
    // Keep the lower response local because the challenge can still reject the registered key.
    try challenge(
        io,
        &response.shared_secret,
        &response.transcript_hash,
        public_key,
        kem_blind,
        &result.confirmation,
    );
    @memcpy(result.message[0..oquake.max_response2_message_len], &response.response_message_bytes);
    @memcpy(
        result.message[oquake.max_response2_message_len..],
        &result.confirmation.opaque_storage.message,
    );
    result.is_live = true;
    return state_output.finish(&result);
}

/// Section 8.2.3 runs OQUAKE.Finish then PC.Respond.
/// Pass `null` to return an owned `FinishState`, or `*FinishState` to write it.
/// The destination must be disjoint from both inputs and is untouched on error.
/// Consumes and wipes the initiation state on every attempt. Wipe the output after use.
/// https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-8.2.3
///
/// ```text
/// def Finish(state, resp_msg):
///   (ctx, seed) = state
///   (oquake_resp, challenge) = resp_msg
///   SK, th = OQUAKE.Finish(ctx, oquake_resp)
///   return PC.Respond(SK, th, seed, challenge)
/// ```
pub fn finish(
    io: std.Io,
    initiation: *InitiatorState,
    response: []const u8,
    target: anytype,
) errors.OquakePlusFinish!state_output.Result(FinishState, @TypeOf(target)) {
    var result = state_output.localOrTarget(FinishState, target, .zeroed);
    defer state_output.wipeOwned(&result);

    defer wipe(initiation);
    if (initiation.oquake_state.initiation2_message_len != oquake.max_initiation2_message_len)
        return error.InvalidState;
    if (response.len != response_len) return error.InvalidMessage;
    var completion: oquake.FinishState = undefined;
    try oquake.finish(
        io,
        &initiation.oquake_state,
        response[0..oquake.max_response2_message_len],
        &completion,
    );
    defer wipe(&completion);
    try respondToChallenge(
        &completion.shared_secret,
        &completion.transcript_hash,
        &initiation.seed,
        response[oquake.max_response2_message_len..],
        &result.confirmation,
    );
    return state_output.finish(&result);
}

/// Section 8.2.4 authenticates the client's response before releasing the server key.
/// Pass `null` to return an owned `VerifyState`, or `*VerifyState` to write it.
/// The destination must be disjoint from both inputs and is untouched on error.
/// Consumes and wipes the response state on every attempt. Wipe the output after use.
/// https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-8.2.4
///
/// ```text
/// def Verify(state, response):
///   return PC.Verify(state, response)
/// ```
pub fn verify(
    response_state: *RespondState,
    response: []const u8,
    target: anytype,
) errors.VerifyConfirmation!state_output.Result(VerifyState, @TypeOf(target)) {
    var result = state_output.localOrTarget(VerifyState, target, .zeroed);
    defer state_output.wipeOwned(&result);

    defer wipe(response_state);
    if (!response_state.is_live) return error.InvalidState;
    try verifyConfirmation(&response_state.confirmation, response, &result.confirmation);
    return state_output.finish(&result);
}

/// Section 8.1.2 PC.Challenge.
/// k,c = Encaps(pk); enc_c = (c || kem_blind) XOR Expand(SK,DST||"OTP",Nct+32)
/// prk_pc = Extract(SK,DST||"PC"||th||enc_c||k)
/// client_confirm = Expand(prk_pc,DST||"client_confirm",Nkc)
/// server_confirm = Expand(prk_pc,DST||"server_confirm",Nkc)
/// server_key = Expand(prk_pc,DST||"key",Nkey), deferred until Verify
/// th_out = TH("PC",th,enc_c,client_confirm,server_confirm)
/// Pass `null` to return an owned `ChallengeState`, or `*ChallengeState` to write it.
/// The destination must be disjoint from the inputs and is untouched on error.
/// Wipe the state after use. `challengeMessage` borrows the encoded challenge.
/// https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-8.1.2
pub fn challenge(
    io: std.Io,
    shared_key: *const [key_len]u8,
    transcript_hash: *const [32]u8,
    public_key: *const [XWing.PublicKey.encoded_length]u8,
    kem_blind: *const [verifiers.kem_blind_len]u8,
    target: anytype,
) errors.Challenge!state_output.Result(ChallengeState, @TypeOf(target)) {
    var result = state_output.localOrTarget(ChallengeState, target, .zeroed);
    defer state_output.wipeOwned(&result);

    const recipient = XWing.PublicKey.fromBytes(public_key);
    var encapsulated = encapsulate_blk: {
        // Own the seed so it is erased even if the public key is rejected.
        var encaps_seed: [XWing.encaps_seed_length]u8 = undefined;
        defer std.crypto.secureZero(u8, &encaps_seed);
        try io.randomSecure(&encaps_seed);
        break :encapsulate_blk try recipient.encapsDeterministic(&encaps_seed);
    };
    defer std.crypto.secureZero(u8, std.mem.asBytes(&encapsulated));
    // Reuse the pad buffer for the message until the transcript hash succeeds.
    var message: [challenge_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &message);
    const encrypted = message[0..encrypted_len];
    const client_confirm = message[encrypted_len..];
    Hkdf.expand(encrypted, domain_separation_tag ++ "OTP", shared_key.*);
    for (encrypted[0..ciphertext_len], &encapsulated.ciphertext) |*byte, value| byte.* ^= value;
    for (encrypted[ciphertext_len..], kem_blind) |*byte, value| byte.* ^= value;

    var confirmation_key: [Hkdf.prk_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &confirmation_key);
    confirmationKey(
        &confirmation_key,
        shared_key,
        transcript_hash,
        encrypted,
        &encapsulated.shared_secret,
    );
    Hkdf.expand(client_confirm, domain_separation_tag ++ "client_confirm", confirmation_key);
    var server_confirm: [confirm_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &server_confirm);
    Hkdf.expand(&server_confirm, domain_separation_tag ++ "server_confirm", confirmation_key);
    var updated_hash = try encoding.transcriptHash("PC", &.{
        transcript_hash, encrypted, client_confirm, &server_confirm,
    });
    defer std.crypto.secureZero(u8, &updated_hash);
    result.opaque_storage = .{
        .confirmation_key = confirmation_key,
        .server_confirm = server_confirm,
        .transcript_hash = updated_hash,
        .message = message,
        .is_live = true,
    };
    return state_output.finish(&result);
}

/// Section 8.1.2 PC.Respond. Checks the server challenge before releasing the client key.
/// c,kem_blind = challenge.enc_c XOR Expand(SK,DST||"OTP",Nct+32)
/// sk,pk = DeriveKeyPair(DeriveKEMSeed(seed,kem_blind)); k = Decaps(c,sk)
/// prk_pc = Extract(SK,DST||"PC"||th||enc_c||k)
/// require challenge.client_confirm == Expand(prk_pc,DST||"client_confirm",Nkc)
/// server_confirm = Expand(prk_pc,DST||"server_confirm",Nkc)
/// client_key = Expand(prk_pc,DST||"key",Nkey)
/// return client_key,server_confirm,TH("PC",th,enc_c,client_confirm,server_confirm)
/// Pass `null` to return an owned `ConfirmationState`, or `*ConfirmationState` to write it.
/// The destination must be disjoint from the inputs and is untouched on error.
/// Wipe the confirmation state after use in either form.
pub fn respondToChallenge(
    shared_key: *const [key_len]u8,
    transcript_hash: *const [32]u8,
    seed: *const [verifiers.password_confirmation_seed_len]u8,
    challenge_message: []const u8,
    target: anytype,
) errors.RespondToChallenge!state_output.Result(ConfirmationState, @TypeOf(target)) {
    var result = state_output.localOrTarget(ConfirmationState, target, .zeroed);
    defer state_output.wipeOwned(&result);
    if (challenge_message.len != challenge_len) return error.InvalidMessage;
    var plaintext: [encrypted_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &plaintext);
    Hkdf.expand(&plaintext, domain_separation_tag ++ "OTP", shared_key.*);
    for (&plaintext, challenge_message[0..encrypted_len]) |*byte, encrypted| byte.* ^= encrypted;
    var kem_seed: [verifiers.password_confirmation_seed_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &kem_seed);
    verifiers.deriveKEMSeed(
        &kem_seed,
        seed,
        plaintext[ciphertext_len..encrypted_len],
    );
    var encapsulated_key: [XWing.EncapsulatedSecret.shared_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &encapsulated_key);
    decapsulateXWing(&kem_seed, plaintext[0..ciphertext_len], &encapsulated_key) catch
        return error.AuthenticationError;
    var confirmation_key: [Hkdf.prk_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &confirmation_key);
    confirmationKey(
        &confirmation_key,
        shared_key,
        transcript_hash,
        challenge_message[0..encrypted_len],
        &encapsulated_key,
    );
    var expected: [confirm_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &expected);
    Hkdf.expand(&expected, domain_separation_tag ++ "client_confirm", confirmation_key);
    if (!std.crypto.timing_safe.eql(
        [confirm_len]u8,
        expected,
        challenge_message[encrypted_len..][0..confirm_len].*,
    )) return error.AuthenticationError;
    var response: [confirm_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &response);
    Hkdf.expand(
        &response,
        domain_separation_tag ++ "server_confirm",
        confirmation_key,
    );
    const updated_hash = try encoding.transcriptHash("PC", &.{
        transcript_hash, challenge_message[0..encrypted_len], &expected, &response,
    });
    Hkdf.expand(&result.client_key, domain_separation_tag ++ "key", confirmation_key);
    result.response_message_bytes = response;
    result.response_message_len = confirm_len;
    result.transcript_hash = updated_hash;
    result.key_available = true;
    return state_output.finish(&result);
}

/// Section 8.1.2 PC.Verify. Consumes and wipes the challenge on every attempt.
/// Pass `null` to return an owned `VerifiedState`, or `*VerifiedState` to write it.
/// The destination must be disjoint from both inputs and is untouched on error.
/// Wipe the verified state after use in either form.
pub fn verifyConfirmation(
    challenge_state: *ChallengeState,
    response: []const u8,
    target: anytype,
) errors.VerifyConfirmation!state_output.Result(VerifiedState, @TypeOf(target)) {
    var result = state_output.localOrTarget(VerifiedState, target, .zeroed);
    defer state_output.wipeOwned(&result);
    defer wipe(challenge_state);
    const inner = &challenge_state.opaque_storage;
    if (!inner.is_live) return error.InvalidState;
    if (response.len != confirm_len) return error.InvalidMessage;
    if (!std.crypto.timing_safe.eql(
        [confirm_len]u8,
        inner.server_confirm,
        response[0..confirm_len].*,
    )) return error.AuthenticationError;
    Hkdf.expand(&result.server_key, domain_separation_tag ++ "key", inner.confirmation_key);
    result.transcript_hash = inner.transcript_hash;
    result.key_available = true;
    return state_output.finish(&result);
}

/// Retains OQUAKE state and the password-confirmation seed until finish.
pub const InitiatorState = protocol_schema.OquakePlusInitiator;

/// Owns the password-confirmation challenge until verify.
pub const RespondState = protocol_schema.OquakePlusRespond;

/// Owns the client key and confirmation response from a successful finish.
pub const FinishState = protocol_schema.OquakePlusFinish;

/// Owns the authenticated server key from a successful verify.
pub const VerifyState = protocol_schema.OquakePlusVerify;

/// Section 8.1.2 PC.Challenge. Treat the retained key-derivation PRK and state as opaque.
pub const ChallengeState = protocol_schema.ChallengeState;

/// Section 8.1.2 PC.Respond successful output. takeKey transfers the client key once.
pub const ConfirmationState = protocol_schema.ClientConfirmation;

/// Section 8.1.2 PC.Verify successful output. takeKey transfers the authenticated key once.
pub const VerifiedState = protocol_schema.ServerVerified;

/// Borrows the Section 8.2.1 initiation message until the state is consumed or wiped.
pub fn initiationMessage(state: *const InitiatorState) []const u8 {
    const inner = &state.oquake_state;
    if (inner.initiation2_message_len != oquake.max_initiation2_message_len) return &.{};
    return &inner.initiation2_message_bytes;
}

/// Borrows an encoded Section 8.2.2 or 8.2.3 response until the state is consumed or wiped.
pub fn responseMessage(state: anytype) []const u8 {
    const pointer = @typeInfo(@TypeOf(state));
    if (pointer != .pointer or pointer.pointer.size != .one)
        @compileError("expected an OQUAKE+ response or finish state pointer");
    switch (pointer.pointer.child) {
        RespondState => {
            const response: *const RespondState = state;
            return if (response.is_live) &response.message else &.{};
        },
        FinishState => {
            const finish_state: *const FinishState = state;
            const confirmation = &finish_state.confirmation;
            if (confirmation.response_message_len != final_response_len) return &.{};
            return &confirmation.response_message_bytes;
        },
        else => @compileError("expected an OQUAKE+ response or finish state pointer"),
    }
}

/// Borrows the Section 8.1.2 PC.Challenge message until the state is consumed or wiped.
pub fn challengeMessage(state: *const ChallengeState) []const u8 {
    const inner = &state.opaque_storage;
    return if (inner.is_live) &inner.message else &.{};
}

/// Transfers the key from a successful completion state and clears its source.
/// Pass `null` to return the session key, or `*SessionKey` to write into caller storage.
/// An explicit destination must be disjoint from the state and is untouched on error.
/// Returns `error.InvalidState` if no key is available. Wipe the extracted key after use.
pub fn takeKey(
    state: anytype,
    target: anytype,
) errors.InvalidState!state_output.Result(SessionKey, @TypeOf(target)) {
    var result = state_output.localOrTarget(SessionKey, target, .uninitialized);
    defer state_output.wipeOwned(&result);

    const pointer = @typeInfo(@TypeOf(state));
    const invalid_state = "expected a mutable OQUAKE+ completion state pointer";
    if (pointer != .pointer or pointer.pointer.size != .one or
        pointer.pointer.attrs.@"const" or pointer.pointer.attrs.@"volatile")
        @compileError(invalid_state);
    const State = pointer.pointer.child;
    const completion: *State = state;
    const confirmation = switch (State) {
        FinishState, VerifyState => &completion.confirmation,
        ConfirmationState, VerifiedState => completion,
        else => @compileError(invalid_state),
    };
    if (!confirmation.key_available) return error.InvalidState;
    const key = if (@typeInfo(@TypeOf(confirmation)).pointer.child == ConfirmationState)
        &confirmation.client_key
    else
        &confirmation.server_key;
    @memcpy(result[0..], key);
    std.crypto.secureZero(u8, key);
    confirmation.key_available = false;
    return state_output.finish(&result);
}

// CPace-21 Appendix B.1.10 lists the five low-order u-coordinates of the curve
// and twist, plus p and p+1, aliases of 0 and 1. RFC 7748 masks the high bit.
const low_order_x25519 = points_blk: {
    const encodings = [_][]const u8{
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    };
    var points: [encodings.len][X25519.public_length]u8 = undefined;
    for (&points, encodings) |*point, encoded| {
        _ = std.fmt.hexToBytes(point, encoded) catch unreachable;
    }
    break :points_blk points;
};

/// X-Wing-11 §5.5 requires the zero product for low-order inputs. Zig 0.17's
/// X25519 returns early instead. Select the base point before multiplication
/// and mask the result so every input takes the ordinary multiplication path.
/// https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem-11#section-5.5
/// https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-cpace-21#appendix-B.1.10
fn xwingScalarProduct(
    scalar: *const [X25519.secret_length]u8,
    point: *const [X25519.public_length]u8,
) errors.IdentityElement![X25519.shared_length]u8 {
    var coordinate = point.*;
    defer std.crypto.secureZero(u8, &coordinate);
    const keep = xwingSelectCoordinate(&coordinate);
    var product = try X25519.scalarmult(scalar.*, coordinate);
    defer std.crypto.secureZero(u8, &product);
    xwingMaskProduct(&product, keep);
    return product;
}

// Split the adapter at the stdlib call so its selection and mask can also be
// checked in isolation from X25519's invariant error and safety checks.
fn xwingSelectCoordinate(coordinate: *[X25519.public_length]u8) u8 {
    coordinate[31] &= 0x7f;
    var low_order: u8 = 0;
    for (low_order_x25519) |candidate| {
        low_order |= @intFromBool(std.crypto.timing_safe.eql(
            [X25519.public_length]u8,
            coordinate.*,
            candidate,
        ));
    }
    // Hide the mask's two-value range to prevent the compiler from introducing
    // a branch when selecting the point or clearing the result.
    var mask: [1]u8 = .{low_order -% 1};
    defer std.crypto.secureZero(u8, &mask);
    const keep = @as(*volatile u8, &mask[0]).*;
    for (coordinate) |*byte| byte.* &= keep;
    coordinate[0] |= 9 & ~keep;
    return keep;
}

fn xwingMaskProduct(product: *[X25519.shared_length]u8, keep: u8) void {
    for (product) |*byte| byte.* &= keep;
}

/// X-Wing-11 Sections 5.2, 5.3 and 5.5:
/// expanded = SHAKE256(seed, 96 bytes)
/// (pk_M, sk_M) = ML-KEM-768.KeyGen_internal(expanded[0:32], expanded[32:64])
/// sk_X = expanded[64:96]; pk_X = X25519(sk_X, base)
/// ss_M = ML-KEM-768.Decapsulate(ct_M, sk_M); ss_X = X25519(sk_X, ct_X)
/// return SHA3-256(ss_M || ss_X || ct_X || pk_X || XWingLabel)
///
/// Combine the X25519 product with the original ciphertext bytes and the
/// ML-KEM result, including ML-KEM's implicit rejection value.
/// https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem-11#section-5.5
/// https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-10
fn decapsulateXWing(
    kem_seed: *const [verifiers.password_confirmation_seed_len]u8,
    ciphertext: *const [ciphertext_len]u8,
    output: *[XWing.EncapsulatedSecret.shared_length]u8,
) errors.IdentityElement!void {
    var expanded: [MlKem768.seed_length + X25519.secret_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &expanded);
    var shake = sha3.Shake256.init(.{});
    defer std.crypto.secureZero(u8, std.mem.asBytes(&shake));
    shake.update(kem_seed);
    shake.squeeze(&expanded);

    const mlkem_seed = expanded[0..MlKem768.seed_length];
    var mlkem_key_pair = try MlKem768.KeyPair.generateDeterministic(mlkem_seed.*);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&mlkem_key_pair));
    const x25519_scalar = expanded[MlKem768.seed_length..];
    var x25519_public = X25519.recoverPublicKey(x25519_scalar.*);
    defer std.crypto.secureZero(u8, &x25519_public);

    const mlkem_ciphertext = ciphertext[0..MlKem768.ciphertext_length];
    var mlkem_shared = try mlkem_key_pair.secret_key.decaps(mlkem_ciphertext);
    defer std.crypto.secureZero(u8, &mlkem_shared);
    const x25519_ciphertext = ciphertext[MlKem768.ciphertext_length..];
    var x25519_shared = try xwingScalarProduct(x25519_scalar, x25519_ciphertext);
    defer std.crypto.secureZero(u8, &x25519_shared);

    var combiner = sha3.Sha3_256.init(.{});
    defer std.crypto.secureZero(u8, std.mem.asBytes(&combiner));
    combiner.update(&mlkem_shared);
    combiner.update(&x25519_shared);
    combiner.update(x25519_ciphertext);
    combiner.update(&x25519_public);
    combiner.update("\\.//^\\");
    combiner.final(output);
}

fn confirmationKey(
    output: *[Hkdf.prk_length]u8,
    shared_key: *const [key_len]u8,
    transcript_hash: *const [32]u8,
    encrypted_ciphertext: []const u8,
    encapsulated_key: *const [XWing.EncapsulatedSecret.shared_length]u8,
) void {
    var extractor = Hkdf.extractInit(shared_key);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&extractor));
    extractor.update(&domain_separation_tag);
    extractor.update("PC");
    extractor.update(transcript_hash);
    extractor.update(encrypted_ciphertext);
    extractor.update(encapsulated_key);
    extractor.final(output);
}

comptime {
    if (@import("builtin").is_test) _ = @import("test_suites").oquake_plus.Suite(testDecl);
}

fn testDecl(comptime Owner: type, comptime name: []const u8) @TypeOf(@field(Owner, name)) {
    return @field(Owner, name);
}
