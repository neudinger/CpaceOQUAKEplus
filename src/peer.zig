//! Packet API for the CPaceOQUAKE+ draft-04 §9.5.1 profile.
//! Both peers use the same optional session identifier and secret context.
//! Both default to empty. Messages 1–5 use size-prefixed FlatBuffers
//! carrying Appendix C.5 payloads. Send the Appendix C.6 registration packet over
//! a secure channel and wipe its bytes after use.
//! Keep each call's input, output, and native states disjoint. Wipe retained states after use.
//! https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-8.3
//! https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#appendix-C.5
//! https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#appendix-C.6
//! https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#appendix-D

const std = @import("std");
const cpace_oquake_plus = @import("cpace_oquake_plus.zig");
const encoding = @import("encoding.zig");
const handshake_frame = @import("handshake_frame.zig");
const protocol_schema = @import("protocol_schema");
const verifiers = @import("verifiers.zig");
const wipe = @import("wipe.zig").wipe;

/// Borrows the user and server identifiers for registration and login initiation.
pub const Initiator = struct {
    user_id: []const u8,
    server_id: []const u8,

    pub const Action = union(enum) {
        register: struct {
            io: std.Io,
            allocator: std.mem.Allocator,
            password: []const u8,
            salt_out: *verifiers.RegistrationSalt,
        },
        init: struct {
            io: std.Io,
            allocator: std.mem.Allocator,
            password: []const u8,
            salt: *const verifiers.RegistrationSalt,
            /// Public identifier shared with the responder for this login, borrowed for this step.
            session_identifier: []const u8 = "",
            /// Confidential bytes both peers already hold, such as a prior session key.
            /// Each peer supplies the same bytes locally. Keep them out of login-start
            /// and handshake packets. Borrowed for this step.
            secret_context: []const u8 = "",
            state: *protocol_schema.InitState,
        },
        advance: struct {
            io: std.Io,
            packet: []const u8,
            pending: *protocol_schema.InitState,
            state: *protocol_schema.InitiatorContinueState,
        },
        finish: struct {
            packet: []const u8,
            pending: *protocol_schema.InitiatorContinueState,
            state: *protocol_schema.InitiatorFinishState,
        },
    };

    /// Encodes a packet in `output` and returns a slice borrowing it.
    /// `.register` emits the registration packet and writes its salt to `salt_out`.
    /// `.init` sends msg1, `.advance` processes msg2 and sends msg3, and `.finish`
    /// processes msg4 and sends msg5. Pass the previous handshake state in `pending`.
    pub fn step(
        self: *const Initiator,
        output: handshake_frame.PacketOutput,
        action: Action,
    ) ![]const u8 {
        switch (action) {
            .register => |args| {
                var material = std.mem.zeroes(verifiers.RegistrationMaterial);
                try verifiers.generateRegistration(
                    args.io,
                    args.allocator,
                    args.password,
                    self.user_id,
                    self.server_id,
                    &material,
                );
                defer wipe(&material);
                const packet = try verifiers.encodeRegistration(
                    &material,
                    output,
                    self.user_id,
                    self.server_id,
                );
                args.salt_out.* = material.salt;
                return packet;
            },
            .init => |args| {
                errdefer wipe(args.state);
                var storage: encoding.PublicContextStorage = @splat(0);
                const public_context = try encoding.encodePublicContext(
                    &storage,
                    args.session_identifier,
                    self.user_id,
                    self.server_id,
                );
                try cpace_oquake_plus.init(
                    args.io,
                    args.allocator,
                    args.password,
                    args.salt,
                    self.user_id,
                    self.server_id,
                    public_context,
                    args.secret_context,
                    args.state,
                );
                return handshake_frame.encode(output, .client_init, &args.state.init_message_bytes);
            },
            .advance => |args| {
                errdefer wipe(args.state);
                errdefer wipe(args.pending);
                const payload = try handshake_frame.decode(args.packet, .server_respond);
                try cpace_oquake_plus.initiatorContinue(args.io, args.pending, payload, args.state);
                return handshake_frame.encode(
                    output,
                    .client_continue,
                    &args.state.continuation_message_bytes,
                );
            },
            .finish => |args| {
                errdefer wipe(args.state);
                errdefer wipe(args.pending);
                const payload = try handshake_frame.decode(args.packet, .server_continue);
                try cpace_oquake_plus.initiatorFinish(args.pending, payload, args.state);
                return handshake_frame.encode(
                    output,
                    .client_finish,
                    &args.state.finish_message_bytes,
                );
            },
        }
    }
};

/// Uses a caller-selected byte limit for incoming registration records.
pub const Responder = struct {
    /// Local Appendix C.6 registration capacity for identities that fit the context encoder.
    max_registration_len: usize = verifiers.min_encoded_len + 2 * encoding.max_identity_len,

    pub const Action = union(enum) {
        register: struct {
            record: *verifiers.RegistrationMaterial,
            context_storage: []u8,
        },
        respond: struct {
            io: std.Io,
            output: handshake_frame.PacketOutput,
            record: *const verifiers.RegistrationMaterial,
            context: []const u8,
            /// Confidential bytes matching the initiator's `.init.secret_context`.
            /// Supply them locally for this step. The caller owns the bytes.
            secret_context: []const u8 = "",
            state: *protocol_schema.RespondState,
        },
        advance: struct {
            io: std.Io,
            output: handshake_frame.PacketOutput,
            record: *const verifiers.RegistrationMaterial,
            pending: *protocol_schema.RespondState,
            state: *protocol_schema.ResponderContinueState,
        },
        finish: struct {
            pending: *protocol_schema.ResponderContinueState,
            state: *protocol_schema.ResponderFinishState,
        },
    };

    /// Processes a complete packet using caller-owned registration and handshake states.
    /// `.register` fills `record` and returns the context backed by `context_storage`.
    /// `.respond` and `.advance` process msg1 and msg3 and return replies borrowing
    /// `output`. `.finish` verifies msg5 and returns an empty slice on success.
    /// Retrieve the authenticated key from `state` via `takeKey` after `.finish` succeeds.
    pub fn step(
        self: *const Responder,
        packet: []const u8,
        action: Action,
    ) ![]const u8 {
        switch (action) {
            .register => |args| {
                if (packet.len > self.max_registration_len) return error.InvalidMessage;
                var record = try verifiers.decodeRegistration(packet);
                defer wipe(&record.material);
                const user = record.client_identifier;
                const host = record.server_identifier;
                const context = try encoding.encodePublicContext(
                    args.context_storage,
                    "",
                    user,
                    host,
                );
                args.record.* = record.material;
                return context;
            },
            .respond => |args| {
                errdefer wipe(args.state);
                const payload = try handshake_frame.decode(packet, .client_init);
                try cpace_oquake_plus.respond(
                    args.io,
                    &args.record.verifier,
                    payload,
                    args.context,
                    args.secret_context,
                    args.state,
                );
                return handshake_frame.encode(
                    args.output,
                    .server_respond,
                    &args.state.response_message_bytes,
                );
            },
            .advance => |args| {
                errdefer wipe(args.state);
                errdefer wipe(args.pending);
                const msg3 = try handshake_frame.decode(packet, .client_continue);
                const blind = &args.record.kem_blind;
                try cpace_oquake_plus.responderContinue(
                    args.io,
                    args.pending,
                    msg3,
                    &args.record.public_key,
                    blind,
                    args.state,
                );
                return handshake_frame.encode(
                    args.output,
                    .server_continue,
                    &args.state.continuation_message_bytes,
                );
            },
            .finish => |args| {
                errdefer wipe(args.state);
                errdefer wipe(args.pending);
                const payload = try handshake_frame.decode(packet, .client_finish);
                try cpace_oquake_plus.responderFinish(args.pending, payload, args.state);
                return &.{};
            },
        }
    }
};
