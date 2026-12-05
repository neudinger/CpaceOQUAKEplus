import {
  CPACE_PACKET_ALIGNMENT, CPACE_PACKET_CAPACITY,
  byteLength, bytes, copyIdentity, empty, fail, fixedByteView, identityLimit,
  instantiateWasm, pageSize, requireWasm, retireWasm, runWasm, secretContextLimit,
} from "./wasm-runtime.mjs";

// Wrap a backend synchronously, or instantiate a Wasm source asynchronously with options.
export function createResponder(sourceOrBackend, options) {
  return arguments.length === 1
    ? wrapBackend(sourceOrBackend)
    : instantiateResponder(sourceOrBackend, options);
}

// The backend owns registration and login state. Register and finish return
// true on success. Start, respond and advance return the reply bytes.
function wrapBackend(backend) {
  return {
    register(record) {
      return backend.register(bytes(record, "record"));
    },
    auth(stage, packet) {
      const input = bytes(packet, "packet");
      switch (stage) {
        case "start": return backend.start(input);
        case "msg1": return backend.respond(input);
        case "msg3": return backend.advance(input);
        case "msg5": return backend.finish(input);
        default: throw new TypeError("Unknown responder authentication stage");
      }
    },
  };
}

async function instantiateResponder(source, {
  userId, serverId, secretContext = empty, instantiate = WebAssembly.instantiate,
}) {
  const user = copyIdentity(userId, "userId");
  const server = copyIdentity(serverId, "serverId");
  const contextSource = bytes(secretContext, "secretContext");
  const contextLength = byteLength.call(contextSource);
  if (contextLength > secretContextLimit) fail(1, "secretContext exceeds the context limit");
  const context = fixedByteView(contextSource, contextLength).slice();

  let peer;

  function eraseInputs() {
    user.fill(0);
    server.fill(0);
    context.fill(0);
  }

  try {
    peer = await instantiateWasm(source, instantiate, "responder");
    const { wasm } = peer;
    const stateSize = wasm.cpace_server_size();
    if (!Number.isInteger(stateSize) || stateSize <= 0) throw new Error("Invalid Wasm responder state size");
    const stateAlignment = wasm.cpace_server_alignment();
    if (!Number.isInteger(stateAlignment) || stateAlignment <= 0 || pageSize % stateAlignment !== 0) {
      throw new Error("Invalid Wasm responder state alignment");
    }

    // Keep the opaque state and aligned packet buffers in disjoint host-owned space.
    const state = wasm.memory.buffer.byteLength;
    const alignment = CPACE_PACKET_ALIGNMENT;
    const packet = Math.ceil((state + stateSize) / alignment) * alignment;
    const output = packet + Math.ceil(CPACE_PACKET_CAPACITY / alignment) * alignment;
    const userAddress = output + CPACE_PACKET_CAPACITY;
    const serverAddress = userAddress + identityLimit;
    const contextAddress = serverAddress + identityLimit;
    wasm.memory.grow(Math.ceil((contextAddress + secretContextLimit - state) / pageSize));
    const end = wasm.memory.buffer.byteLength;

    function write(active, address, value) {
      new Uint8Array(active.memory.buffer, address, value.length).set(value);
    }

    function reply(active, length) {
      if (length === 0) return null;
      if (!Number.isInteger(length) || length < 0 || length > CPACE_PACKET_CAPACITY) {
        throw new Error("Invalid packet length returned by Wasm");
      }
      return new Uint8Array(active.memory.buffer, output, length).slice();
    }

    function exchange(input, call) {
      const active = requireWasm(peer);
      const length = byteLength.call(input);
      // Let the responder reject oversized packets through its empty-packet path.
      const staged = length > CPACE_PACKET_CAPACITY ? empty : fixedByteView(input, length);
      const result = runWasm(peer, eraseInputs, () => {
        write(active, packet, staged);
        const value = call(active, staged.length);
        active.cpace_wipe(packet, end - packet);
        return value;
      });
      if (peer.entropyFailed) fail(4, "Secure entropy unavailable");
      if (result === null) fail(1, "Responder operation failed");
      return result;
    }

    return {
      ...wrapBackend({
        register: (record) => exchange(record, (active, length) => {
          write(active, userAddress, user);
          write(active, serverAddress, server);
          return active.cpace_server_register(state, packet, length,
            userAddress, user.length, serverAddress, server.length) === 1;
        }),
        start(requestedUser) {
          requireWasm(peer);
          const length = byteLength.call(requestedUser);
          if (length !== user.length || !fixedByteView(requestedUser, length).every((byte, index) => byte === user[index])) {
            fail(1, "Unknown user identity");
          }
          return exchange(empty, active => reply(active, active.cpace_server_start(state, output)));
        },
        respond: (msg1) => exchange(msg1, (active, length) => {
          write(active, contextAddress, context);
          return reply(active, active.cpace_server_respond(state, packet, length,
            contextAddress, context.length, output));
        }),
        advance: (msg3) => exchange(msg3, (active, length) =>
          reply(active, active.cpace_server_advance(state, packet, length, output))),
        finish: (msg5) => exchange(msg5, (active, length) =>
          active.cpace_server_finish(state, packet, length) === 1),
      }),
      close() {
        if (!peer.wasm) return;
        const active = requireWasm(peer);
        runWasm(peer, eraseInputs, () => active.cpace_wipe(state, end - state));
        peer.wasm = undefined;
        peer.closed = true;
        eraseInputs();
      },
    };
  } catch (error) {
    retireWasm(peer);
    eraseInputs();
    throw error;
  }
}
