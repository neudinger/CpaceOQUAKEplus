import {
  CPACE_PACKET_ALIGNMENT, CPACE_PACKET_CAPACITY, CPACE_WORKSPACE_SIZE, CPACE_WORKSPACE_ALIGNMENT,
  CPACE_REGISTRATION_SALT_SIZE, CPACE_SESSION_KEY_SIZE,
  CPACE_INIT_STATE_SIZE, CPACE_CONTINUE_STATE_SIZE, CPACE_FINISH_STATE_SIZE,
  byteLength, bytes, copyIdentity, empty, fail, identityLimit, instantiateWasm, pageSize,
  requireWasm, runWasm, secretContextLimit,
} from "./wasm-runtime.mjs";

const inputCapacity = 2 * identityLimit + 65535 + CPACE_PACKET_CAPACITY + secretContextLimit;
const wordSize = Uint32Array.BYTES_PER_ELEMENT; // wasm32 pointer and length fields
const spanSize = 2 * wordSize;
const stateAlignment = Uint16Array.BYTES_PER_ELEMENT; // C opaque state storage

export async function createInitiator(source, {
  userId, serverId, transport, instantiate = WebAssembly.instantiate,
}) {
  const user = copyIdentity(userId, "userId");
  const server = copyIdentity(serverId, "serverId");
  const peer = await instantiateWasm(source, instantiate, "initiator");
  let phase = "idle";
  let pending = false;

  // The host owns new pages above the module's static memory and stack.
  const memory = peer.wasm.memory;
  const start = memory.buffer.byteLength;
  let next = start;
  function reserve(size, alignment = 1) {
    const address = Math.ceil(next / alignment) * alignment;
    next = address + Math.ceil(size / alignment) * alignment;
    return address;
  }

  const workspace = reserve(CPACE_WORKSPACE_SIZE, CPACE_WORKSPACE_ALIGNMENT);
  const initState = reserve(CPACE_INIT_STATE_SIZE, stateAlignment);
  const continuation = reserve(CPACE_CONTINUE_STATE_SIZE, stateAlignment);
  const finishState = reserve(CPACE_FINISH_STATE_SIZE, stateAlignment);
  const packet = reserve(Math.max(CPACE_PACKET_CAPACITY, CPACE_SESSION_KEY_SIZE), CPACE_PACKET_ALIGNMENT);
  const salt = reserve(CPACE_REGISTRATION_SALT_SIZE);
  const result = reserve(spanSize, wordSize);
  const inputs = reserve(3 * spanSize + wordSize, wordSize);
  const password = inputs + 2 * spanSize;
  const workspaceField = password + spanSize;
  const message = reserve(spanSize, wordSize);
  const context = reserve(spanSize, wordSize);
  const inputBytes = reserve(inputCapacity);
  memory.grow(Math.ceil((next - start) / pageSize));
  const end = memory.buffer.byteLength;

  function eraseInputs() {
    user.fill(0);
    server.fill(0);
  }

  function wipeStates(active) {
    active.cpace_wipe(initState, packet - initState);
  }

  function transition(expected, next, call) {
    const active = requireWasm(peer);
    if (phase !== expected) fail(2, "Invalid initiator state");
    const output = runWasm(peer, eraseInputs, () => {
      const value = call(active);
      if (value === null) wipeStates(active);
      // Reacquire the view after an import that may have grown memory.
      new Uint8Array(active.memory.buffer, packet, end - packet).fill(0);
      return value;
    });
    if (output === null) {
      phase = "idle";
      if (peer.entropyFailed) fail(4, "Secure entropy unavailable");
      fail(1, "Initiator operation failed");
    }
    phase = next;
    return output;
  }

  function exchange(expected, next, spans, call) {
    const lengths = spans.map(([, part]) => byteLength.call(part));
    if (lengths.reduce((sum, length) => sum + length, 0) > inputCapacity) {
      throw new RangeError("Initiator input exceeds Wasm capacity");
    }
    return transition(expected, next, (active) => {
      const data = new DataView(active.memory.buffer);
      data.setUint32(workspaceField, workspace, true);
      let address = inputBytes;
      for (let i = 0; i < spans.length; i++) {
        const [descriptor, part] = spans[i];
        new Uint8Array(active.memory.buffer, address, lengths[i]).set(part);
        data.setUint32(descriptor, lengths[i] ? address : 0, true);
        data.setUint32(descriptor + wordSize, lengths[i], true);
        address += lengths[i];
      }
      // The wasm32 C ABI writes a returned cpace_view through its first argument.
      call(active);
      const view = new DataView(active.memory.buffer, result, spanSize);
      const ptr = view.getUint32(0, true);
      const len = view.getUint32(wordSize, true);
      if (ptr === 0 && len === 0) return null;
      if (ptr < packet || len === 0 || ptr + len > packet + CPACE_PACKET_CAPACITY) {
        throw new Error("Invalid packet view returned by Wasm");
      }
      return new Uint8Array(active.memory.buffer, ptr, len).slice();
    });
  }

  function credentials(value) {
    return [[inputs, user], [inputs + spanSize, server], [password, bytes(value, "password")]];
  }

  function step(action, args) {
    switch (action) {
      case "register":
        return exchange("idle", "idle", credentials(args.password),
          (active) => active.cpace_register(result, inputs, salt, packet));
      case "init": {
        const { password: secret, loginStart, secretContext = empty } = args;
        return exchange("idle", "waitingForMsg2", [
          ...credentials(secret),
          [message, bytes(loginStart, "loginStart")],
          [context, bytes(secretContext, "secretContext")],
        ], (active) => active.cpace_init(result, inputs, message, context, initState, packet));
      }
      case "advance":
        return exchange("waitingForMsg2", "waitingForMsg4", [[message, bytes(args.packet, "packet")]],
          (active) => active.cpace_advance(result, initState, message, continuation, packet));
      case "finish":
        return exchange("waitingForMsg4", "keyReady", [[message, bytes(args.packet, "packet")]],
          (active) => active.cpace_finish(result, continuation, message, finishState, packet));
      default:
        throw new TypeError("Unknown initiator action");
    }
  }

  function requireAvailable() {
    if (pending) fail(2, "Invalid initiator state");
  }

  async function withTransport(method, run) {
    requireAvailable();
    requireWasm(peer);
    if (phase !== "idle") fail(2, "Invalid initiator state");
    pending = true;
    try {
      const request = transport?.[method];
      if (typeof request !== "function") {
        throw new TypeError(`Initiator transport must implement ${method}()`);
      }
      await run(request.bind(transport));
    } finally {
      pending = false;
      if (peer.wasm && phase !== "idle") transition(phase, "idle", wipeStates);
    }
  }

  return {
    step(action, args = {}) {
      requireAvailable();
      return step(action, args);
    },
    async register({ password }) {
      return withTransport("register", async (send) => {
        const record = step("register", { password });
        try {
          if (await send(record) !== true) fail(1, "Registration rejected");
        } finally {
          record.fill(0);
        }
      });
    },
    async auth({ password, secretContext = empty }) {
      return withTransport("auth", async (send) => {
        bytes(password, "password");
        bytes(secretContext, "secretContext");
        const loginStart = await send("start", user.slice());
        const msg1 = step("init", { password, loginStart, secretContext });
        const msg2 = await send("msg1", msg1);
        const msg3 = step("advance", { packet: msg2 });
        const msg4 = await send("msg3", msg3);
        const msg5 = step("finish", { packet: msg4 });
        if (await send("msg5", msg5) !== true) fail(1, "Authentication rejected");
      });
    },
    takeKey() {
      requireAvailable();
      return transition("keyReady", "idle", (active) => {
        if (!active.cpace_take_key(finishState, packet)) return null;
        return new Uint8Array(active.memory.buffer, packet, CPACE_SESSION_KEY_SIZE).slice();
      });
    },
    reset() {
      requireAvailable();
      transition(phase, "idle", wipeStates);
    },
    close() {
      requireAvailable();
      if (!peer.wasm) return;
      const active = requireWasm(peer);
      runWasm(peer, eraseInputs, () => active.cpace_wipe(start, end - start));
      eraseInputs();
      peer.wasm = undefined;
      peer.closed = true;
    },
  };
}
