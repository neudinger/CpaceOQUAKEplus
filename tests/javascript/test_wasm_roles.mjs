import assert from "node:assert/strict";
import { createHash, timingSafeEqual } from "node:crypto";
import { readFile } from "node:fs/promises";
import { pathToFileURL } from "node:url";

const [initiatorBinding, responderBinding, ...wasmPaths] = process.argv.slice(2);
assert.equal(wasmPaths.length, 2, "Expected initiator and responder Wasm paths");
const [{ createInitiator }, { createResponder }] = await Promise.all([
  import(pathToFileURL(initiatorBinding).href),
  import(pathToFileURL(responderBinding).href),
]);
const [initiatorWasm, responderWasm] = await Promise.all(
  wasmPaths.map(async (path) => WebAssembly.compile(await readFile(path))),
);

const initiatorExports = ["cpace_register", "cpace_init", "cpace_advance", "cpace_finish", "cpace_take_key"];
const responderExports = [
  "cpace_server_size", "cpace_server_alignment", "cpace_server_register", "cpace_server_start",
  "cpace_server_respond", "cpace_server_advance", "cpace_server_finish",
];
checkExports(initiatorWasm, initiatorExports);
checkExports(responderWasm, responderExports);

const packet = Uint8Array.of(42);
const customResponder = createResponder({ finish: (received) => received[0] === 42 });
assert.equal(customResponder.auth("msg5", packet), true);

const ids = { userId: Buffer.from("alice"), serverId: Buffer.from("bob") };
const password = Buffer.from("correct horse battery staple");
const wrongPassword = Buffer.from("incorrect fixture password");
try {
  await checkExchange(initiatorWasm, responderWasm);
} finally {
  password.fill(0);
  wrongPassword.fill(0);
}

function checkExports(module, roleExports) {
  assert.deepEqual(WebAssembly.Module.exports(module).map(({ name }) => name).sort(),
    ["memory", "cpace_wipe", ...roleExports].sort());
  assert.deepEqual(WebAssembly.Module.imports(module), [
    { module: "host", name: "entropy32", kind: "function" },
  ]);
}

function observeWasm(observed) {
  return async (module, imports) => {
    const instance = await WebAssembly.instantiate(module, imports);
    observed.memory = instance.exports.memory;
    observed.hostStart = observed.memory.buffer.byteLength;
    return instance;
  };
}

function hostStorage({ memory, hostStart }) {
  return new Uint8Array(memory.buffer, hostStart);
}

function flipConfirmationByte(packet) {
  // Locate the payload vector in the size-prefixed HandshakeFrame.
  const view = new DataView(packet.buffer, packet.byteOffset, packet.byteLength);
  const root = 4 + view.getUint32(4, true);
  const vtable = root - view.getInt32(root, true);
  const field = view.getUint16(vtable + 6, true);
  assert(field !== 0, "Missing msg5 payload");
  const vector = root + field + view.getUint32(root + field, true);
  assert.equal(view.getUint32(vector, true), 32);
  packet[vector + 4] ^= 1;
}

async function checkExchange(initiatorModule, responderModule) {
  const initiatorInstance = {};
  const responderInstance = {};
  const responder = await createResponder(responderModule, {
    ...ids, instantiate: observeWasm(responderInstance),
  });
  const stages = [];
  const confirmations = [];
  let tamperMsg5 = false;
  let registration;
  let initiator;
  let registeredState;
  function hashResponderStorage() {
    return createHash("sha256").update(hostStorage(responderInstance)).digest();
  }
  function checkInitiatorWiped() {
    assert(hostStorage(initiatorInstance).every((byte) => byte === 0), "Initiator Wasm retains login data");
    assert.throws(() => initiator.takeKey(), { code: 2 });
  }
  function checkResponderReset() {
    const after = hashResponderStorage();
    try {
      assert(timingSafeEqual(after, registeredState), "Responder Wasm retains login data");
    } finally {
      after.fill(0);
    }
  }
  async function authenticate() {
    await initiator.auth({ password });
    assert.deepEqual(stages.splice(0), ["start", "msg1", "msg3", "msg5"]);
    assert.deepEqual(confirmations.splice(0), [true]);
    checkInitiatorWiped();
    checkResponderReset();
  }

  try {
    initiator = await createInitiator(initiatorModule, {
      ...ids,
      instantiate: observeWasm(initiatorInstance),
      transport: {
        register(record) {
          assert(registration === undefined, "Expected one registration");
          registration = record;
          return responder.register(record);
        },
        auth(stage, packet) {
          stages.push(stage);
          if (stage !== "msg5") return responder.auth(stage, packet);
          try {
            if (tamperMsg5) flipConfirmationByte(packet);
            const accepted = responder.auth(stage, packet);
            confirmations.push(accepted);
            return accepted;
          } finally {
            packet.fill(0);
          }
        },
      },
    });
    assert.notEqual(initiatorInstance.memory, responderInstance.memory, "Peers share Wasm memory");
    await initiator.register({ password });
    assert(registration?.length > 0, "Initiator did not send a registration");
    assert(registration.every((byte) => byte === 0), "Initiator retains its registration packet");
    checkInitiatorWiped();
    assert(hostStorage(responderInstance).some((byte) => byte !== 0), "Responder lost its registration");
    registeredState = hashResponderStorage();

    await authenticate();
    await assert.rejects(initiator.auth({ password: wrongPassword }), { code: 1 });
    assert.deepEqual(stages.splice(0), ["start", "msg1", "msg3"]);
    assert.deepEqual(confirmations, []);
    checkInitiatorWiped();

    tamperMsg5 = true;
    await assert.rejects(initiator.auth({ password }), { code: 1 });
    assert.deepEqual(stages.splice(0), ["start", "msg1", "msg3", "msg5"]);
    assert.deepEqual(confirmations.splice(0), [false]);
    checkInitiatorWiped();
    checkResponderReset();
    tamperMsg5 = false;
    await authenticate();
  } finally {
    initiator?.close();
    responder.close();
    registeredState?.fill(0);
  }
  assert(hostStorage(initiatorInstance).every((byte) => byte === 0), "Initiator Wasm retains data after close");
  assert(hostStorage(responderInstance).every((byte) => byte === 0), "Responder Wasm retains data after close");
}
