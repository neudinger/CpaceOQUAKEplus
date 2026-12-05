import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHmac, timingSafeEqual } from "node:crypto";
import { once } from "node:events";
import { readFile } from "node:fs/promises";
import { pathToFileURL } from "node:url";

const [bindingPath, wasmPath, nativePath] = process.argv.slice(2);
const { createInitiator } = await import(pathToFileURL(bindingPath).href);
const bytes = await readFile(wasmPath);
const userId = Buffer.from("alice");
const serverId = Buffer.from("bob");
const browser = await observeInitiator(await WebAssembly.compile(bytes), { userId, serverId });
const other = await observeInitiator(bytes, { userId, serverId: new Uint8Array(128).fill(0x65) });
const { initiator, wasm } = browser;
const otherInitiator = other.initiator;
await assert.rejects(createInitiator(bytes, { userId: new Uint8Array(129), serverId }), { code: 1 });
const password = Buffer.from("correct horse battery staple");
const secretContext = Buffer.from("fixture shared context");

async function observeInitiator(source, ids) {
  const instantiate = WebAssembly.instantiate;
  let wasm;
  let beforeEntropy;
  let start;
  let entropyCalls = 0;
  WebAssembly.instantiate = async (input, imports) => {
    const { entropy32 } = imports.host;
    imports.host.entropy32 = (ptr) => {
      const hook = beforeEntropy;
      beforeEntropy = undefined;
      hook?.();
      entropyCalls++;
      return entropy32(ptr);
    };
    const result = await instantiate(input, imports);
    wasm = (result.instance ?? result).exports;
    start = wasm.memory.buffer.byteLength;
    return result;
  };
  try {
    const initiator = await createInitiator(source, ids);
    const length = wasm.memory.buffer.byteLength - start;
    assert(length >= 33 * 1024 * 1024);
    return {
      initiator,
      wasm,
      storage: () => new Uint8Array(wasm.memory.buffer, start, length),
      entropyCalls: () => entropyCalls,
      onNextEntropy(hook) {
        beforeEntropy = hook;
      },
    };
  } finally {
    WebAssembly.instantiate = instantiate;
  }
}

function checkEntropyFailure(draw, operation) {
  const crypto = globalThis.crypto;
  const savedRandom = Object.getOwnPropertyDescriptor(crypto, "getRandomValues");
  const getRandomValues = crypto.getRandomValues;
  let calls = 0;
  Object.defineProperty(crypto, "getRandomValues", {
    configurable: true,
    value(buffer) {
      if (++calls === draw) {
        buffer.fill(0xa5);
        throw new Error("entropy unavailable");
      }
      return getRandomValues.call(crypto, buffer);
    },
  });
  try {
    assert.throws(operation, { code: 4 });
    assert.equal(calls, draw);
  } finally {
    if (savedRandom) Object.defineProperty(crypto, "getRandomValues", savedRandom);
    else delete crypto.getRandomValues;
  }
}

const peer = spawn(nativePath, [], { stdio: ["pipe", "pipe", "inherit"] });
await once(peer, "spawn");
const closed = once(peer, "close");
// The write callback reports pipe errors to the awaiting caller.
peer.stdin.on("error", () => {});
const chunks = peer.stdout[Symbol.asyncIterator]();
let buffered = Buffer.alloc(0);

async function readPacket() {
  while (buffered.length < 2 || buffered.length < 2 + buffered.readUInt16LE()) {
    const { value, done } = await chunks.next();
    assert(!done, "Native peer closed before sending a complete packet");
    buffered = Buffer.concat([buffered, value]);
  }
  const end = 2 + buffered.readUInt16LE();
  const packet = buffered.subarray(2, end);
  buffered = buffered.subarray(end);
  return packet;
}

function writePacket(packet) {
  const framed = Buffer.alloc(packet.length + 2);
  framed.writeUInt16LE(packet.length);
  framed.set(packet, 2);
  return new Promise((resolve, reject) => {
    peer.stdin.write(framed, (error) => {
      framed.fill(0);
      if (error) reject(error);
      else resolve();
    });
  });
}

function checkFrame(packet, length) {
  assert.equal(packet.length, length);
  assert.equal(new DataView(packet.buffer, packet.byteOffset).getUint32(0, true), length - 4);
  return packet;
}

try {
  const initialMemory = wasm.memory.buffer;
  const checkIdleStaging = () => {
    assert(browser.storage().every((byte) => byte === 0), "Wasm storage retains login data");
  };
  checkEntropyFailure(2, () => initiator.step("register", { password }));
  checkIdleStaging();
  const drawsBeforeRegistration = browser.entropyCalls();
  browser.onNextEntropy(() => {
    wasm.memory.grow(1);
    const region = browser.storage();
    region[region.length - 1] = 0xff;
  });
  const registration = initiator.step("register", { password });
  assert.equal(browser.entropyCalls(), drawsBeforeRegistration + 2);
  try {
    assert.equal(registration.length, 1324);
    assert(wasm.memory.buffer !== initialMemory, "Wasm memory did not grow during registration");
    checkIdleStaging();
    await writePacket(registration);
  } finally {
    registration.fill(0);
  }

  for (let round = 0; round < 2; round += 1) {
    const loginStart = await readPacket();
    const args = { password, loginStart, secretContext: round === 0 ? undefined : secretContext };
    if (round === 0) {
      assert.throws(() => initiator.step("init", { ...args, loginStart: loginStart.subarray(0, 3) }), {
        code: 1,
      });
      assert.throws(() => otherInitiator.step("init", args), { code: 1 });
      const aborted = initiator.step("init", args);
      const saved = Uint8Array.from(aborted);
      initiator.reset();
      checkIdleStaging();
      assert.deepEqual(aborted, saved);
      assert.throws(() => initiator.step("advance", { packet: aborted }), { code: 2 });
      initiator.step("init", args);
      const drawsBeforeRejectedPacket = browser.entropyCalls();
      assert.throws(() => initiator.step("advance", { packet: aborted }), { code: 1 });
      assert.equal(browser.entropyCalls(), drawsBeforeRejectedPacket);
      checkIdleStaging();
      assert.throws(() => initiator.step("advance", { packet: aborted }), { code: 2 });
    }

    const drawsBeforeLogin = browser.entropyCalls();
    const msg1 = checkFrame(initiator.step("init", args), 68);
    assert.equal(browser.entropyCalls(), drawsBeforeLogin + 1);
    assert.throws(() => initiator.step("init", args), { code: 2 });
    await writePacket(msg1);
    const msg2 = checkFrame(await readPacket(), 1728);
    const msg3 = checkFrame(initiator.step("advance", { packet: msg2 }), 1632);
    assert.equal(browser.entropyCalls(), drawsBeforeLogin + 2);
    await writePacket(msg3);
    const msg4 = checkFrame(await readPacket(), 1216);
    assert.throws(() => initiator.takeKey(), { code: 2 });
    const msg5 = checkFrame(initiator.step("finish", { packet: msg4 }), 64);
    const key = initiator.takeKey();
    try {
      assert.equal(key.length, 32);
      assert.equal(browser.entropyCalls(), drawsBeforeLogin + 2);
      checkIdleStaging();
      assert.throws(() => initiator.takeKey(), { code: 2 });
      await writePacket(msg5);
      const nativeProof = await readPacket();
      const initiatorProof = createHmac("sha256", key).update(msg5).digest();
      assert(timingSafeEqual(nativeProof, initiatorProof), "Native and Wasm session keys differ");
    } finally {
      key.fill(0);
    }
    if (round === 0) {
      initiator.step("init", args);
      checkEntropyFailure(1, () => initiator.step("advance", { packet: msg2 }));
      checkIdleStaging();
      assert.throws(() => initiator.step("advance", { packet: msg2 }), { code: 2 });
    }
  }
  peer.stdin.end();
  assert.deepEqual(await closed, [0, null]);
  initiator.close();
  assert.throws(() => initiator.takeKey(), /closed/);
  assert(browser.storage().every((byte) => byte === 0), "Wasm storage retains initiator data after close");

  other.onNextEntropy(() => {
    const memory = new Uint8Array(other.wasm.memory.buffer);
    memory[memory.length - 1] = 0xff;
    throw new WebAssembly.RuntimeError("Injected entropy trap");
  });
  assert.throws(() => otherInitiator.step("register", { password }), /Injected entropy trap/);
  assert.throws(() => otherInitiator.reset(), /unusable after a trap/);
  assert(new Uint8Array(other.wasm.memory.buffer).every((byte) => byte === 0), "Wasm memory retains data after a trap");
} finally {
  initiator.close();
  otherInitiator.close();
  peer.kill();
  password.fill(0);
  secretContext.fill(0);
}
