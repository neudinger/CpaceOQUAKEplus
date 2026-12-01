"""Exercise the caller-owned C ABI against the native Zig responder."""

from contextlib import contextmanager
import ctypes
import hmac
import struct
import subprocess
import sys


PACKET_CAPACITY = 1744
WORKSPACE_SIZE = 33 * 1024 * 1024
KEY_SIZE = 32
SENTINEL = b"\xa5"


class View(ctypes.Structure):
    _fields_ = (("ptr", ctypes.c_void_p), ("len", ctypes.c_size_t))


class Inputs(ctypes.Structure):
    _fields_ = (("user", View), ("server", View), ("password", View), ("workspace", ctypes.c_void_p))


class CpaceSalt(ctypes.Structure):
    _fields_ = (("bytes", ctypes.c_uint8 * 32),)


class CpaceKey(ctypes.Structure):
    _fields_ = (("bytes", ctypes.c_uint8 * KEY_SIZE),)


class CpaceInitState(ctypes.Structure):
    _fields_ = (("opaque", ctypes.c_uint16 * 300),)


class CpaceContinueState(ctypes.Structure):
    _fields_ = (("opaque", ctypes.c_uint16 * 849),)


class CpaceFinishState(ctypes.Structure):
    _fields_ = (("opaque", ctypes.c_uint16 * 83),)


def load_api(path):
    api = ctypes.CDLL(path)
    pointer = ctypes.POINTER
    for name, args in (
        ("register", (pointer(Inputs), pointer(CpaceSalt))),
        ("init", (pointer(Inputs), View, View, pointer(CpaceInitState))),
        ("advance", (pointer(CpaceInitState), View, pointer(CpaceContinueState))),
        ("finish", (pointer(CpaceContinueState), View, pointer(CpaceFinishState))),
    ):
        function = getattr(api, "cpace_" + name)
        function.restype = View
        function.argtypes = (*args, ctypes.c_void_p)
    api.cpace_take_key.argtypes = (pointer(CpaceFinishState), pointer(CpaceKey))
    api.cpace_take_key.restype = ctypes.c_bool
    api.cpace_wipe.argtypes = (ctypes.c_void_p, ctypes.c_size_t)
    api.cpace_wipe.restype = None
    return api


def span(packet):
    return View(ctypes.cast(ctypes.c_char_p(packet), ctypes.c_void_p), len(packet))


def wipe(api, value):
    api.cpace_wipe(ctypes.byref(value), ctypes.sizeof(value))


def zeroed(value):
    return not any(memoryview(value).cast("B"))


@contextmanager
def aligned_buffer(api, size, alignment):
    storage = ctypes.create_string_buffer(size + 3 * alignment)
    base = ctypes.addressof(storage)
    address = (base + 2 * alignment - 1) & -alignment
    ctypes.memset(address - alignment, 0xa5, alignment)
    ctypes.memset(address + size, 0xa5, alignment)
    try:
        yield address
    finally:
        api.cpace_wipe(address, size)
        assert ctypes.string_at(address - alignment, alignment) == SENTINEL * alignment
        assert ctypes.string_at(address + size, alignment) == SENTINEL * alignment


@contextmanager
def guarded_states(api):
    types = (CpaceInitState, CpaceContinueState, CpaceFinishState)
    assert tuple(ctypes.sizeof(state) for state in types) == (600, 1698, 166)
    assert all(ctypes.alignment(state) == 2 for state in types)
    guard = SENTINEL * 18
    buffers = [bytearray(guard + bytes(ctypes.sizeof(state)) + guard) for state in types]
    states = tuple(state.from_buffer(buffer, len(guard)) for state, buffer in zip(types, buffers))
    try:
        yield states
    finally:
        for state in states:
            wipe(api, state)
        for buffer in buffers:
            assert buffer[:len(guard)] == buffer[-len(guard):] == guard


def call(api, function, *args, reject=False):
    with aligned_buffer(api, PACKET_CAPACITY, 8) as address:
        result = function(*args, address)
        if reject:
            assert not result.ptr and result.len == 0, function.__name__
            return
        assert result.ptr and result.len, function.__name__
        offset = result.ptr - address
        assert 0 <= offset <= PACKET_CAPACITY - result.len
        borrowed = (ctypes.c_uint8 * result.len).from_address(result.ptr)
        return bytearray(borrowed)


@contextmanager
def native_peer(responder_path):
    with subprocess.Popen([responder_path], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as peer:
        try:
            yield peer
        finally:
            if peer.poll() is None:
                peer.kill()


def send(peer, packet):
    peer.stdin.write(struct.pack("<H", len(packet)))
    peer.stdin.write(packet)
    peer.stdin.flush()


def receive(peer):
    prefix = peer.stdout.read(2)
    assert len(prefix) == 2, "Native peer closed before sending a packet length"
    length, = struct.unpack("<H", prefix)
    packet = peer.stdout.read(length)
    assert len(packet) == length, "Native peer closed before sending a complete packet"
    return packet


def check_frame(packet, length):
    assert len(packet) == length
    assert struct.unpack_from("<I", packet)[0] == length - 4
    return packet


def tamper_confirmation(packet):
    # Locate the FlatBuffers payload to change its final confirmation byte.
    table = 4 + struct.unpack_from("<I", packet, 4)[0]
    vtable = table - struct.unpack_from("<i", packet, table)[0]
    payload = table + struct.unpack_from("<H", packet, vtable + 6)[0]
    vector = payload + struct.unpack_from("<I", packet, payload)[0]
    length = struct.unpack_from("<I", packet, vector)[0]
    altered = bytearray(packet)
    altered[vector + 4 + length - 1] ^= 1
    return bytes(altered)


def expect_unavailable_key(api, finish):
    storage = bytearray(SENTINEL * KEY_SIZE)
    key = CpaceKey.from_buffer(storage)
    try:
        assert not api.cpace_take_key(finish, key)
        assert storage == SENTINEL * KEY_SIZE
    finally:
        wipe(api, key)


def failed_login(api, peer, inputs, states):
    init, continuation, finish = states
    start = span(receive(peer))
    call(api, api.cpace_init, inputs, start, View(), init)
    assert not zeroed(init)
    wipe(api, init)
    assert zeroed(init)

    call(api, api.cpace_init, inputs, start, View(), init)
    call(api, api.cpace_advance, init, span(b"\0\0\0"), continuation, reject=True)
    assert zeroed(init) and zeroed(continuation)

    send(peer, check_frame(call(api, api.cpace_init, inputs, start, View(), init), 68))
    msg2 = span(check_frame(receive(peer), 1728))
    msg3 = call(api, api.cpace_advance, init, msg2, continuation)
    assert zeroed(init) and not zeroed(continuation)
    send(peer, check_frame(msg3, 1632))
    msg4 = tamper_confirmation(check_frame(receive(peer), 1216))
    call(api, api.cpace_finish, continuation, span(msg4), finish, reject=True)
    assert zeroed(continuation) and zeroed(finish)
    expect_unavailable_key(api, finish)


def verify_key(api, peer, finish, msg5):
    storage = bytearray(KEY_SIZE)
    key = CpaceKey.from_buffer(storage)
    try:
        assert api.cpace_take_key(finish, key)
        assert zeroed(finish)
        assert hmac.compare_digest(receive(peer), hmac.digest(storage, msg5, "sha256")), (
            "Native responder and ctypes initiator session keys differ"
        )
        return hmac.digest(storage, b"cpace test key identity", "sha256")
    finally:
        wipe(api, key)


def login(api, peer, inputs, states, context, rejected_login=None):
    init, continuation, finish = states
    start = span(receive(peer))
    if rejected_login is not None:
        call(api, api.cpace_init, inputs, span(b"bad"), context, init, reject=True)
        other = Inputs(inputs.user, span(b"eve"), inputs.password, inputs.workspace)
        call(api, api.cpace_init, other, start, context, init, reject=True)
        assert zeroed(init)

    last_scratch_byte = ctypes.c_uint8.from_address(inputs.workspace + WORKSPACE_SIZE - 1)
    last_scratch_byte.value = 0xa5
    msg1 = check_frame(call(api, api.cpace_init, inputs, start, context, init), 68)
    assert last_scratch_byte.value == 0
    if rejected_login is not None:
        # Keep this login live while a second set of states uses the same workspace.
        failed_login(api, rejected_login[0], inputs, rejected_login[1])
    send(peer, msg1)
    msg2 = span(check_frame(receive(peer), 1728))
    msg3 = call(api, api.cpace_advance, init, msg2, continuation)
    assert zeroed(init) and not zeroed(continuation)
    send(peer, check_frame(msg3, 1632))

    expect_unavailable_key(api, finish)
    msg4 = span(check_frame(receive(peer), 1216))
    msg5 = call(api, api.cpace_finish, continuation, msg4, finish)
    assert zeroed(continuation) and not zeroed(finish)
    send(peer, check_frame(msg5, 64))
    key_id = verify_key(api, peer, finish, msg5)
    expect_unavailable_key(api, finish)
    return key_id


def exchange(api, responder_path, inputs, registration):
    with native_peer(responder_path) as peer, guarded_states(api) as states:
        send(peer, registration)
        with native_peer(responder_path) as rejected_peer, guarded_states(api) as rejected_states:
            send(rejected_peer, registration)
            first = login(api, peer, inputs, states, View(), (rejected_peer, rejected_states))
        second = login(api, peer, inputs, states, span(b"fixture shared context"))
        assert not hmac.compare_digest(first, second)
        peer.stdin.close()
        assert peer.wait(timeout=10) == 0


def main(library_path, responder_path):
    api = load_api(library_path)
    password = ctypes.create_string_buffer(b"correct horse battery staple")
    salt = CpaceSalt()
    try:
        with aligned_buffer(api, WORKSPACE_SIZE, 16) as workspace:
            inputs = Inputs(span(b"alice"), span(b"bob"),
                            View(ctypes.addressof(password), len(password) - 1), workspace)
            registration = call(api, api.cpace_register, inputs, salt)
            try:
                assert len(registration) == 1324
                assert hmac.compare_digest(memoryview(registration)[:32], memoryview(salt).cast("B"))
                exchange(api, responder_path, inputs, registration)
            finally:
                wipe(api, (ctypes.c_uint8 * len(registration)).from_buffer(registration))
    finally:
        wipe(api, salt)
        wipe(api, password)


if __name__ == "__main__":
    main(*sys.argv[1:])
