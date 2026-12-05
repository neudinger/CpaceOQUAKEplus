"""Exercise the generated Python binding with native and custom responders."""

from contextlib import contextmanager
import ctypes
import hmac
from pathlib import Path
import sys

from test_c_api import KEY_SIZE, check_frame, native_peer, receive, send, tamper_confirmation


USER_ID = b"alice"
PASSWORD = b"correct horse battery staple"


class NativeBackend:
    def __init__(self, peer):
        self.peer = peer
        self.registration = None

    def register(self, record):
        assert len(record) == 1324
        send(self.peer, record)
        self.registration = record
        return True

    def start(self, user_id):
        assert user_id == USER_ID
        return receive(self.peer)

    def respond(self, msg1):
        send(self.peer, check_frame(msg1, 68))
        return check_frame(receive(self.peer), 1728)

    def advance(self, msg3):
        send(self.peer, check_frame(msg3, 1632))
        return check_frame(receive(self.peer), 1216)

    def finish(self, msg5):
        self.finish_proof(msg5)
        return True

    def finish_proof(self, msg5):
        send(self.peer, check_frame(msg5, 64))
        proof = receive(self.peer)
        assert len(proof) == KEY_SIZE
        return proof


@contextmanager
def expect_rejection(message, error_type=RuntimeError):
    try:
        yield
    except error_type as error:
        assert str(error) == message
    else:
        raise AssertionError(f"Expected rejection: {message}")


def low_level_login(initiator, backend):
    args = dict(
        password=PASSWORD,
        login_start=backend.start(USER_ID),
        secret_context=b"fixture shared context",
    )
    initiator.step("init", **args)
    with expect_rejection("Initiator operation failed"):
        initiator.step("advance", packet=b"\0\0\0")

    msg1 = initiator.step("init", **args)
    msg3 = initiator.step("advance", packet=backend.respond(msg1))
    msg4 = backend.advance(msg3)
    with expect_rejection("Invalid initiator state"):
        initiator.take_key()
    msg5 = initiator.step("finish", packet=msg4)
    proof = backend.finish_proof(msg5)
    key = initiator.take_key()
    try:
        assert hmac.compare_digest(proof, hmac.digest(key, msg5, "sha256")), (
            "Native responder and Python initiator session keys differ"
        )
    finally:
        key[:] = bytes(len(key))
    with expect_rejection("Invalid initiator state"):
        initiator.take_key()


def custom_backend_exchange(binding, library_path, responder_path):
    with native_peer(responder_path) as peer:
        backend = NativeBackend(peer)
        assert binding.create_responder(backend)._backend is backend
        with binding.create_initiator(
            library_path, user_id=USER_ID, server_id=b"bob",
            transport=binding.create_responder(backend=backend),
        ) as initiator:
            initiator.register(password=PASSWORD)
            assert not any(backend.registration), "Initiator retained registration data"
            result = initiator.auth(password=PASSWORD, secret_context=b"")
            assert result is None
            with expect_rejection("Invalid initiator state"):
                initiator.take_key()
            low_level_login(initiator, backend)
        peer.stdin.close()
        return_code = peer.wait(timeout=10)
        assert return_code == 0, f"Native peer exited with status {return_code}"


def buffer_is_zero(buffer):
    return not any((ctypes.c_uint8 * buffer.size).from_address(buffer.address))


def reject_invalid_responder_configuration(binding, library_path):
    for name, limit in (
        ("user_id", binding.CPACE_MAX_IDENTITY_LEN),
        ("server_id", binding.CPACE_MAX_IDENTITY_LEN),
        ("secret_context", binding.CPACE_MAX_SECRET_CONTEXT_LEN),
    ):
        config = {"user_id": USER_ID, "server_id": b"bob"}
        config[name] = bytearray(limit + 1)
        with expect_rejection(f"{name} exceeds {limit} bytes", ValueError):
            binding.create_responder(library_path, **config)


def native_responder_exchange(binding, library_path):
    limit = binding.CPACE_MAX_IDENTITY_LEN
    user_id = b"alice\0native".ljust(limit, b"\0")
    identities = {"user_id": user_id, "server_id": b"bob\0native".ljust(limit, b"\0")}
    context = b"native shared\0context".ljust(binding.CPACE_MAX_SECRET_CONTEXT_LEN, b"\0")
    supplied_context = bytearray(context)

    with binding.create_responder(
        library_path=Path(library_path), **identities, secret_context=supplied_context,
    ) as responder, binding.create_initiator(
        library_path, **identities, transport=responder,
    ) as initiator:
        state, output, owned_context = responder._state, responder._packet, responder._secret_context
        assert state.address % responder._api.cpace_server_alignment() == 0
        assert output.address % binding.CPACE_PACKET_ALIGNMENT == 0
        assert buffer_is_zero(state)
        supplied_context[:] = bytes(len(supplied_context))
        supplied_context.clear()

        assert responder.register(b"") is False
        with expect_rejection("Unknown user identity"):
            responder.auth("start", b"unknown user")
        with expect_rejection("Responder operation failed"):
            responder.auth("start", user_id)
        initiator.register(password=PASSWORD)
        assert responder.register(b"") is False

        start = responder.auth("start", user_id)
        assert isinstance(start, bytearray) and buffer_is_zero(output)
        msg1 = initiator.step("init", password=PASSWORD, login_start=start, secret_context=context)
        with expect_rejection("Responder operation failed"):
            responder.auth("msg1", bytes(binding.CPACE_PACKET_CAPACITY + 1))
        assert buffer_is_zero(output)
        with expect_rejection("Responder operation failed"):
            responder.auth("msg1", msg1)
        initiator.reset()

        start = responder.auth("start", bytearray(user_id))
        msg1 = initiator.step("init", password=PASSWORD, login_start=start, secret_context=context)
        msg2 = check_frame(responder.auth("msg1", msg1), 1728)
        msg3 = initiator.step("advance", packet=msg2)
        msg4 = check_frame(responder.auth("msg3", msg3), 1216)
        msg5 = check_frame(initiator.step("finish", packet=msg4), 64)
        assert responder.auth("msg5", tamper_confirmation(msg5)) is False
        assert responder.auth("msg5", msg5) is False
        initiator.reset()
        assert buffer_is_zero(output)

        for _ in range(2):
            initiator.auth(password=PASSWORD, secret_context=context)
        responder.auth("start", user_id)
        assert not buffer_is_zero(state)

    assert buffer_is_zero(state) and buffer_is_zero(output) and not any(owned_context)
    responder.close()
    with expect_rejection("Responder is closed"):
        responder.auth("start", user_id)


def main(binding_path, library_path, responder_path):
    sys.path.insert(0, str(Path(binding_path).parent))
    import cpace_oquake_plus as binding

    assert Path(binding.__file__).resolve() == Path(binding_path).resolve()
    custom_backend_exchange(binding, library_path, responder_path)
    reject_invalid_responder_configuration(binding, library_path)
    native_responder_exchange(binding, library_path)


if __name__ == "__main__":
    main(*sys.argv[1:])
