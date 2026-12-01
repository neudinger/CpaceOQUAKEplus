#include "cpace_oquake_plus.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define REQUIRE(condition)                                                      \
    do {                                                                       \
        if (!(condition)) {                                                    \
            fprintf(stderr, "C API check failed at line %d: %s\n",             \
                    __LINE__, #condition);                                     \
            goto cleanup;                                                      \
        }                                                                      \
    } while (0)

static int filled_with(const void *object, size_t size, uint8_t value) {
    const uint8_t *bytes = object;
    for (size_t i = 0; i < size; ++i) {
        if (bytes[i] != value) return 0;
    }
    return 1;
}

int main(void) {
    static cpace_workspace work;
    const uint8_t user[] = {'a', 0, 'b'};
    const uint8_t other_user[] = {'a', 0, 'c'};
    const uint8_t server[] = "bob";
    uint8_t password[] = "fixture password";
    cpace_inputs inputs = {
        {user, sizeof user}, {server, sizeof server - 1}, {password, sizeof password - 1}, &work
    };
    const uint8_t long_id[129] = {0};
    const uint8_t identifiers[] = {0, 3, 'a', 0, 'b', 0, 3, 'b', 'o', 'b'};
    const uint8_t sentinel = 0xa5;
    struct { uint8_t before[8]; cpace_packet packet; uint8_t after[8]; } storage, response;
    cpace_init_state init = {0};
    cpace_finish_state finish = {0};
    cpace_salt salt;
    cpace_key key;
    uint8_t input_bytes[CPACE_PACKET_CAPACITY + CPACE_PACKET_ALIGNMENT];
    uint8_t *state_storage = NULL;
    cpace_server_state *responder = NULL;
    size_t state_size = 0;
    int result = EXIT_FAILURE;

    REQUIRE(sizeof init == 600 && sizeof(cpace_continue_state) == 1698 && sizeof finish == 166);
    REQUIRE(sizeof storage.packet == 1744 && (uintptr_t)&storage.packet % 8 == 0);
    REQUIRE(sizeof work == 33 * 1024 * 1024 && (uintptr_t)&work % 16 == 0);
    REQUIRE(sizeof salt == 32 && sizeof key == 32);
    memset(&storage, sentinel, sizeof storage);
    memset(&response, sentinel, sizeof response);
    memset(&salt, sentinel, sizeof salt);
    memset(&key, sentinel, sizeof key);
    REQUIRE(!cpace_take_key(&finish, &key));
    REQUIRE(filled_with(&key, sizeof key, sentinel));

    cpace_inputs invalid = inputs;
    invalid.user = (cpace_view){long_id, sizeof long_id};
    cpace_view view = cpace_register(&invalid, &salt, &storage.packet);
    REQUIRE(view.ptr == NULL && view.len == 0);
    REQUIRE(filled_with(&salt, sizeof salt, sentinel));

    work.bytes[sizeof work.bytes - 1] = sentinel;
    view = cpace_register(&inputs, &salt, &storage.packet);
    REQUIRE(view.ptr != NULL && view.len == 1322);
    uintptr_t offset = (uintptr_t)view.ptr - (uintptr_t)&storage.packet;
    REQUIRE(offset <= sizeof storage.packet - view.len);
    REQUIRE(memcmp(view.ptr, salt.bytes, sizeof salt.bytes) == 0);
    REQUIRE(memcmp(view.ptr + view.len - sizeof identifiers, identifiers, sizeof identifiers) == 0);
    REQUIRE(filled_with(&work, sizeof work, 0));

    state_size = cpace_server_size();
    size_t alignment = cpace_server_alignment();
    REQUIRE(state_size > 0 && alignment > 0 && state_size % alignment == 0);
    state_storage = malloc(state_size + 3 * alignment);
    REQUIRE(state_storage != NULL);
    size_t misalignment = (uintptr_t)state_storage % alignment;
    uint8_t *state_bytes = state_storage + alignment + (alignment - misalignment) % alignment;
    responder = (cpace_server_state *)state_bytes;
    memset(state_bytes - alignment, sentinel, alignment);
    memset(state_bytes, 0, state_size);
    memset(state_bytes + state_size, sentinel, alignment);

    /* Only the output packet and opaque state have alignment requirements. */
    misalignment = (uintptr_t)input_bytes % CPACE_PACKET_ALIGNMENT;
    uint8_t *input = input_bytes + (CPACE_PACKET_ALIGNMENT + 1 - misalignment) % CPACE_PACKET_ALIGNMENT;
    memcpy(input, view.ptr, view.len);
    REQUIRE(cpace_server_start(responder, &response.packet) == 0);
    REQUIRE(!cpace_server_register(responder, input, view.len, other_user, sizeof other_user,
                                   server, sizeof server - 1));
    REQUIRE(filled_with(state_bytes, state_size, 0));
    REQUIRE(cpace_server_register(responder, input, view.len, user, sizeof user,
                                  server, sizeof server - 1));
    size_t start_len = cpace_server_start(responder, &response.packet);
    REQUIRE(start_len > 0 && start_len <= CPACE_PACKET_CAPACITY);
    cpace_view start = {response.packet.bytes, start_len};
    view = cpace_init(&inputs, start, (cpace_view){NULL, 0}, &init, &storage.packet);
    REQUIRE(view.ptr != NULL && view.len == 68);
    memcpy(input, view.ptr, view.len);
    REQUIRE(cpace_server_respond(responder, input, view.len, NULL, 0, &response.packet) == 1728);
    REQUIRE(!cpace_server_finish(responder, NULL, 0));
    REQUIRE(cpace_server_advance(responder, NULL, 0, &response.packet) == 0);
    REQUIRE(cpace_server_start(responder, &response.packet) > 0);
    cpace_wipe(responder, state_size);
    REQUIRE(filled_with(state_bytes, state_size, 0));
    REQUIRE(filled_with(state_bytes - alignment, alignment, sentinel));
    REQUIRE(filled_with(state_bytes + state_size, alignment, sentinel));
    REQUIRE(filled_with(storage.before, sizeof storage.before, sentinel));
    REQUIRE(filled_with(storage.after, sizeof storage.after, sentinel));
    REQUIRE(filled_with(response.before, sizeof response.before, sentinel));
    REQUIRE(filled_with(response.after, sizeof response.after, sentinel));
    result = EXIT_SUCCESS;

cleanup:
    if (responder) cpace_wipe(responder, state_size);
    free(state_storage);
    cpace_wipe(input_bytes, sizeof input_bytes);
    cpace_wipe(&storage, sizeof storage);
    cpace_wipe(&response, sizeof response);
    cpace_wipe(&work, sizeof work);
    cpace_wipe(&salt, sizeof salt);
    cpace_wipe(&key, sizeof key);
    cpace_wipe(&finish, sizeof finish);
    cpace_wipe(password, sizeof password);
    return result;
}
