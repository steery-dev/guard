// Synced with crates/steery-guard-core/include/steery_guard_core.h
#ifndef STEERY_GUARD_CORE_H
#define STEERY_GUARD_CORE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

char *steery_guard_verify_chain_json(
    const char *entries_json,
    const char *expected_workspace_id,
    const char *pinned_genesis,
    const char *pinned_head
);

char *steery_guard_verify_update_json(
    const char *manifest_json,
    const char *roots_json,
    const char *binary_bytes_b64,
    uint64_t installed_seq,
    bool manual_approval
);

char *steery_guard_sanitize_biometric_reason(const char *input, size_t max_chars);

char *steery_guard_strip_terminal_escapes(const char *input);

char *steery_guard_verify_peer_socket_confinement_json(
    int32_t peer_fd,
    const char *allowed_peers_json
);

typedef struct GuardEgressHandle GuardEgressHandle;

GuardEgressHandle *steery_guard_egress_new(bool strict_byok);

void steery_guard_egress_free(GuardEgressHandle *handle);

char *steery_guard_egress_set_upstream(
    GuardEgressHandle *handle,
    const char *base_url,
    const char *bearer_token
);

char *steery_guard_egress_set_root_key(
    GuardEgressHandle *handle,
    const char *root_key_b64,
    uint64_t epoch
);

char *steery_guard_egress_set_trusted_signer_key(
    GuardEgressHandle *handle,
    const char *public_key_b64
);

char *steery_guard_egress_set_verified_chain_json(
    GuardEgressHandle *handle,
    const char *entries_json,
    const char *expected_workspace_id,
    const char *pinned_genesis,
    const char *pinned_head
);

char *steery_guard_egress_fetch_verified_card_json(
    GuardEgressHandle *handle,
    uint64_t req_id,
    const char *request_json
);

char *steery_guard_egress_seal_card_answer_json(
    GuardEgressHandle *handle,
    uint64_t req_id,
    const char *request_json,
    const char *resolved_secrets_json
);

char *steery_guard_egress_execute_catalog_json(
    GuardEgressHandle *handle,
    const char *role,
    uint64_t req_id,
    const char *request_json,
    const char *resolved_secrets_json
);

char *steery_guard_egress_execute_card_answer_json(
    GuardEgressHandle *handle,
    uint64_t req_id,
    const char *request_json,
    const char *resolved_secrets_json
);

char *steery_guard_egress_scrub_response_json(
    GuardEgressHandle *handle,
    const char *response_json
);

void steery_guard_string_free(char *ptr);

#ifdef __cplusplus
}
#endif

#endif
