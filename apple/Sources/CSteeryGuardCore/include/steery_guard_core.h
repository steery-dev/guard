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

char *steery_guard_verify_peer_confinement_json(uint32_t pid);

void steery_guard_string_free(char *ptr);

#ifdef __cplusplus
}
#endif

#endif
