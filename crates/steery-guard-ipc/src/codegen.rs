//! Deterministic JSON Schema & Swift bridge codegen from the canonical Rust `GuardMessage` enum.

use schemars::schema_for;

use crate::IpcEnvelope;

/// Generates the full JSON Schema for `IpcEnvelope` directly from Rust types.
pub fn generate_envelope_schema_json() -> String {
    let schema = schema_for!(IpcEnvelope);
    serde_json::to_string_pretty(&schema).expect("schemars schema serializes")
}

/// Generates minimal Swift `SteeryGuardIPC.swift` enum declarations synced to `GuardMessage`.
pub fn generate_swift_op_enum() -> String {
    let ops = [
        ("sysLauncherReady", "sys.launcher_ready"),
        ("sysGuardReady", "sys.guard_ready"),
        ("sysPing", "sys.ping"),
        ("sysShutdown", "sys.shutdown"),
        ("sysUiNavigate", "sys.ui_navigate"),
        ("sysLog", "sys.log"),
        ("sysFocusYield", "sys.focus_yield"),
        ("netCatalogCall", "net.catalog_call"),
        ("netSseSubscribe", "net.sse_subscribe"),
        ("netSseUnsubscribe", "net.sse_unsubscribe"),
        ("netSseEvent", "net.sse_event"),
        ("netBlobFetch", "net.blob_fetch"),
        ("netAuthAction", "net.auth_action"),
        ("trustRequestGoSign", "trust.request_go_sign"),
        ("trustRequestEntryCosign", "trust.request_entry_cosign"),
        ("trustRequestCardAnswer", "trust.request_card_answer"),
        ("trustRequestOnboardSign", "trust.request_onboard_sign"),
        ("trustRequestSealedReveal", "trust.request_sealed_reveal"),
        ("trustRequestSecretInput", "trust.request_secret_input"),
        ("trustRequestMemberMessage", "trust.request_member_message"),
        ("trustChainAndRecovery", "trust.chain_and_recovery"),
        ("webWindowOpen", "web.window_open"),
        ("webWindowClose", "web.window_close"),
        ("webSurfaceRender", "web.surface_render"),
        ("webSurfaceHover", "web.surface_hover"),
        ("webSurfaceEvent", "web.surface_event"),
        ("osPastePush", "os.paste_push"),
        ("osClipboardWrite", "os.clipboard_write"),
        ("osOpenUrl", "os.open_url"),
        ("osPickOpenFiles", "os.pick_open_files"),
        ("osPickSaveFile", "os.pick_save_file"),
        ("osOpenTerminal", "os.open_terminal"),
        ("osFullControlToggle", "os.full_control_toggle"),
        ("osAudioControl", "os.audio_control"),
        ("osAudioEvent", "os.audio_event"),
        ("osGatherAndCalendar", "os.gather_and_calendar"),
        ("osHotkeyEvent", "os.hotkey_event"),
        ("osKvOp", "os.kv_op"),
        ("osNotifyBadge", "os.notify_badge"),
        ("rtSpawnHarness", "rt.spawn_harness"),
        ("rtDoorDeliverWords", "rt.door_deliver_words"),
        ("rtDoorEvent", "rt.door_event"),
        ("rtFsReadTranscript", "rt.fs_read_transcript"),
        ("rtFsApplyIntegration", "rt.fs_apply_integration"),
        ("rtLocalMcp", "rt.local_mcp"),
        ("rtUpdateStatus", "rt.update_status"),
    ];
    let mut out = String::from(
        "// GENERATED from crates/steery-guard-ipc — DO NOT EDIT BY HAND.\n\
         import Foundation\n\n\
         public enum GuardIpcOp: String, Codable, Sendable, CaseIterable {\n",
    );
    for (swift_case, wire) in ops {
        out.push_str(&format!("    case {swift_case} = \"{wire}\"\n"));
    }
    out.push_str(
        "}\n\n\
         public enum GuardIpcLimits {\n\
             public static let protocolVersion: UInt8 = 1\n\
             public static let maxControlFrameBytes: Int = 65_536\n\
         }\n",
    );
    out
}
