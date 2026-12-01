//! Autonomous Agent Loop Guards, Context Pruning & Batch Parallelism (`src/agent_guards.rs`).
//!
//! Synthesizes resilience mechanisms from:
//! - Cursor / Grok Build / Cheapai IDE: 3-Layer Doom-Loop & Repetition Degeneration Guard
//!   (Layer 1 streaming repetition detector, Layer 2 FNV-1a canonical tool-batch hash,
//!    Layer 3 soft/hard step budget wrap-up nudge).
//! - ChatGPT Codex (`compaction_image_budget`) & Cheapai IDE: Stage-1 zero-cost deterministic
//!   stale tool output pruning + screenshot image budget enforcement.

use crate::llm::{LlmTurnMessage, ToolCallItem};
use serde_json::{Map, Value, json};

const FNV1A_64_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV1A_64_PRIME: u64 = 0x0000_0100_0000_01b3;

/// Computes a deterministic 64-bit FNV-1a hash over raw bytes.
pub fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h = FNV1A_64_OFFSET;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(FNV1A_64_PRIME);
    }
    h
}

/// Recursively canonicalizes JSON object keys so semantically identical tool arguments
/// produce the exact same FNV-1a signature regardless of key ordering.
fn canonicalize_json(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut out = Map::new();
            for k in keys {
                if let Some(v) = map.get(k) {
                    out.insert(k.clone(), canonicalize_json(v));
                }
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(canonicalize_json).collect()),
        other => other.clone(),
    }
}

/// Computes a canonical 64-bit FNV-1a signature for a step's entire tool-call batch.
pub fn tool_batch_signature(calls: &[ToolCallItem]) -> u64 {
    let mut buf = String::new();
    for tc in calls {
        buf.push_str(tc.name.trim().to_ascii_lowercase().as_str());
        buf.push(':');
        let canon = serde_json::from_str::<Value>(tc.arguments.trim())
            .map(|v| canonicalize_json(&v).to_string())
            .unwrap_or_else(|_| tc.arguments.trim().to_string());
        buf.push_str(&canon);
        buf.push('\n');
    }
    fnv1a_64(buf.as_bytes())
}

/// Layer 1 Guard: Detects streaming text repetition degeneration (e.g., an LLM stuck repeating
/// the same sentence or token sequence) safely across multibyte UTF-8 (Korean/CJK/emoji).
pub fn detect_streaming_repetition(text: &str) -> Option<String> {
    let chars: Vec<char> = text.chars().collect();
    let total = chars.len();
    if total < 320 {
        return None;
    }
    let window_start = total.saturating_sub(960);
    let window: String = chars[window_start..].iter().collect();

    // Check 64-char trailing phrase repeating >= 4 times
    if total >= 320 {
        let tail64: String = chars[total - 64..].iter().collect();
        let trimmed64 = tail64.trim();
        if trimmed64.chars().count() >= 24 {
            let count = window.matches(trimmed64).count();
            if count >= 4 {
                return Some(format!(
                    "Streaming repetition degeneration detected ({count}x repeated 64-char segment)"
                ));
            }
        }
    }

    // Check shorter 28-char trailing phrase repeating >= 6 times
    let tail28: String = chars[total - 28..].iter().collect();
    let trimmed28 = tail28.trim();
    if trimmed28.chars().count() >= 12 {
        let count = window.matches(trimmed28).count();
        if count >= 6 {
            return Some(format!(
                "Streaming repetition degeneration detected ({count}x repeated 28-char segment)"
            ));
        }
    }

    None
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoopGuardVerdict {
    Allow,
    BreakWithRecovery(String),
}

/// Layer 2 Guard: Tracks consecutive identical tool batches via FNV-1a signature and
/// repeated tool error streaks so stuck agents pivot immediately instead of looping.
#[derive(Debug, Default)]
pub struct ToolBatchLoopGuard {
    last_sig: Option<u64>,
    consecutive_sig_count: usize,
    last_error_sig: Option<u64>,
    consecutive_error_count: usize,
}

impl ToolBatchLoopGuard {
    pub fn new() -> Self {
        Self::default()
    }

    /// Inspects a newly requested tool batch before execution.
    pub fn check_batch(&mut self, calls: &[ToolCallItem]) -> LoopGuardVerdict {
        if calls.is_empty() {
            self.last_sig = None;
            self.consecutive_sig_count = 0;
            return LoopGuardVerdict::Allow;
        }
        let sig = tool_batch_signature(calls);
        if self.last_sig == Some(sig) {
            self.consecutive_sig_count += 1;
        } else {
            self.last_sig = Some(sig);
            self.consecutive_sig_count = 1;
        }

        if self.consecutive_sig_count >= 3 {
            let names: Vec<&str> = calls.iter().map(|c| c.name.as_str()).collect();
            self.consecutive_sig_count = 0;
            return LoopGuardVerdict::BreakWithRecovery(format!(
                "[DOOM-LOOP GUARD] The exact same tool batch ({}) with identical arguments was repeated 3 consecutive steps (sig=0x{:016x}). Execution skipped. Change your approach, inspect why previous attempts did not advance the goal, or report the concrete blocker to the user.",
                names.join(", "),
                sig
            ));
        }
        LoopGuardVerdict::Allow
    }

    /// Records a tool failure signature so identical repeated errors trigger recovery.
    pub fn record_tool_outcome(&mut self, tool_name: &str, ok: bool, error_text: &str) -> Option<String> {
        if ok {
            self.last_error_sig = None;
            self.consecutive_error_count = 0;
            return None;
        }
        let sig = fnv1a_64(format!("{}:{}", tool_name.to_ascii_lowercase(), error_text.trim()).as_bytes());
        if self.last_error_sig == Some(sig) {
            self.consecutive_error_count += 1;
        } else {
            self.last_error_sig = Some(sig);
            self.consecutive_error_count = 1;
        }
        if self.consecutive_error_count >= 3 {
            self.consecutive_error_count = 0;
            return Some(format!(
                "[ERROR-STREAK GUARD] Tool `{tool_name}` failed 3 times with the same error. Stop retrying the same call and try an alternative tool, verify paths/inputs, or ask the user for clarification."
            ));
        }
        None
    }
}

/// Layer 3 Guard: Returns a soft wrap-up reminder when approaching step budget exhaustion.
pub fn soft_step_budget_nudge(step_num: usize, step_budget: usize) -> Option<String> {
    if step_budget >= 6 && step_num + 2 == step_budget {
        return Some(format!(
            "[STEP BUDGET REMINDER] Step {step_num}/{step_budget}. Only 2 steps remain in this turn. Finalize verification and deliver a clear, self-contained summary of completed work and any remaining items."
        ));
    }
    None
}

/// Returns `true` when a tool call is purely read-only and safe to execute concurrently
/// alongside other read-only tools in the same LLM batch.
pub fn is_concurrent_safe_tool(tool_name: &str) -> bool {
    matches!(
        tool_name.trim().to_ascii_lowercase().as_str(),
        "fs_list_dir"
            | "list_dir"
            | "ls"
            | "fs_read_file"
            | "fs_read"
            | "read_file"
            | "read"
            | "view_file"
            | "fs_search"
            | "grep_search"
            | "grep"
            | "rg"
            | "glob"
            | "web_search"
            | "vault_list"
            | "git_pr_watcher_list"
            | "artex_search_traces"
            | "pentest_list_assets"
            | "modern_web_guidance"
    )
}

/// Stage-1 Zero-Cost Deterministic Tool Output Pruning + Image Token Budget Enforcement.
///
/// Leaves the most recent `tail_keep` messages intact, prunes oversized stale tool payloads
/// (`> max_stale_tool_chars`) down to compact metadata pointers, and caps retained visual
/// screenshots to `max_images` (most recent first) to prevent multimodal context explosion.
pub fn prune_history_for_llm(
    history: &[LlmTurnMessage],
    tail_keep: usize,
    max_stale_tool_chars: usize,
    max_images: usize,
) -> (Vec<LlmTurnMessage>, usize, usize) {
    let mut out = history.to_vec();
    let len = out.len();
    let prune_cutoff = len.saturating_sub(tail_keep);
    let mut pruned_tools = 0usize;

    for (idx, msg) in out.iter_mut().enumerate() {
        if idx >= prune_cutoff {
            break;
        }
        let is_tool = matches!(msg.role.trim().to_ascii_lowercase().as_str(), "tool" | "function");
        if !is_tool {
            continue;
        }
        if msg.content.len() <= max_stale_tool_chars {
            continue;
        }
        let tool_name = msg.tool_name.as_deref().unwrap_or("tool");
        let orig_chars = msg.content.chars().count();
        let compact = if let Ok(parsed) = serde_json::from_str::<Value>(&msg.content) {
            let ok = parsed.get("ok").cloned().unwrap_or(json!(true));
            let err = parsed.get("error").cloned();
            let path = parsed
                .get("path")
                .or_else(|| parsed.get("url"))
                .or_else(|| parsed.get("query"))
                .cloned();
            let mut slim = json!({
                "ok": ok,
                "_pruned": true,
                "tool": tool_name,
                "original_chars": orig_chars,
                "note": format!("[pruned stale `{tool_name}` output ({orig_chars} chars) — re-read if exact details are needed]")
            });
            if let Some(e) = err {
                slim["error"] = e;
            }
            if let Some(p) = path {
                slim["target"] = p;
            }
            slim.to_string()
        } else {
            json!({
                "_pruned": true,
                "tool": tool_name,
                "original_chars": orig_chars,
                "note": format!("[pruned stale `{tool_name}` output ({orig_chars} chars) — re-read if needed]")
            })
            .to_string()
        };
        msg.content = compact;
        pruned_tools += 1;
    }

    // Enforce image token budget (retain only the latest `max_images` screenshots)
    let mut kept_images = 0usize;
    let mut dropped_images = 0usize;
    for msg in out.iter_mut().rev() {
        if msg.image_b64.as_ref().is_some_and(|s| !s.is_empty()) {
            if kept_images < max_images {
                kept_images += 1;
            } else {
                msg.image_b64 = None;
                dropped_images += 1;
            }
        }
    }

    (out, pruned_tools, dropped_images)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_call(name: &str, args: &str) -> ToolCallItem {
        ToolCallItem {
            id: "c1".to_string(),
            name: name.to_string(),
            arguments: args.to_string(),
        }
    }

    #[test]
    fn canonical_batch_signature_ignores_json_key_order_and_catches_3x_repeat() {
        let b1 = vec![mk_call("fs_read_file", r#"{"b":2,"a":1}"#)];
        let b2 = vec![mk_call("fs_read_file", r#"{"a":1,"b":2}"#)];
        assert_eq!(tool_batch_signature(&b1), tool_batch_signature(&b2));

        let mut guard = ToolBatchLoopGuard::new();
        assert_eq!(guard.check_batch(&b1), LoopGuardVerdict::Allow);
        assert_eq!(guard.check_batch(&b2), LoopGuardVerdict::Allow);
        match guard.check_batch(&b1) {
            LoopGuardVerdict::BreakWithRecovery(msg) => {
                assert!(msg.contains("DOOM-LOOP GUARD"));
                assert!(msg.contains("fs_read_file"));
            }
            LoopGuardVerdict::Allow => panic!("expected doom-loop break on 3rd identical batch"),
        }
    }

    #[test]
    fn streaming_repetition_detector_handles_korean_utf8_without_panicking() {
        let normal = "안녕하세요. AllUse 에이전트가 워크스페이스 파일을 분석하고 있습니다. ".repeat(3);
        assert!(detect_streaming_repetition(&normal).is_none());

        let degenerate = "반복되는 한글 문장 패턴이 계속 출력되고 있습니다. ".repeat(18);
        assert!(detect_streaming_repetition(&degenerate).is_some());
    }

    #[test]
    fn stage1_pruning_trims_old_large_tools_and_enforces_image_budget() {
        let mut history = Vec::new();
        for i in 0..10 {
            history.push(LlmTurnMessage {
                role: "tool".to_string(),
                content: json!({
                    "ok": true,
                    "path": format!("src/file_{i}.rs"),
                    "content": "x".repeat(4000)
                })
                .to_string(),
                image_b64: if i % 2 == 0 {
                    Some(format!("IMG_{i}"))
                } else {
                    None
                },
                tool_call_id: Some(format!("call_{i}")),
                tool_name: Some("fs_read_file".to_string()),
                tool_calls: Vec::new(),
            });
        }

        let (pruned, pruned_tools, dropped_imgs) = prune_history_for_llm(&history, 4, 2400, 2);
        assert_eq!(pruned_tools, 6, "first 6 stale large tools should be pruned");
        assert!(pruned[0].content.contains("\"_pruned\":true"));
        assert!(pruned[9].content.len() > 3500, "recent tail must remain intact");
        assert_eq!(dropped_imgs, 3, "5 total images -> keep 2, drop 3");
        let remaining_imgs = pruned.iter().filter(|m| m.image_b64.is_some()).count();
        assert_eq!(remaining_imgs, 2);
    }
}
