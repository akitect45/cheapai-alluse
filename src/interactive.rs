//! Interactive Agent-User Primitives (`src/interactive.rs`).
//!
//! Provides the core real-time collaboration primitives synthesized from
//! Antigravity (`update_steps`, `ask_question`, `generative_ui`), Claude Desktop
//! (`Violin Bow` approvals + `_frame-rt` versioned artifacts), Aside (`FINAL_CONFIRM_PROMPT`),
//! and ChatGPT Codex (`steer` live mid-turn steering):
//! - Live thread plan checklist (`update_plan`)
//! - Async oneshot approval gate with session allowlist & Hold-to-Arm metadata
//! - Async oneshot multi-choice user elicitation (`ask_user_question`)
//! - Versioned inline/canvas sandboxed artifacts (`render_artifact`)
//! - Mid-turn live steering mailbox (`steer`)

use crate::agent::{emit_event, is_thread_interrupted};
use crate::cua::is_interrupted;
use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::oneshot;

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlanStep {
    pub title: String,
    pub status: String, // "pending" | "in_progress" | "done" | "skipped" | "failed"
    #[serde(default)]
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreadPlanState {
    pub thread_id: String,
    pub title: String,
    pub steps: Vec<PlanStep>,
    pub updated_at_ms: u64,
}

static THREAD_PLANS: LazyLock<Mutex<HashMap<String, ThreadPlanState>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

pub fn set_thread_plan(thread_id: &str, title: &str, steps: Vec<PlanStep>) -> ThreadPlanState {
    let normalized: Vec<PlanStep> = steps
        .into_iter()
        .take(16)
        .filter(|s| !s.title.trim().is_empty())
        .map(|mut s| {
            let st = s.status.trim().to_ascii_lowercase();
            s.status = match st.as_str() {
                "pending" | "in_progress" | "done" | "skipped" | "failed" => st,
                "completed" => "done".to_string(),
                "running" | "active" => "in_progress".to_string(),
                _ => "pending".to_string(),
            };
            s.title = s.title.trim().to_string();
            s.detail = s.detail.trim().to_string();
            s
        })
        .collect();

    let state = ThreadPlanState {
        thread_id: thread_id.to_string(),
        title: if title.trim().is_empty() {
            "실행 계획".to_string()
        } else {
            title.trim().to_string()
        },
        steps: normalized,
        updated_at_ms: now_unix_ms(),
    };
    if let Ok(mut guard) = THREAD_PLANS.lock() {
        guard.insert(thread_id.to_string(), state.clone());
    }
    emit_event("plan_updated", serde_json::to_value(&state).unwrap_or_default());
    state
}

pub fn get_thread_plan(thread_id: &str) -> Option<ThreadPlanState> {
    THREAD_PLANS
        .lock()
        .ok()
        .and_then(|g| g.get(thread_id).cloned())
}

// =============================================================================
// Interactive Approval Gate (Violin Bow + Hold-to-Arm 500ms + Session Allowlist)
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalDecision {
    ApproveOnce,
    ApproveSession,
    Deny,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingApprovalView {
    pub approval_id: String,
    pub thread_id: String,
    pub tool_name: String,
    pub risk_level: String,
    pub requires_hold_to_arm: bool,
    pub title: String,
    pub reason: String,
    pub preview: String,
    pub created_at_ms: u64,
}

struct PendingApprovalEntry {
    view: PendingApprovalView,
    tx: oneshot::Sender<ApprovalDecision>,
}

static PENDING_APPROVALS: LazyLock<Mutex<HashMap<String, PendingApprovalEntry>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

static SESSION_ALLOWLIST: LazyLock<Mutex<HashMap<String, HashSet<String>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

pub fn is_session_tool_approved(thread_id: &str, scope_key: &str) -> bool {
    SESSION_ALLOWLIST
        .lock()
        .ok()
        .and_then(|g| g.get(thread_id).map(|set| set.contains(scope_key)))
        .unwrap_or(false)
}

pub fn record_session_tool_approval(thread_id: &str, scope_key: &str) {
    if let Ok(mut g) = SESSION_ALLOWLIST.lock() {
        g.entry(thread_id.to_string())
            .or_default()
            .insert(scope_key.to_string());
    }
}

pub fn list_pending_approvals(thread_id: Option<&str>) -> Vec<PendingApprovalView> {
    PENDING_APPROVALS
        .lock()
        .ok()
        .map(|g| {
            g.values()
                .filter(|e| thread_id.is_none_or(|tid| e.view.thread_id == tid))
                .map(|e| e.view.clone())
                .collect()
        })
        .unwrap_or_default()
}

pub fn respond_to_approval(approval_id: &str, decision: ApprovalDecision) -> Result<PendingApprovalView> {
    let entry = PENDING_APPROVALS
        .lock()
        .map_err(|_| anyhow::anyhow!("approval lock poisoned"))?
        .remove(approval_id);
    let Some(entry) = entry else {
        bail!("Approval request '{approval_id}' not found or already resolved");
    };
    if decision == ApprovalDecision::ApproveSession {
        record_session_tool_approval(&entry.view.thread_id, &entry.view.tool_name);
    }
    let view = entry.view.clone();
    let _ = entry.tx.send(decision);
    emit_event(
        "approval_resolved",
        json!({
            "approval_id": view.approval_id,
            "thread_id": view.thread_id,
            "tool_name": view.tool_name,
            "decision": decision,
        }),
    );
    Ok(view)
}

pub async fn request_user_approval(
    thread_id: &str,
    tool_name: &str,
    risk_level: &str,
    requires_hold_to_arm: bool,
    title: &str,
    reason: &str,
    preview: &str,
) -> ApprovalDecision {
    // Non-destructive tools already allowed for this session skip prompting
    if !requires_hold_to_arm && is_session_tool_approved(thread_id, tool_name) {
        return ApprovalDecision::ApproveSession;
    }

    let approval_id = format!("apr_{}", uuid::Uuid::new_v4().simple());
    let view = PendingApprovalView {
        approval_id: approval_id.clone(),
        thread_id: thread_id.to_string(),
        tool_name: tool_name.to_string(),
        risk_level: risk_level.to_string(),
        requires_hold_to_arm,
        title: title.to_string(),
        reason: reason.to_string(),
        preview: preview.chars().take(1600).collect(),
        created_at_ms: now_unix_ms(),
    };

    let (tx, mut rx) = oneshot::channel();
    if let Ok(mut g) = PENDING_APPROVALS.lock() {
        g.insert(approval_id.clone(), PendingApprovalEntry { view: view.clone(), tx });
    }
    emit_event("approval_request", serde_json::to_value(&view).unwrap_or_default());

    let deadline = tokio::time::Instant::now() + Duration::from_secs(300);
    loop {
        if is_interrupted() || is_thread_interrupted(thread_id) {
            if let Ok(mut g) = PENDING_APPROVALS.lock() {
                g.remove(&approval_id);
            }
            emit_event(
                "approval_resolved",
                json!({ "approval_id": approval_id, "thread_id": thread_id, "decision": "deny", "interrupted": true }),
            );
            return ApprovalDecision::Deny;
        }
        match tokio::time::timeout(Duration::from_millis(150), &mut rx).await {
            Ok(Ok(dec)) => return dec,
            Ok(Err(_)) => return ApprovalDecision::Deny,
            Err(_) => {
                if tokio::time::Instant::now() >= deadline {
                    if let Ok(mut g) = PENDING_APPROVALS.lock() {
                        g.remove(&approval_id);
                    }
                    emit_event(
                        "approval_resolved",
                        json!({ "approval_id": approval_id, "thread_id": thread_id, "decision": "deny", "timeout": true }),
                    );
                    return ApprovalDecision::Deny;
                }
            }
        }
    }
}

// =============================================================================
// Interactive Multi-Choice User Question (`ask_user_question`)
// =============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuestionOption {
    pub label: String,
    #[serde(default)]
    pub value: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub badge: String,
    #[serde(default)]
    pub recommended: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingQuestionView {
    pub question_id: String,
    pub thread_id: String,
    pub question: String,
    pub options: Vec<QuestionOption>,
    pub allow_multiple: bool,
    pub allow_custom: bool,
    #[serde(default)]
    pub kind: String, // "" | "media_model_picker"
    #[serde(default)]
    pub media_kind: String, // "" | "image" | "video"
    #[serde(default)]
    pub default_checkbox_label: String,
    pub created_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct QuestionAnswer {
    #[serde(default)]
    pub selected: Vec<String>,
    #[serde(default)]
    pub custom_text: String,
    #[serde(default)]
    pub dismissed: bool,
    #[serde(default)]
    pub remember_default: bool,
}

struct PendingQuestionEntry {
    view: PendingQuestionView,
    tx: oneshot::Sender<QuestionAnswer>,
}

static PENDING_QUESTIONS: LazyLock<Mutex<HashMap<String, PendingQuestionEntry>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

pub fn list_pending_questions(thread_id: Option<&str>) -> Vec<PendingQuestionView> {
    PENDING_QUESTIONS
        .lock()
        .ok()
        .map(|g| {
            g.values()
                .filter(|e| thread_id.is_none_or(|tid| e.view.thread_id == tid))
                .map(|e| e.view.clone())
                .collect()
        })
        .unwrap_or_default()
}

pub fn respond_to_question(question_id: &str, answer: QuestionAnswer) -> Result<PendingQuestionView> {
    let entry = PENDING_QUESTIONS
        .lock()
        .map_err(|_| anyhow::anyhow!("question lock poisoned"))?
        .remove(question_id);
    let Some(entry) = entry else {
        bail!("Question '{question_id}' not found or already answered");
    };
    let view = entry.view.clone();
    let _ = entry.tx.send(answer.clone());
    emit_event(
        "question_resolved",
        json!({
            "question_id": view.question_id,
            "thread_id": view.thread_id,
            "answer": answer,
        }),
    );
    Ok(view)
}

pub async fn ask_user_question_interactive(
    thread_id: &str,
    question: &str,
    options: Vec<QuestionOption>,
    allow_multiple: bool,
    allow_custom: bool,
) -> QuestionAnswer {
    ask_question_with_meta(
        thread_id,
        question,
        options,
        allow_multiple,
        allow_custom,
        "",
        "",
        "",
    )
    .await
}

pub async fn ask_media_model_choice(
    thread_id: &str,
    media_kind: &str,
    options: Vec<QuestionOption>,
) -> QuestionAnswer {
    let is_video = media_kind.eq_ignore_ascii_case("video");
    let prompt = if is_video {
        "어떤 영상 모델로 생성할까요?"
    } else {
        "어떤 이미지 모델로 생성할까요?"
    };
    ask_question_with_meta(
        thread_id,
        prompt,
        options,
        false,
        false,
        "media_model_picker",
        if is_video { "video" } else { "image" },
        "이 모델을 기본값으로 설정",
    )
    .await
}

async fn ask_question_with_meta(
    thread_id: &str,
    question: &str,
    options: Vec<QuestionOption>,
    allow_multiple: bool,
    allow_custom: bool,
    kind: &str,
    media_kind: &str,
    default_checkbox_label: &str,
) -> QuestionAnswer {
    let question_id = format!("qst_{}", uuid::Uuid::new_v4().simple());
    let view = PendingQuestionView {
        question_id: question_id.clone(),
        thread_id: thread_id.to_string(),
        question: question.trim().to_string(),
        options,
        allow_multiple,
        allow_custom,
        kind: kind.to_string(),
        media_kind: media_kind.to_string(),
        default_checkbox_label: default_checkbox_label.to_string(),
        created_at_ms: now_unix_ms(),
    };
    let (tx, mut rx) = oneshot::channel();
    if let Ok(mut g) = PENDING_QUESTIONS.lock() {
        g.insert(question_id.clone(), PendingQuestionEntry { view: view.clone(), tx });
    }
    emit_event("question_request", serde_json::to_value(&view).unwrap_or_default());

    let deadline = tokio::time::Instant::now() + Duration::from_secs(600);
    loop {
        if is_interrupted() || is_thread_interrupted(thread_id) {
            if let Ok(mut g) = PENDING_QUESTIONS.lock() {
                g.remove(&question_id);
            }
            return QuestionAnswer {
                dismissed: true,
                ..Default::default()
            };
        }
        match tokio::time::timeout(Duration::from_millis(150), &mut rx).await {
            Ok(Ok(ans)) => return ans,
            Ok(Err(_)) => {
                return QuestionAnswer {
                    dismissed: true,
                    ..Default::default()
                };
            }
            Err(_) => {
                if tokio::time::Instant::now() >= deadline {
                    if let Ok(mut g) = PENDING_QUESTIONS.lock() {
                        g.remove(&question_id);
                    }
                    return QuestionAnswer {
                        dismissed: true,
                        ..Default::default()
                    };
                }
            }
        }
    }
}

// =============================================================================
// Versioned Sandboxed Artifacts Store (`render_artifact`)
// =============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactVersion {
    pub version: usize,
    pub content: String,
    pub summary: String,
    pub created_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactRecord {
    pub id: String,
    pub thread_id: String,
    pub title: String,
    pub kind: String, // "html" | "svg" | "mermaid" | "markdown" | "code" | "diff"
    pub language: String,
    pub content: String,
    pub version: usize,
    pub versions: Vec<ArtifactVersion>,
    pub updated_at_ms: u64,
}

static THREAD_ARTIFACTS: LazyLock<Mutex<HashMap<String, Vec<ArtifactRecord>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

pub fn upsert_artifact(
    thread_id: &str,
    id_opt: Option<&str>,
    title: &str,
    kind: &str,
    language: &str,
    content: &str,
    summary: &str,
) -> ArtifactRecord {
    let clean_kind = match kind.trim().to_ascii_lowercase().as_str() {
        "html" | "widget" | "interactive" => "html",
        "svg" => "svg",
        "mermaid" | "diagram" => "mermaid",
        "markdown" | "md" | "report" => "markdown",
        "diff" | "patch" => "diff",
        _ => "code",
    }
    .to_string();
    let now = now_unix_ms();
    let artifact_id = id_opt
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("art_{}", &uuid::Uuid::new_v4().simple().to_string()[..10]));

    let mut guard = THREAD_ARTIFACTS.lock().unwrap_or_else(|e| e.into_inner());
    let list = guard.entry(thread_id.to_string()).or_default();

    let record = if let Some(existing) = list.iter_mut().find(|a| a.id == artifact_id) {
        let next_ver = existing.version + 1;
        existing.title = if title.trim().is_empty() {
            existing.title.clone()
        } else {
            title.trim().to_string()
        };
        existing.kind = clean_kind;
        if !language.trim().is_empty() {
            existing.language = language.trim().to_string();
        }
        existing.content = content.to_string();
        existing.version = next_ver;
        existing.updated_at_ms = now;
        existing.versions.push(ArtifactVersion {
            version: next_ver,
            content: content.to_string(),
            summary: summary.trim().to_string(),
            created_at_ms: now,
        });
        if existing.versions.len() > 20 {
            let drop_n = existing.versions.len() - 20;
            existing.versions.drain(0..drop_n);
        }
        existing.clone()
    } else {
        let rec = ArtifactRecord {
            id: artifact_id,
            thread_id: thread_id.to_string(),
            title: if title.trim().is_empty() {
                "Artifact".to_string()
            } else {
                title.trim().to_string()
            },
            kind: clean_kind,
            language: language.trim().to_string(),
            content: content.to_string(),
            version: 1,
            versions: vec![ArtifactVersion {
                version: 1,
                content: content.to_string(),
                summary: summary.trim().to_string(),
                created_at_ms: now,
            }],
            updated_at_ms: now,
        };
        list.push(rec.clone());
        if list.len() > 32 {
            list.remove(0);
        }
        rec
    };

    drop(guard);
    emit_event("artifact_updated", serde_json::to_value(&record).unwrap_or_default());
    record
}

pub fn list_thread_artifacts(thread_id: &str) -> Vec<ArtifactRecord> {
    THREAD_ARTIFACTS
        .lock()
        .ok()
        .and_then(|g| g.get(thread_id).cloned())
        .unwrap_or_default()
}

// =============================================================================
// Mid-Turn Live Steering Mailbox (`POST /api/chat/steer`)
// =============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SteerDirective {
    pub id: String,
    pub thread_id: String,
    pub message: String,
    pub created_at_ms: u64,
}

static STEER_MAILBOX: LazyLock<Mutex<HashMap<String, Vec<SteerDirective>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

pub fn push_thread_steer(thread_id: &str, message: &str) -> SteerDirective {
    let dir = SteerDirective {
        id: format!("str_{}", &uuid::Uuid::new_v4().simple().to_string()[..10]),
        thread_id: thread_id.to_string(),
        message: message.trim().to_string(),
        created_at_ms: now_unix_ms(),
    };
    if let Ok(mut g) = STEER_MAILBOX.lock() {
        let q = g.entry(thread_id.to_string()).or_default();
        q.push(dir.clone());
        if q.len() > 16 {
            q.remove(0);
        }
    }
    emit_event("steer_queued", serde_json::to_value(&dir).unwrap_or_default());
    dir
}

pub fn drain_thread_steers(thread_id: &str) -> Vec<SteerDirective> {
    let drained = STEER_MAILBOX
        .lock()
        .ok()
        .and_then(|mut g| g.remove(thread_id))
        .unwrap_or_default();
    if !drained.is_empty() {
        emit_event(
            "steer_applied",
            json!({
                "thread_id": thread_id,
                "count": drained.len(),
                "steer_ids": drained.iter().map(|d| d.id.as_str()).collect::<Vec<_>>(),
                "messages": drained.iter().map(|d| d.message.as_str()).collect::<Vec<_>>(),
            }),
        );
    }
    drained
}

pub fn clear_thread_steers(thread_id: &str) -> usize {
    STEER_MAILBOX
        .lock()
        .ok()
        .and_then(|mut g| g.remove(thread_id).map(|v| v.len()))
        .unwrap_or(0)
}

pub fn cancel_pending_interactions_for_thread(thread_id: &str) {
    let clean = thread_id.trim();
    if clean.is_empty() {
        return;
    }
    let removed_approvals: Vec<PendingApprovalEntry> = PENDING_APPROVALS
        .lock()
        .map(|mut g| {
            let ids: Vec<String> = g
                .iter()
                .filter(|(_, e)| e.view.thread_id == clean)
                .map(|(k, _)| k.clone())
                .collect();
            ids.into_iter().filter_map(|id| g.remove(&id)).collect()
        })
        .unwrap_or_default();
    for entry in removed_approvals {
        let view = entry.view;
        let _ = entry.tx.send(ApprovalDecision::Deny);
        emit_event(
            "approval_resolved",
            json!({
                "approval_id": view.approval_id,
                "thread_id": view.thread_id,
                "tool_name": view.tool_name,
                "decision": "deny",
                "interrupted": true,
            }),
        );
    }

    let removed_questions: Vec<PendingQuestionEntry> = PENDING_QUESTIONS
        .lock()
        .map(|mut g| {
            let ids: Vec<String> = g
                .iter()
                .filter(|(_, e)| e.view.thread_id == clean)
                .map(|(k, _)| k.clone())
                .collect();
            ids.into_iter().filter_map(|id| g.remove(&id)).collect()
        })
        .unwrap_or_default();
    for entry in removed_questions {
        let view = entry.view;
        let ans = QuestionAnswer {
            dismissed: true,
            ..Default::default()
        };
        let _ = entry.tx.send(ans.clone());
        emit_event(
            "question_resolved",
            json!({
                "question_id": view.question_id,
                "thread_id": view.thread_id,
                "answer": ans,
                "interrupted": true,
            }),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plan_artifact_versioning_and_steer_roundtrip() {
        let tid = "thread-interactive-test";
        let plan = set_thread_plan(
            tid,
            "Build AllUse",
            vec![
                PlanStep {
                    title: "Audit backend".to_string(),
                    status: "completed".to_string(),
                    detail: String::new(),
                },
                PlanStep {
                    title: "Ship UI".to_string(),
                    status: "running".to_string(),
                    detail: "Modular ES".to_string(),
                },
            ],
        );
        assert_eq!(plan.steps[0].status, "done");
        assert_eq!(plan.steps[1].status, "in_progress");
        assert_eq!(get_thread_plan(tid).unwrap().steps.len(), 2);

        let a1 = upsert_artifact(tid, Some("art-ui"), "Dashboard", "html", "html", "<h1>v1</h1>", "init");
        assert_eq!(a1.version, 1);
        let a2 = upsert_artifact(tid, Some("art-ui"), "Dashboard", "html", "html", "<h1>v2</h1>", "refined");
        assert_eq!(a2.version, 2);
        assert_eq!(a2.versions.len(), 2);

        push_thread_steer(tid, "Focus on mobile viewport too");
        let drained = drain_thread_steers(tid);
        assert_eq!(drained.len(), 1);
        assert!(drain_thread_steers(tid).is_empty());
    }

    #[tokio::test]
    async fn approval_gate_and_question_oneshot_resolve_cleanly() {
        let tid = "thread-oneshot-test";
        let ask_task = tokio::spawn(async move {
            request_user_approval(
                tid,
                "shell_exec",
                "destructive",
                true,
                "Delete temp dir",
                "Recursive removal",
                "rm -rf ./tmp",
            )
            .await
        });

        tokio::time::sleep(Duration::from_millis(30)).await;
        let pending = list_pending_approvals(Some(tid));
        assert_eq!(pending.len(), 1);
        assert!(pending[0].requires_hold_to_arm);
        respond_to_approval(&pending[0].approval_id, ApprovalDecision::ApproveOnce).unwrap();
        let dec = ask_task.await.unwrap();
        assert_eq!(dec, ApprovalDecision::ApproveOnce);
    }
}
