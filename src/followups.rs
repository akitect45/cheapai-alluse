//! Post-Turn Smart Follow-Up Suggestion Generator (`src/followups.rs`).
//!
//! Produces 2-3 contextual, zero-latency next-action chips strictly after high-signal
//! completed turns (code edits, web/browser research, artifact creation, structured
//! multi-step plans, or substantive shell executions), avoiding noise on short replies,
//! plain chat, read-only lookups, or clarifying questions.

use serde::{Deserialize, Serialize};

const MIN_NON_ACTION_REPLY_CHARS: usize = 40;
const MIN_STRUCTURED_PLAN_CHARS: usize = 120;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FollowupSuggestion {
    pub label: String,
    pub prompt: String,
    pub category: String, // "verify" | "inspect" | "build" | "browser" | "memory"
}

fn ends_with_question(text: &str) -> bool {
    let Some(last_line) = text
        .lines()
        .rev()
        .map(str::trim)
        .find(|line| !line.is_empty())
    else {
        return false;
    };

    let cleaned = last_line.trim_end_matches(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '*' | '_' | '`' | '"' | '\'' | '”' | '’' | ')' | ']' | '」' | '』'
            )
    });

    cleaned.ends_with('?') || cleaned.ends_with('？')
}

/// Generates 2-3 crisp contextual follow-up suggestions tailored to high-signal tools
/// or structured multi-step plans produced in the just-finished turn.
/// Returns an empty `Vec` for empty/short replies, clarifying questions, or plain chat.
pub fn generate_followup_suggestions(
    user_prompt: &str,
    assistant_text: &str,
    tools_used: &[String],
    lang: &str,
) -> Vec<FollowupSuggestion> {
    let trimmed_reply = assistant_text.trim();
    if trimmed_reply.is_empty() {
        return Vec::new();
    }

    let is_en = lang.trim().eq_ignore_ascii_case("en");
    let low_prompt = user_prompt.to_ascii_lowercase();
    let low_reply = trimmed_reply.to_ascii_lowercase();
    let reply_char_count = trimmed_reply.chars().count();

    let mut edited_code = false;
    let mut ran_shell = false;
    let mut used_browser = false;
    let mut searched_web = false;
    let mut created_artifact = false;

    for t in tools_used {
        let n = t.to_ascii_lowercase();
        if n.contains("edit") || n.contains("write") || n.contains("patch") {
            edited_code = true;
        }
        if n.contains("shell") || n.contains("exec") {
            ran_shell = true;
        }
        if n.starts_with("browser_") {
            used_browser = true;
        }
        if n == "web_search" || n == "web_fetch" {
            searched_web = true;
        }
        if n == "render_artifact" {
            created_artifact = true;
        }
    }

    // Concrete completed deliverables (file edit / research / artifact) remain eligible
    // even with concise summaries or a trailing confirmation question.
    let completed_concrete_work = edited_code || used_browser || searched_web || created_artifact;

    if !completed_concrete_work {
        if reply_char_count < MIN_NON_ACTION_REPLY_CHARS {
            return Vec::new();
        }
        if ends_with_question(trimmed_reply) {
            return Vec::new();
        }
    }

    let mut chips: Vec<FollowupSuggestion> = Vec::new();

    if edited_code {
        if is_en {
            chips.push(FollowupSuggestion {
                label: "Run tests & verify".into(),
                prompt: "Run the relevant build checks and tests for the changes we just made and report any issues.".into(),
                category: "verify".into(),
            });
            chips.push(FollowupSuggestion {
                label: "Review diff summary".into(),
                prompt: "Summarize the exact diff of our changes and check for edge cases or regressions.".into(),
                category: "inspect".into(),
            });
            chips.push(FollowupSuggestion {
                label: "Atomic Git commit".into(),
                prompt: "Stage and create a clean atomic git commit for these verified changes.".into(),
                category: "build".into(),
            });
        } else {
            chips.push(FollowupSuggestion {
                label: "빌드 · 테스트 검증".into(),
                prompt: "방금 수정한 내용에 대해 빌드와 관련 테스트를 실행해 이상 없는지 검증해줘.".into(),
                category: "verify".into(),
            });
            chips.push(FollowupSuggestion {
                label: "변경 Diff · 에지케이스 점검".into(),
                prompt: "방금 변경된 파일들의 핵심 Diff와 놓친 에지케이스가 있는지 꼼꼼히 리뷰해줘.".into(),
                category: "inspect".into(),
            });
            chips.push(FollowupSuggestion {
                label: "원자적 커밋 생성".into(),
                prompt: "검증된 변경사항을 논리적 단위로 깔끔하게 원자적 커밋해줘.".into(),
                category: "build".into(),
            });
        }
        return chips;
    }

    if used_browser || searched_web {
        if is_en {
            chips.push(FollowupSuggestion {
                label: "Compare in a table".into(),
                prompt: "Synthesize these findings into a crisp comparison table with direct source links.".into(),
                category: "inspect".into(),
            });
            chips.push(FollowupSuggestion {
                label: "Render visual report".into(),
                prompt: "Turn these findings into an interactive HTML visual report artifact.".into(),
                category: "build".into(),
            });
            chips.push(FollowupSuggestion {
                label: "Save key facts to memory".into(),
                prompt: "/memorize Save the key takeaways from this research to long-term memory.".into(),
                category: "memory".into(),
            });
        } else {
            chips.push(FollowupSuggestion {
                label: "핵심 비교표로 정리".into(),
                prompt: "방금 조사한 내용을 근거 링크와 함께 한눈에 보기 좋은 비교표로 정리해줘.".into(),
                category: "inspect".into(),
            });
            chips.push(FollowupSuggestion {
                label: "인터랙티브 리포트 생성".into(),
                prompt: "조사 결과를 시각적으로 깔끔한 인터랙티브 HTML 아티팩트 보고서로 만들어줘.".into(),
                category: "build".into(),
            });
            chips.push(FollowupSuggestion {
                label: "장기 메모리에 저장".into(),
                prompt: "/memorize 이번 조사에서 확인한 핵심 사실들을 장기 메모리에 정리해줘.".into(),
                category: "memory".into(),
            });
        }
        return chips;
    }

    if created_artifact {
        if is_en {
            chips.push(FollowupSuggestion {
                label: "Refine visual polish".into(),
                prompt: "Elevate the visual hierarchy, typography, and interactive polish of this artifact.".into(),
                category: "build".into(),
            });
            chips.push(FollowupSuggestion {
                label: "Add interactive controls".into(),
                prompt: "Add live filters or interactive state controls to the artifact.".into(),
                category: "build".into(),
            });
            chips.push(FollowupSuggestion {
                label: "Export summary".into(),
                prompt: "Write a concise executive summary accompanying this artifact.".into(),
                category: "inspect".into(),
            });
        } else {
            chips.push(FollowupSuggestion {
                label: "시각적 디테일 고급화".into(),
                prompt: "방금 만든 아티팩트의 타이포그래피, 여백, 인터랙션을 한 단계 더 고급화해줘.".into(),
                category: "build".into(),
            });
            chips.push(FollowupSuggestion {
                label: "인터랙티브 필터 추가".into(),
                prompt: "아티팩트 안에서 직접 필터링하거나 수치를 조작할 수 있게 기능을 보강해줘.".into(),
                category: "build".into(),
            });
            chips.push(FollowupSuggestion {
                label: "핵심 요약본 작성".into(),
                prompt: "이 아티팩트 내용을 3줄 핵심 요약으로 정리해줘.".into(),
                category: "inspect".into(),
            });
        }
        return chips;
    }

    let has_numbered_steps = (trimmed_reply.contains("1.") && trimmed_reply.contains("2."))
        || (trimmed_reply.contains("1)") && trimmed_reply.contains("2)"));
    let has_explicit_plan_heading = low_reply.contains("## 계획")
        || low_reply.contains("## plan")
        || low_reply.contains("실행 계획")
        || low_reply.contains("단계별 계획")
        || low_reply.contains("action plan")
        || low_reply.contains("implementation plan");
    let has_plan_structure = has_numbered_steps
        || trimmed_reply.contains("\n- ")
        || trimmed_reply.contains("\n• ")
        || low_reply.contains("step 1")
        || low_reply.contains("phase 1")
        || trimmed_reply.contains("1단계");
    let is_structured_plan = (has_numbered_steps && reply_char_count >= MIN_STRUCTURED_PLAN_CHARS)
        || ((low_prompt.contains("계획") || low_prompt.contains("plan") || has_explicit_plan_heading)
            && has_plan_structure
            && reply_char_count >= MIN_STRUCTURED_PLAN_CHARS);

    if is_structured_plan {
        if is_en {
            chips.push(FollowupSuggestion {
                label: "Execute this plan".into(),
                prompt: "Proceed with executing this plan step by step and verify each milestone.".into(),
                category: "build".into(),
            });
            chips.push(FollowupSuggestion {
                label: "Stress-test risks".into(),
                prompt: "Critique the top 3 failure modes or edge cases in this plan before executing.".into(),
                category: "inspect".into(),
            });
            chips.push(FollowupSuggestion {
                label: "Visualize architecture".into(),
                prompt: "Render a clear interactive diagram artifact illustrating this architecture.".into(),
                category: "build".into(),
            });
        } else {
            chips.push(FollowupSuggestion {
                label: "이 계획대로 바로 실행".into(),
                prompt: "제시한 계획대로 단계별로 구현을 진행하고 각 단계마다 검증해줘.".into(),
                category: "build".into(),
            });
            chips.push(FollowupSuggestion {
                label: "리스크 · 반례 점검".into(),
                prompt: "실행 전에 이 계획에서 가장 치명적인 리스크나 에지케이스 3가지를 먼저 짚어줘.".into(),
                category: "inspect".into(),
            });
            chips.push(FollowupSuggestion {
                label: "구조 다이어그램 생성".into(),
                prompt: "이 아키텍처 흐름을 한눈에 볼 수 있는 다이어그램 아티팩트로 그려줘.".into(),
                category: "build".into(),
            });
        }
        return chips;
    }

    if ran_shell {
        if is_en {
            chips.push(FollowupSuggestion {
                label: "Diagnose root cause".into(),
                prompt: "Explain the root cause of the command output and propose the cleanest fix.".into(),
                category: "inspect".into(),
            });
            chips.push(FollowupSuggestion {
                label: "Apply fix & re-run".into(),
                prompt: "Apply the fix and re-run the command to verify it passes cleanly.".into(),
                category: "verify".into(),
            });
        } else {
            chips.push(FollowupSuggestion {
                label: "원인 분석 · 해결책 제안".into(),
                prompt: "방금 실행 결과의 핵심 원인을 정리하고 가장 깔끔한 해결 방법을 제안해줘.".into(),
                category: "inspect".into(),
            });
            chips.push(FollowupSuggestion {
                label: "수정 후 재검증".into(),
                prompt: "문제를 수정하고 동일 명령을 다시 실행해서 깔끔히 통과하는지 확인해줘.".into(),
                category: "verify".into(),
            });
        }
        return chips;
    }

    // No default fallback chips for plain conversation or read-only lookups.
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_code_verification_chips_after_file_edits() {
        let chips = generate_followup_suggestions(
            "Fix bug in server.rs",
            "Updated server.rs.",
            &["fs_read_file".into(), "fs_edit_file".into()],
            "ko",
        );
        assert_eq!(chips.len(), 3);
        assert!(chips[0].label.contains("테스트"));
        assert!(!chips[0].prompt.is_empty());
        assert!(!chips[0].category.is_empty());
    }

    #[test]
    fn generates_research_chips_after_browser_or_web_tools() {
        let chips = generate_followup_suggestions(
            "Compare frameworks",
            "Here are findings",
            &["web_search".into()],
            "en",
        );
        assert_eq!(chips.len(), 3);
        assert!(chips[0].label.contains("table"));
    }

    #[test]
    fn returns_empty_for_empty_or_short_plain_chat() {
        assert!(generate_followup_suggestions("안녕", "", &[], "ko").is_empty());
        assert!(generate_followup_suggestions("안녕", "안녕하세요! 무엇을 도와드릴까요?", &[], "ko").is_empty());
        assert!(generate_followup_suggestions("확인", "네, 확인했습니다.", &[], "ko").is_empty());
    }

    #[test]
    fn returns_empty_for_general_chat_and_readonly_inspection() {
        let long_chat = "이 프로젝트는 Rust 백엔드와 모듈형 Vanilla JS 프론트엔드로 구성되어 있으며, 로컬 HTTP 서버와 SSE 스트림을 통해 실시간으로 통신합니다.";
        assert!(generate_followup_suggestions("구조 설명해줘", long_chat, &[], "ko").is_empty());
        assert!(generate_followup_suggestions(
            "app.js 읽어줘",
            long_chat,
            &["fs_read_file".into(), "fs_search_files".into()],
            "ko"
        )
        .is_empty());
    }

    #[test]
    fn returns_empty_when_reply_ends_with_clarifying_question() {
        let long_question = "현재 설정 파일과 빌드 구성을 확인했습니다. 개발 서버 포트 변경과 프로덕션 환경 변수 분리를 함께 진행할 수 있습니다. 어느 옵션으로 진행할까요?";
        assert!(generate_followup_suggestions("설정 확인해줘", long_question, &["shell_exec".into()], "ko").is_empty());

        let fullwidth_question = "실행 계획 초안을 정리하기 전에 대상 브랜치와 배포 범위를 먼저 확정해야 합니다. 먼저 어떤 저장소부터 착수하시겠습니까？";
        assert!(generate_followup_suggestions("계획 세워줘", fullwidth_question, &[], "ko").is_empty());

        let markdown_wrapped_question = "로그를 분석해 보니 포트 충돌과 캐시 만료 두 가지 원인이 보입니다. **먼저 어떤 항목을 해결할까요?**\n\n";
        assert!(generate_followup_suggestions("로그 분석", markdown_wrapped_question, &["shell_exec".into()], "ko").is_empty());
    }

    #[test]
    fn keeps_chips_for_concrete_work_even_with_trailing_question() {
        let chips = generate_followup_suggestions(
            "카드 컴포넌트 수정해줘",
            "cards.js에서 Follow-up 객체 정규화를 반영했습니다. 바로 빌드 테스트를 실행할까요?",
            &["fs_edit_file".into()],
            "ko",
        );
        assert_eq!(chips.len(), 3);
        assert!(chips[0].label.contains("검증"));
    }

    #[test]
    fn generates_plan_chips_only_for_structured_multistep_plans() {
        let short_plan = "1. 파일 읽기 2. 테스트 실행";
        assert!(generate_followup_suggestions("계획 짜줘", short_plan, &[], "ko").is_empty());

        let detailed_plan = "구현 계획은 다음과 같습니다.\n1. 백엔드 후속 제안 필터링 로직을 보강해 단순 대화와 되묻기 턴에는 제안 칩을 숨깁니다.\n2. 프론트엔드 카드 컴포넌트에서 객체 및 문자열 형식을 안전하게 정규화해 라벨과 프롬프트를 분리 렌더링합니다.\n3. 단위 테스트와 격리 프리뷰 검증을 마친 뒤 원자적으로 커밋합니다.";
        let chips = generate_followup_suggestions("계획 정리해줘", detailed_plan, &[], "ko");
        assert_eq!(chips.len(), 3);
        assert!(chips[0].label.contains("계획"));
    }

    #[test]
    fn generates_shell_chips_for_substantive_shell_turns() {
        let output = "cargo test 실행 결과 2개 단위 테스트에서 경계값 불일치가 발생했으며, 관련 모듈의 입력 정규화 경로에서 오류가 재현되었습니다.";
        let chips = generate_followup_suggestions("테스트 돌려줘", output, &["shell_exec".into()], "ko");
        assert_eq!(chips.len(), 2);
        assert!(chips[0].label.contains("원인"));
    }
}
