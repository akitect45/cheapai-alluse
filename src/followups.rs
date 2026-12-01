//! Post-Turn Smart Follow-Up Suggestion Generator (`src/followups.rs`).
//!
//! Inspired by Aside Browser's `PromptSuggestionGenerator`: produces 2-3 contextual,
//! zero-latency next-action chips after every completed turn so the user can drive
//! multi-step agent workflows with a single click.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FollowupSuggestion {
    pub label: String,
    pub prompt: String,
    pub category: String, // "verify" | "inspect" | "build" | "browser" | "memory"
}

/// Generates 3 crisp contextual follow-up suggestions tailored to the tools used and
/// the content produced in the just-finished turn.
pub fn generate_followup_suggestions(
    user_prompt: &str,
    assistant_text: &str,
    tools_used: &[String],
    lang: &str,
) -> Vec<FollowupSuggestion> {
    let is_en = lang.trim().eq_ignore_ascii_case("en");
    let low_prompt = user_prompt.to_ascii_lowercase();
    let low_reply = assistant_text.to_ascii_lowercase();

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

    if low_prompt.contains("계획") || low_prompt.contains("plan") || low_reply.contains("1.") && low_reply.contains("2.") {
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

    // Default crisp conversation follow-ups
    if is_en {
        vec![
            FollowupSuggestion {
                label: "Go deeper".into(),
                prompt: "Dive deeper into the most critical detail here with concrete examples.".into(),
                category: "inspect".into(),
            },
            FollowupSuggestion {
                label: "Visualize as artifact".into(),
                prompt: "Create a clean interactive visual summary artifact for this topic.".into(),
                category: "build".into(),
            },
            FollowupSuggestion {
                label: "Turn into action plan".into(),
                prompt: "Break this down into an executable step-by-step checklist.".into(),
                category: "verify".into(),
            },
        ]
    } else {
        vec![
            FollowupSuggestion {
                label: "핵심 심화 분석".into(),
                prompt: "방금 내용 중 가장 중요한 핵심을 구체적인 예시와 함께 더 깊이 설명해줘.".into(),
                category: "inspect".into(),
            },
            FollowupSuggestion {
                label: "시각 아티팩트로 정리".into(),
                prompt: "이 내용을 한눈에 보기 좋은 인터랙티브 시각 아티팩트로 만들어줘.".into(),
                category: "build".into(),
            },
            FollowupSuggestion {
                label: "실행 체크리스트화".into(),
                prompt: "바로 실행할 수 있는 단계별 체크리스트로 정리해줘.".into(),
                category: "verify".into(),
            },
        ]
    }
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
}
