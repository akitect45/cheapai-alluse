//! Surgical Code Reading & Editing Engine (`src/file_edit.rs`).
//!
//! Synthesizes precision code intelligence from:
//! - Grok Build (`hashline_edit`) & Cheapai IDE (`L<line>#<4hex>` anchors + `CompressedFileOutline`):
//!   content-hashed line anchors that prevent line-drift corruption and structural file outlines
//!   that let agents inspect huge files in a fraction of the tokens.
//! - ChatGPT Codex (`apply-patch/src/seek_sequence.rs`): CRLF/LF-preserving sequence matching
//!   with unified diff generation for live UI diff previews.

use anyhow::{Result, bail};
use serde::Serialize;

/// Computes a deterministic 4-hex content hash for a single source line (trimmed).
pub fn line_hash_4hex(line: &str) -> String {
    let trimmed = line.trim();
    let mut h: u32 = 0x811c_9dc5;
    for b in trimmed.as_bytes() {
        h ^= u32::from(*b);
        h = h.wrapping_mul(0x0100_0193);
    }
    let folded = ((h >> 16) ^ (h & 0xffff)) as u16;
    format!("{folded:04x}")
}

/// Formats a 1-based inclusive line slice of `content` with `L<line>#<4hex> | ` anchors.
pub fn format_with_hashlines(content: &str, start_line: usize, end_line: usize) -> String {
    let lines: Vec<&str> = content.lines().collect();
    if lines.is_empty() {
        return String::new();
    }
    let s = start_line.max(1).min(lines.len());
    let e = end_line.max(s).min(lines.len());
    let mut out = String::new();
    for idx in (s - 1)..e {
        let line_no = idx + 1;
        let text = lines[idx];
        let hash = line_hash_4hex(text);
        out.push_str(&format!("L{line_no}#{hash} | {text}\n"));
    }
    out
}

/// Builds a compressed structural outline (`CompressedFileOutline`) showing key symbols
/// (functions, structs, enums, traits, impls, classes, exports, sections) with exact
/// `L<line>#<4hex>` anchors so agents can navigate large files before reading specific ranges.
pub fn build_compressed_file_outline(path_hint: &str, content: &str) -> String {
    let lines: Vec<&str> = content.lines().collect();
    let total = lines.len();
    let ext = std::path::Path::new(path_hint)
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    let mut entries: Vec<String> = Vec::new();

    for (idx, raw) in lines.iter().enumerate() {
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("//")
            || trimmed.starts_with('#') && ext != "md"
            || trimmed.starts_with("/*")
            || trimmed.starts_with('*')
        {
            continue;
        }
        let indent = raw.chars().take_while(|c| *c == ' ' || *c == '\t').count();
        let is_symbol = match ext.as_str() {
            "rs" => {
                indent <= 4
                    && (trimmed.starts_with("pub fn ")
                        || trimmed.starts_with("pub async fn ")
                        || trimmed.starts_with("pub(crate) fn ")
                        || trimmed.starts_with("pub(crate) async fn ")
                        || trimmed.starts_with("fn ")
                        || trimmed.starts_with("async fn ")
                        || trimmed.starts_with("pub struct ")
                        || trimmed.starts_with("struct ")
                        || trimmed.starts_with("pub enum ")
                        || trimmed.starts_with("enum ")
                        || trimmed.starts_with("pub trait ")
                        || trimmed.starts_with("trait ")
                        || trimmed.starts_with("impl ")
                        || trimmed.starts_with("impl<")
                        || trimmed.starts_with("pub mod ")
                        || trimmed.starts_with("mod ")
                        || trimmed.starts_with("pub const "))
            }
            "js" | "mjs" | "cjs" | "ts" | "tsx" | "jsx" => {
                indent <= 4
                    && (trimmed.starts_with("export ")
                        || trimmed.starts_with("function ")
                        || trimmed.starts_with("async function ")
                        || trimmed.starts_with("class ")
                        || trimmed.starts_with("interface ")
                        || trimmed.starts_with("type ")
                        || (trimmed.starts_with("const ") && trimmed.contains("=>")))
            }
            "py" => {
                indent <= 4
                    && (trimmed.starts_with("def ")
                        || trimmed.starts_with("async def ")
                        || trimmed.starts_with("class "))
            }
            "go" => trimmed.starts_with("func ") || trimmed.starts_with("type "),
            "md" => trimmed.starts_with("# ") || trimmed.starts_with("## ") || trimmed.starts_with("### "),
            "html" | "htm" => {
                trimmed.starts_with("<header")
                    || trimmed.starts_with("<main")
                    || trimmed.starts_with("<aside")
                    || trimmed.starts_with("<section")
                    || trimmed.starts_with("<footer")
                    || trimmed.starts_with("<script")
                    || trimmed.starts_with("function ")
                    || trimmed.starts_with("async function ")
            }
            "css" => {
                indent == 0
                    && (trimmed.starts_with(":root")
                        || trimmed.starts_with("@media")
                        || trimmed.starts_with("@keyframes")
                        || trimmed.starts_with("/* ==="))
            }
            _ => {
                indent == 0
                    && (trimmed.starts_with("fn ")
                        || trimmed.starts_with("pub fn ")
                        || trimmed.starts_with("function ")
                        || trimmed.starts_with("class ")
                        || trimmed.starts_with("def "))
            }
        };

        if is_symbol {
            let line_no = idx + 1;
            let hash = line_hash_4hex(raw);
            let sig: String = trimmed.chars().take(110).collect();
            entries.push(format!("L{line_no}#{hash} | {sig}"));
            if entries.len() >= 220 {
                entries.push(format!("... (outline truncated at 220 symbols; total {total} lines)"));
                break;
            }
        }
    }

    if entries.is_empty() {
        format!(
            "[CompressedFileOutline: {path_hint} ({total} lines) — no top-level symbols detected; use start_line/end_line to inspect]"
        )
    } else {
        format!(
            "[CompressedFileOutline: {path_hint} ({total} lines, {} symbols)]\n{}",
            entries.len(),
            entries.join("\n")
        )
    }
}

/// Parses an anchor token like `"L120#a4f9"` or `"120#a4f9"` into `(1-based line, 4-hex hash)`.
pub fn parse_hashline_anchor(raw: &str) -> Result<(usize, String)> {
    let clean = raw.trim().trim_start_matches(['L', 'l']);
    let Some((line_part, hash_part)) = clean.split_once('#') else {
        bail!("Invalid hashline anchor '{raw}': expected format 'L<line>#<4hex>'");
    };
    let line_no = line_part
        .trim()
        .parse::<usize>()
        .map_err(|_| anyhow::anyhow!("Invalid line number in hashline anchor '{raw}'"))?;
    let hash = hash_part.trim().to_ascii_lowercase();
    if line_no == 0 || hash.len() != 4 || !hash.chars().all(|c| c.is_ascii_hexdigit()) {
        bail!("Invalid hashline anchor '{raw}': expected 1-based line and 4 hex chars");
    }
    Ok((line_no, hash))
}

#[derive(Debug, Clone, Serialize)]
pub struct EditPatchOutcome {
    pub updated_content: String,
    pub match_strategy: String,
    pub replacements: usize,
    pub unified_diff: String,
    pub preserved_crlf: bool,
}

fn detect_crlf(content: &str) -> bool {
    content.contains("\r\n")
}

/// Builds a compact unified diff snippet between `before` and `after` (capped for UI display).
pub fn build_unified_diff(path_label: &str, before: &str, after: &str) -> String {
    let old_lines: Vec<&str> = before.lines().collect();
    let new_lines: Vec<&str> = after.lines().collect();

    let mut prefix = 0usize;
    while prefix < old_lines.len()
        && prefix < new_lines.len()
        && old_lines[prefix] == new_lines[prefix]
    {
        prefix += 1;
    }

    let mut old_end = old_lines.len();
    let mut new_end = new_lines.len();
    while old_end > prefix
        && new_end > prefix
        && old_lines[old_end - 1] == new_lines[new_end - 1]
    {
        old_end -= 1;
        new_end -= 1;
    }

    if prefix == old_end && prefix == new_end {
        return String::new();
    }

    let ctx_start = prefix.saturating_sub(2);
    let old_ctx_end = (old_end + 2).min(old_lines.len());
    let new_ctx_end = (new_end + 2).min(new_lines.len());

    let mut out = format!(
        "--- a/{path_label}\n+++ b/{path_label}\n@@ -{},{} +{},{} @@\n",
        ctx_start + 1,
        old_ctx_end - ctx_start,
        ctx_start + 1,
        new_ctx_end - ctx_start
    );

    let mut emitted = 0usize;
    const MAX_DIFF_LINES: usize = 80;

    for line in &old_lines[ctx_start..prefix] {
        if emitted >= MAX_DIFF_LINES {
            break;
        }
        out.push_str(&format!(" {line}\n"));
        emitted += 1;
    }
    for line in &old_lines[prefix..old_end] {
        if emitted >= MAX_DIFF_LINES {
            break;
        }
        out.push_str(&format!("-{line}\n"));
        emitted += 1;
    }
    for line in &new_lines[prefix..new_end] {
        if emitted >= MAX_DIFF_LINES {
            break;
        }
        out.push_str(&format!("+{line}\n"));
        emitted += 1;
    }
    for line in &old_lines[old_end..old_ctx_end] {
        if emitted >= MAX_DIFF_LINES {
            break;
        }
        out.push_str(&format!(" {line}\n"));
        emitted += 1;
    }
    if emitted >= MAX_DIFF_LINES {
        out.push_str("... (diff truncated)\n");
    }
    out
}

/// Applies a content-hash verified line-range replacement (`L<line>#<4hex>`).
/// Automatically compensates for small line drift (±12 lines) when both start/end hashes
/// match uniquely at an offset, and refuses to corrupt the file on hash mismatch.
pub fn apply_hashline_edit(
    path_label: &str,
    content: &str,
    start_anchor: &str,
    end_anchor: Option<&str>,
    replacement: &str,
) -> Result<EditPatchOutcome> {
    let (start_line, start_hash) = parse_hashline_anchor(start_anchor)?;
    let (end_line, end_hash) = match end_anchor {
        Some(ea) if !ea.trim().is_empty() => parse_hashline_anchor(ea)?,
        _ => (start_line, start_hash.clone()),
    };
    if end_line < start_line {
        bail!("end_anchor line ({end_line}) cannot precede start_anchor line ({start_line})");
    }

    let crlf = detect_crlf(content);
    let eol = if crlf { "\r\n" } else { "\n" };
    let had_trailing_nl = content.ends_with('\n');
    let lines: Vec<&str> = content.lines().collect();
    if lines.is_empty() {
        bail!("Cannot apply hashline edit to an empty file");
    }

    let span = end_line - start_line;
    let mut resolved_start: Option<usize> = None;
    let mut strategy = "hashline_exact";

    // Check exact position first
    if start_line >= 1 && end_line <= lines.len() {
        let s_ok = line_hash_4hex(lines[start_line - 1]) == start_hash;
        let e_ok = line_hash_4hex(lines[end_line - 1]) == end_hash;
        if s_ok && e_ok {
            resolved_start = Some(start_line - 1);
        }
    }

    // Drift recovery window (±12 lines) if line numbers shifted slightly
    if resolved_start.is_none() {
        let mut candidates: Vec<usize> = Vec::new();
        let min_i = start_line.saturating_sub(13);
        let max_i = (start_line + 12).min(lines.len());
        for cand_s in min_i..max_i {
            let cand_e = cand_s + span;
            if cand_e < lines.len()
                && line_hash_4hex(lines[cand_s]) == start_hash
                && line_hash_4hex(lines[cand_e]) == end_hash
            {
                candidates.push(cand_s);
            }
        }
        if candidates.len() == 1 {
            resolved_start = Some(candidates[0]);
            strategy = "hashline_drift_recovered";
        }
    }

    let Some(s_idx) = resolved_start else {
        let ctx_s = start_line.saturating_sub(3).max(1);
        let ctx_e = (end_line + 3).min(lines.len());
        let nearby = format_with_hashlines(content, ctx_s, ctx_e);
        bail!(
            "Hashline mismatch for {start_anchor}..{}. Re-read current lines:\n{nearby}",
            end_anchor.unwrap_or(start_anchor)
        );
    };

    let e_idx = s_idx + span;
    let mut new_lines: Vec<String> = Vec::with_capacity(lines.len() + 8);
    for l in &lines[..s_idx] {
        new_lines.push((*l).to_string());
    }
    if !replacement.is_empty() {
        for rl in replacement.replace("\r\n", "\n").split('\n') {
            new_lines.push(rl.to_string());
        }
    }
    for l in &lines[(e_idx + 1)..] {
        new_lines.push((*l).to_string());
    }

    let mut updated = new_lines.join(eol);
    if had_trailing_nl && !updated.ends_with('\n') {
        updated.push_str(eol);
    }
    let unified_diff = build_unified_diff(path_label, content, &updated);

    Ok(EditPatchOutcome {
        updated_content: updated,
        match_strategy: strategy.to_string(),
        replacements: 1,
        unified_diff,
        preserved_crlf: crlf,
    })
}

/// Applies a 3-tier search-and-replace patch:
/// 1. Exact byte match.
/// 2. Line-ending normalized match (preserving original CRLF vs LF).
/// 3. Trailing-whitespace-tolerant line sequence match (Codex `seek_sequence` pattern).
pub fn apply_resilient_replace(
    path_label: &str,
    content: &str,
    old_text: &str,
    new_text: &str,
    replace_all: bool,
) -> Result<EditPatchOutcome> {
    if old_text.is_empty() {
        bail!("old_text must not be empty");
    }
    let crlf = detect_crlf(content);
    let eol = if crlf { "\r\n" } else { "\n" };

    // Tier 1: Exact match
    let exact_matches = content.matches(old_text).count();
    if exact_matches > 0 {
        if !replace_all && exact_matches > 1 {
            bail!(
                "old_text matched {exact_matches} times; pass replace_all=true or include more surrounding context"
            );
        }
        let updated = if replace_all {
            content.replace(old_text, new_text)
        } else {
            content.replacen(old_text, new_text, 1)
        };
        let unified_diff = build_unified_diff(path_label, content, &updated);
        return Ok(EditPatchOutcome {
            updated_content: updated,
            match_strategy: "exact".to_string(),
            replacements: if replace_all { exact_matches } else { 1 },
            unified_diff,
            preserved_crlf: crlf,
        });
    }

    // Tier 2: Line-ending normalized match (CRLF <-> LF tolerance)
    let norm_content = content.replace("\r\n", "\n");
    let norm_old = old_text.replace("\r\n", "\n");
    let norm_new = new_text.replace("\r\n", "\n");
    let norm_matches = norm_content.matches(&norm_old).count();
    if norm_matches > 0 {
        if !replace_all && norm_matches > 1 {
            bail!(
                "Normalized old_text matched {norm_matches} times; pass replace_all=true or add context"
            );
        }
        let updated_lf = if replace_all {
            norm_content.replace(&norm_old, &norm_new)
        } else {
            norm_content.replacen(&norm_old, &norm_new, 1)
        };
        let updated = if crlf {
            updated_lf.replace('\n', "\r\n")
        } else {
            updated_lf
        };
        let unified_diff = build_unified_diff(path_label, content, &updated);
        return Ok(EditPatchOutcome {
            updated_content: updated,
            match_strategy: "eol_normalized".to_string(),
            replacements: if replace_all { norm_matches } else { 1 },
            unified_diff,
            preserved_crlf: crlf,
        });
    }

    // Tier 3: Trailing-whitespace-tolerant line sequence match
    let had_trailing_nl = norm_content.ends_with('\n');
    let src_lines: Vec<&str> = norm_content.lines().collect();
    let needle_lines: Vec<&str> = norm_old.lines().collect();
    if !needle_lines.is_empty() && needle_lines.len() <= src_lines.len() {
        let mut hit_starts: Vec<usize> = Vec::new();
        for start in 0..=(src_lines.len() - needle_lines.len()) {
            let matched = needle_lines
                .iter()
                .enumerate()
                .all(|(k, nl)| src_lines[start + k].trim_end() == nl.trim_end());
            if matched {
                hit_starts.push(start);
            }
        }
        if hit_starts.len() == 1 {
            let s = hit_starts[0];
            let mut rebuilt: Vec<String> = Vec::with_capacity(src_lines.len() + 8);
            for l in &src_lines[..s] {
                rebuilt.push((*l).to_string());
            }
            for nl in norm_new.lines() {
                rebuilt.push(nl.to_string());
            }
            for l in &src_lines[(s + needle_lines.len())..] {
                rebuilt.push((*l).to_string());
            }
            let mut updated = rebuilt.join(eol);
            if had_trailing_nl && !updated.ends_with('\n') {
                updated.push_str(eol);
            }
            let unified_diff = build_unified_diff(path_label, content, &updated);
            return Ok(EditPatchOutcome {
                updated_content: updated,
                match_strategy: "trim_end_sequence".to_string(),
                replacements: 1,
                unified_diff,
                preserved_crlf: crlf,
            });
        }
    }

    bail!("old_text was not found in {path_label} (tried exact, CRLF/LF normalized, and trailing-whitespace sequence match)")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashline_edit_verifies_hash_recovers_small_drift_and_preserves_crlf() {
        let original = "fn alpha() {\r\n    let x = 1;\r\n    let y = 2;\r\n}\r\n";
        let h_x = line_hash_4hex("    let x = 1;");
        let h_y = line_hash_4hex("    let y = 2;");

        // Shift anchor line numbers by +2 to test automatic drift recovery
        let res = apply_hashline_edit(
            "src/demo.rs",
            original,
            &format!("L4#{h_x}"),
            Some(&format!("L5#{h_y}")),
            "    let x = 10;\n    let y = 20;",
        )
        .expect("drift-recovered hashline edit");

        assert_eq!(res.match_strategy, "hashline_drift_recovered");
        assert!(res.preserved_crlf);
        assert!(res.updated_content.contains("let x = 10;\r\n    let y = 20;\r\n"));
        assert!(res.unified_diff.contains("-    let x = 1;"));
        assert!(res.unified_diff.contains("+    let x = 10;"));

        // Wrong hash must be rejected safely without corrupting file
        let bad = apply_hashline_edit("src/demo.rs", original, "L2#ffff", None, "oops");
        assert!(bad.is_err());
    }

    #[test]
    fn compressed_file_outline_extracts_rust_and_js_symbols() {
        let rs = "pub struct Agent {\n    id: String,\n}\n\npub async fn run_loop() -> usize {\n    42\n}\n";
        let out = build_compressed_file_outline("src/agent.rs", rs);
        assert!(out.contains("pub struct Agent"));
        assert!(out.contains("pub async fn run_loop"));
        assert!(out.contains("L1#"));
        assert!(out.contains("L5#"));
    }

    #[test]
    fn resilient_replace_handles_crlf_and_trailing_spaces() {
        let crlf_src = "const a = 1;   \r\nconst b = 2;\r\n";
        let res = apply_resilient_replace("app.js", crlf_src, "const a = 1;\nconst b = 2;", "const a = 99;\nconst b = 2;", false)
            .expect("resilient replace");
        assert_eq!(res.match_strategy, "trim_end_sequence");
        assert!(res.preserved_crlf);
        assert_eq!(res.updated_content, "const a = 99;\r\nconst b = 2;\r\n");
    }
}
