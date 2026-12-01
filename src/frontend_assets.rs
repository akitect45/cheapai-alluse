//! Zero-Build Modular Frontend Asset Registry (`src/frontend_assets.rs`).
//!
//! Embeds all modular ES Modules and stylesheets under `src/frontend/` directly
//! into the native AllUse binary via `include_str!` while supporting live disk
//! reload during local development when `src/frontend/` exists on disk.

use std::path::PathBuf;

pub const INDEX_HTML: &str = include_str!("frontend/index.html");

const EMBEDDED_ASSETS: &[(&str, &str, &str)] = &[
    ("styles/tokens.css", "text/css; charset=utf-8", include_str!("frontend/styles/tokens.css")),
    ("styles/layout.css", "text/css; charset=utf-8", include_str!("frontend/styles/layout.css")),
    ("styles/chat.css", "text/css; charset=utf-8", include_str!("frontend/styles/chat.css")),
    ("styles/components.css", "text/css; charset=utf-8", include_str!("frontend/styles/components.css")),
    ("js/store.js", "text/javascript; charset=utf-8", include_str!("frontend/js/store.js")),
    ("js/api.js", "text/javascript; charset=utf-8", include_str!("frontend/js/api.js")),
    ("js/markdown.js", "text/javascript; charset=utf-8", include_str!("frontend/js/markdown.js")),
    ("js/timeline.js", "text/javascript; charset=utf-8", include_str!("frontend/js/timeline.js")),
    ("js/cards.js", "text/javascript; charset=utf-8", include_str!("frontend/js/cards.js")),
    ("js/composer.js", "text/javascript; charset=utf-8", include_str!("frontend/js/composer.js")),
    ("js/canvas.js", "text/javascript; charset=utf-8", include_str!("frontend/js/canvas.js")),
    ("js/palette.js", "text/javascript; charset=utf-8", include_str!("frontend/js/palette.js")),
    ("js/dropdown.js", "text/javascript; charset=utf-8", include_str!("frontend/js/dropdown.js")),
    ("js/context-menu.js", "text/javascript; charset=utf-8", include_str!("frontend/js/context-menu.js")),
    ("js/crew-avatars.js", "text/javascript; charset=utf-8", include_str!("frontend/js/crew-avatars.js")),
    ("js/app.js", "text/javascript; charset=utf-8", include_str!("frontend/js/app.js")),
];

fn live_frontend_roots() -> [PathBuf; 2] {
    [
        crate::config::project_root_dir().join("src").join("frontend"),
        PathBuf::from("src").join("frontend"),
    ]
}

fn is_safe_relative_asset(rel: &str) -> bool {
    if rel.is_empty() || rel.starts_with('/') || rel.contains('\\') || rel.contains("..") {
        return false;
    }
    rel.split('/').all(|seg| {
        !seg.is_empty()
            && seg != "."
            && seg != ".."
            && seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    })
}

pub fn load_index_html() -> String {
    for root in live_frontend_roots() {
        let cand = root.join("index.html");
        if let Ok(live) = std::fs::read_to_string(&cand) {
            if live.len() > 256 {
                return live;
            }
        }
    }
    INDEX_HTML.to_string()
}

pub fn load_ui_asset(rel_path: &str) -> Option<(&'static str, String)> {
    let clean = rel_path.trim_start_matches('/');
    if !is_safe_relative_asset(clean) {
        return None;
    }
    let &(asset_key, mime, embedded) = EMBEDDED_ASSETS.iter().find(|&&(k, _, _)| k == clean)?;

    for root in live_frontend_roots() {
        let cand = root.join(asset_key);
        if let Ok(live) = std::fs::read_to_string(&cand) {
            if !live.is_empty() {
                return Some((mime, live));
            }
        }
    }

    Some((mime, embedded.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_assets_resolve_safely_and_reject_traversal() {
        assert!(load_index_html().contains("AllUse"));
        let (css_mime, css_body) = load_ui_asset("styles/tokens.css").expect("tokens.css");
        assert!(css_mime.starts_with("text/css"));
        assert!(css_body.contains("--bg-canvas"));
        assert!(css_body.contains("#171717"), "AllUse monochrome obsidian token must be preserved");

        let (js_mime, js_body) = load_ui_asset("js/app.js").expect("app.js");
        assert!(js_mime.starts_with("text/javascript"));
        assert!(js_body.contains("connectSse"));

        let (_, avatar_body) = load_ui_asset("js/crew-avatars.js").expect("crew-avatars.js");
        assert!(avatar_body.contains("drawCrewPixelAvatarCanvas"));

        assert!(load_ui_asset("../Cargo.toml").is_none());
        assert!(load_ui_asset("js/../../main.rs").is_none());
        assert!(load_ui_asset("unknown.js").is_none());
    }

    #[test]
    fn frontend_assets_support_erp_reverse_proxy_base_path() {
        let html = load_index_html();
        assert!(html.contains("./ui/styles/tokens.css"));
        assert!(html.contains("./ui/js/app.js"));
        assert!(html.contains("./assets/cheapai_logo_icon.png"));
        assert!(html.contains("./legacy"));
        assert!(!html.contains("href=\"/ui/"));
        assert!(!html.contains("src=\"/ui/"));
        assert!(!html.contains("href=\"/assets/"));
        assert!(!html.contains("src=\"/assets/"));

        let (_, css_body) = load_ui_asset("styles/tokens.css").expect("tokens.css");
        assert!(css_body.contains("../../assets/PretendardVariable.woff2"));
        assert!(!css_body.contains("url(\"/assets/"));

        let (_, api_body) = load_ui_asset("js/api.js").expect("api.js");
        assert!(api_body.contains("export const BASE_PATH"));
        assert!(api_body.contains("withBasePath(url)"));
        assert!(api_body.contains("withBasePath(\"/api/events\")"));

        let (_, canvas_body) = load_ui_asset("js/canvas.js").expect("canvas.js");
        assert!(canvas_body.contains("withBasePath(active.media_url)"));

        let (_, ctx_body) = load_ui_asset("js/context-menu.js").expect("context-menu.js");
        assert!(ctx_body.contains("#rightCanvas"));
        assert!(ctx_body.contains("restoreOverlayAfterClose"));

        let (_, dd_body) = load_ui_asset("js/dropdown.js").expect("dropdown.js");
        assert!(dd_body.contains("restoreOverlayAfterClose"));
    }
}
