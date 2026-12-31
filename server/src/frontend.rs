//! Only the dashboard's public files are compiled into the application.
use axum::{
    Router,
    http::header::{CACHE_CONTROL, CONTENT_TYPE},
    routing::get,
};

const HTML: &str = "text/html; charset=utf-8";
const CSS: &str = "text/css; charset=utf-8";
const JS: &str = "text/javascript; charset=utf-8";

const ASSETS: &[(&str, &str, &str)] = &[
    (
        "index.html",
        HTML,
        include_str!("../../frontend/index.html"),
    ),
    ("styles.css", CSS, include_str!("../../frontend/styles.css")),
    ("config.js", JS, include_str!("../../frontend/config.js")),
    ("api.js", JS, include_str!("../../frontend/api.js")),
    (
        "profiles.js",
        JS,
        include_str!("../../frontend/profiles.js"),
    ),
    ("sharing.js", JS, include_str!("../../frontend/sharing.js")),
    ("backups.js", JS, include_str!("../../frontend/backups.js")),
    ("app.js", JS, include_str!("../../frontend/app.js")),
];

pub(crate) fn routes() -> Router {
    let mut router = Router::new();
    for &(name, mime, body) in ASSETS {
        // These URLs have no version hash. Revalidate on reload after an upgrade.
        // The shared security middleware further restricts HTML to no-store.
        let serve = get(move || async move {
            let headers = [(CONTENT_TYPE, mime), (CACHE_CONTROL, "no-cache")];
            (headers, body)
        });
        if name == "index.html" {
            for path in ["/", "/static", "/static/"] {
                router = router.route(path, serve.clone());
            }
        }
        router = router
            .route(&format!("/{name}"), serve.clone())
            .route(&format!("/static/{name}"), serve);
    }
    router
}
