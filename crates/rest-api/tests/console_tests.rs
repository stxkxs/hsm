//! The web console, which the server delivers to browsers.

use axum::body::Body;
use axum::http::{header, HeaderMap, Request, StatusCode};
use hsm_auth::SessionManager;
use hsm_rest_api::middleware::AppState;
use hsm_rest_api::{create_router, Console};
use std::{fs, sync::Arc};
use tempfile::TempDir;
use tower::ServiceExt;

/// Files as `npm run build` in `ui/` makes them, each with its address and its type
const FILES: [(&str, &str, &str, &[u8]); 9] = [
    (
        "index.html",
        "/console",
        "text/html; charset=utf-8",
        b"<p>Dashboard</p>",
    ),
    (
        "index.txt",
        "/console.txt",
        "text/plain; charset=utf-8",
        b"0:{}",
    ),
    (
        "login.html",
        "/console/login",
        "text/html; charset=utf-8",
        b"<p>Sign in</p>",
    ),
    (
        "keys/detail.html",
        "/console/keys/detail",
        "text/html; charset=utf-8",
        b"<p>Key</p>",
    ),
    (
        "keys/__next.!KHByb3RlY3RlZCk.keys.txt",
        "/console/keys/__next.!KHByb3RlY3RlZCk.keys.txt",
        "text/plain; charset=utf-8",
        b"0:[]",
    ),
    ("icon.svg", "/console/icon.svg", "image/svg+xml", b"<svg/>"),
    (
        "_next/static/chunks/main.js",
        "/console/_next/static/chunks/main.js",
        "text/javascript; charset=utf-8",
        b"start()",
    ),
    (
        "_next/static/chunks/main.css",
        "/console/_next/static/chunks/main.css",
        "text/css; charset=utf-8",
        b"p{}",
    ),
    (
        "_next/static/media/font.woff2",
        "/console/_next/static/media/font.woff2",
        "font/woff2",
        b"wOF2\xff\xfe",
    ),
];

const NOT_FOUND: &[u8] = b"<p>Page not found</p>";

/// A folder with [`FILES`]
fn export() -> TempDir {
    let dir = tempfile::tempdir().unwrap();
    for (name, _, _, content) in FILES {
        write(&dir, name, content);
    }
    write(&dir, "404.html", NOT_FOUND);
    dir
}

fn write(dir: &TempDir, name: &str, content: &[u8]) {
    let path = dir.path().join(name);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, content).unwrap();
}

/// A server with this console
struct Server(AppState);

impl Server {
    fn new(console: Option<Console>) -> Self {
        let state = AppState::new(Arc::new(SessionManager::new(3600)));
        Self(match console {
            Some(console) => state.with_console(console),
            None => state,
        })
    }

    async fn send(&self, method: &str, address: &str) -> (StatusCode, HeaderMap, Vec<u8>) {
        let request = Request::builder().method(method).uri(address);
        let request = request.body(Body::empty()).unwrap();
        let router = create_router(self.0.clone());
        let (head, body) = router.oneshot(request).await.unwrap().into_parts();
        let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
        (head.status, head.headers, body.to_vec())
    }
}

#[tokio::test]
async fn a_browser_gets_the_console_without_a_session() {
    let server = Server::new(Some(Console::load(export().path()).unwrap()));
    for (_, address, content_type, content) in FILES {
        let (status, headers, body) = server.send("GET", address).await;
        assert_eq!(status, StatusCode::OK, "{address}");
        assert_eq!(headers[header::CONTENT_TYPE], content_type, "{address}");
        assert_eq!(body, content, "{address}");

        let (status, headers, body) = server.send("HEAD", address).await;
        assert_eq!(status, StatusCode::OK, "{address}");
        assert_eq!(headers[header::CONTENT_TYPE], content_type, "{address}");
        assert!(body.is_empty(), "{address}");
    }

    // People also type these.
    for address in ["/", "/console/"] {
        let (status, headers, _) = server.send("GET", address).await;
        assert_eq!(status, StatusCode::TEMPORARY_REDIRECT, "{address}");
        assert_eq!(headers[header::LOCATION], "/console", "{address}");
    }
}

/// The console has no address in common with the API, which still needs a session.
#[tokio::test]
async fn everything_else_needs_a_session() {
    let server = Server::new(Some(Console::load(export().path()).unwrap()));
    for address in ["/keys", "/keys/detail", "/icon.svg", "/consoles"] {
        let (status, _, _) = server.send("GET", address).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{address}");
    }
    let (status, _, _) = server.send("POST", "/console").await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test]
async fn without_a_console_its_addresses_are_unknown() {
    let server = Server::new(None);
    for address in ["/", "/console", "/console/", "/console/login"] {
        let (status, _, _) = server.send("GET", address).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{address}");
    }
}

/// An address is a name in the list of files, never a path on the disk.
#[tokio::test]
async fn no_address_leads_out_of_the_folder() {
    let dir = export();
    let outside = dir.path().join("login.html");
    let console = dir.path().join("console");
    fs::create_dir(&console).unwrap();
    for name in ["index.html", "404.html"] {
        fs::rename(dir.path().join(name), console.join(name)).unwrap();
    }
    let server = Server::new(Some(Console::load(&console).unwrap()));
    for address in [
        "/console/login",
        "/console/../login.html",
        "/console/%2e%2e/login.html",
        "/console/..%2flogin.html",
        "/console/..%5clogin.html",
        "/console//etc/passwd",
        &format!("/console/{}", outside.display()),
        "/console/index.html",
        "/console/404.html",
    ] {
        let (status, headers, body) = server.send("GET", address).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{address}");
        assert_eq!(headers[header::CONTENT_TYPE], "text/html; charset=utf-8");
        assert_eq!(body, NOT_FOUND, "{address}");
    }
}

/// Later changes in the folder have no effect.
#[tokio::test]
async fn the_server_reads_the_files_only_once() {
    let dir = export();
    let server = Server::new(Some(Console::load(dir.path()).unwrap()));
    write(&dir, "index.html", b"<p>Changed</p>");
    write(&dir, "new.html", b"<p>New</p>");
    fs::remove_file(dir.path().join("login.html")).unwrap();

    let (_, _, body) = server.send("GET", "/console").await;
    assert_eq!(body, b"<p>Dashboard</p>");
    let (status, _, _) = server.send("GET", "/console/login").await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = server.send("GET", "/console/new").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// If someone manages to put a script into a page, the browser does not run it.
#[tokio::test]
async fn a_browser_only_runs_the_scripts_of_the_console() {
    let dir = export();
    let page = "<script src=\"/console/main.js\" async=\"\"></script>\
         <script>alert('Hello, world.');</script>\
         <script nonce=\"\">document.write('<script src=x>')</script>";
    write(&dir, "login.html", page.as_bytes());
    let server = Server::new(Some(Console::load(dir.path()).unwrap()));

    // The first hash is the example of the specification.
    let scripts = "script-src 'self' \
         'sha256-qznLcsROx4GACP2dm0UCKCzCG+HiZ1guq6ZZDob/Tng=' \
         'sha256-5JDQudOd43k9jXR/Ls10RTCzyrqsXyX3GUxAoPDmPy8='";
    for (address, scripts) in [
        ("/console/login", scripts),
        ("/console", "script-src 'self'"),
        ("/console/unknown", "script-src 'self'"),
    ] {
        let (_, headers, _) = server.send("GET", address).await;
        let policy = headers[header::CONTENT_SECURITY_POLICY].to_str().unwrap();
        let rules: Vec<_> = policy.split("; ").collect();
        for rule in [
            "default-src 'none'",
            scripts,
            "connect-src 'self'",
            "base-uri 'none'",
            "form-action 'none'",
            "frame-ancestors 'none'",
        ] {
            assert!(
                rules.contains(&rule),
                "{address}: {rule} is not in {policy}"
            );
        }
    }
}

#[tokio::test]
async fn each_file_says_how_browsers_may_use_it() {
    let server = Server::new(Some(Console::load(export().path()).unwrap()));
    for (address, cache) in [
        ("/console", "no-cache"),
        ("/console/unknown", "no-cache"),
        ("/console/icon.svg", "no-cache"),
        // The name of such a file changes with its content.
        (
            "/console/_next/static/chunks/main.js",
            "public, max-age=31536000, immutable",
        ),
    ] {
        let (_, headers, _) = server.send("GET", address).await;
        assert_eq!(headers[header::CACHE_CONTROL], cache, "{address}");
        assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert_eq!(headers[header::REFERRER_POLICY], "same-origin");
        assert_eq!(headers["cross-origin-opener-policy"], "same-origin");
        assert_eq!(headers["cross-origin-resource-policy"], "same-origin");
    }
}

#[tokio::test]
async fn browsers_do_not_store_the_answers_of_the_api() {
    let server = Server::new(Some(Console::load(export().path()).unwrap()));
    for (method, address, status) in [
        ("GET", "/health", StatusCode::OK),
        ("GET", "/keys", StatusCode::UNAUTHORIZED),
        ("POST", "/auth/login", StatusCode::UNAUTHORIZED),
        ("GET", "/unknown", StatusCode::UNAUTHORIZED),
    ] {
        let (answer, headers, _) = server.send(method, address).await;
        assert_eq!(answer, status, "{address}");
        let cache = headers.get(header::CACHE_CONTROL);
        assert_eq!(cache.unwrap(), "no-store", "{address}");
    }
}

#[test]
fn a_folder_without_the_console_is_refused() {
    let dir = export();
    for name in ["index.html", "404.html"] {
        let path = dir.path().join(name);
        fs::remove_file(&path).unwrap();
        let error = format!("{:#}", Console::load(dir.path()).unwrap_err());
        assert!(error.contains(path.to_str().unwrap()), "{error}");
        fs::write(path, NOT_FOUND).unwrap();
    }
    assert!(Console::load(dir.path()).is_ok());

    let missing = dir.path().join("missing");
    let error = format!("{:#}", Console::load(&missing).unwrap_err());
    assert!(error.contains(missing.to_str().unwrap()), "{error}");
}

/// A link could lead anywhere, for example to the keys of the server.
#[cfg(unix)]
#[test]
fn a_folder_with_links_is_refused() {
    let dir = export();
    let link = dir.path().join("link.txt");
    std::os::unix::fs::symlink("/etc/passwd", &link).unwrap();
    let error = format!("{:#}", Console::load(dir.path()).unwrap_err());
    assert!(error.contains(link.to_str().unwrap()), "{error}");
}
