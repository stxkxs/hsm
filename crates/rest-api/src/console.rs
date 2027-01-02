//! The web console: the pages of `ui/`, which the server delivers to browsers.

use anyhow::{bail, Context, Result};
use axum::{
    body::Bytes,
    extract::State,
    http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode, Uri},
    response::{IntoResponse, Redirect, Response},
    routing::get,
    Router,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use sha2::{Digest, Sha256};
use std::{collections::HashMap, fs, path::Path, sync::Arc};

/// Where browsers find the console. Its pages have the same address in their links, see
/// `basePath` in `ui/next.config.mjs`.
const BASE: &str = "/console";

/// The files of the web console.
///
/// The server reads them once, when it starts. So no request can reach another file.
#[derive(Debug)]
pub struct Console {
    /// Each file by its address
    files: HashMap<String, File>,
    /// The page for all other addresses
    not_found: File,
}

impl Console {
    /// Read the files in the folder that `npm run build` makes: `ui/out`.
    pub fn load(dir: &Path) -> Result<Self> {
        // A wrong folder can have any number of files. So look for these two first.
        for name in ["index.html", "404.html"] {
            let page = dir.join(name);
            fs::metadata(&page).with_context(|| page.display().to_string())?;
        }
        let mut files = HashMap::new();
        read_folder(dir, BASE, &mut files)?;
        let not_found = files.remove(&format!("{BASE}/404"));
        Ok(Self {
            files,
            not_found: not_found.context("404.html is not a file")?,
        })
    }

    fn answer(&self, address: &str) -> Response {
        match self.files.get(address) {
            Some(file) => file.clone().into_response(),
            None => (StatusCode::NOT_FOUND, self.not_found.clone()).into_response(),
        }
    }
}

/// The addresses of the console. Its files need no session, but the requests that its pages
/// send to the API do.
pub(crate) fn routes<S: Clone + Send + Sync + 'static>(console: Arc<Console>) -> Router<S> {
    let file = get(|State(console): State<Arc<Console>>, uri: Uri| async move {
        console.answer(uri.path())
    });
    let main_page = get(|| async { Redirect::temporary(BASE) });
    Router::new()
        .route(BASE, file.clone())
        .route("/console.txt", file.clone())
        .route("/console/{*file}", file)
        .route("/", main_page.clone())
        .route("/console/", main_page)
        .with_state(console)
}

/// Read all files in the folder with this address, and in the folders below it.
fn read_folder(dir: &Path, folder: &str, files: &mut HashMap<String, File>) -> Result<()> {
    for entry in fs::read_dir(dir).with_context(|| dir.display().to_string())? {
        let entry = entry?;
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        let kind = entry.file_type()?;
        if kind.is_dir() {
            read_folder(&path, &format!("{folder}/{name}"), files)?;
        } else if kind.is_file() {
            let address = match name.as_str() {
                // The main page, and its data for links that lead there
                "index.html" => folder.to_string(),
                "index.txt" => format!("{folder}.txt"),
                _ => format!("{folder}/{}", name.strip_suffix(".html").unwrap_or(&name)),
            };
            let content = fs::read(&path).with_context(|| path.display().to_string())?;
            files.insert(address, File::new(folder, &name, content)?);
        } else {
            // A link could lead to a file that nobody must see.
            bail!("{} is neither a file nor a folder", path.display());
        }
    }
    Ok(())
}

/// A file, and how browsers may use it
#[derive(Debug, Clone)]
struct File {
    headers: HeaderMap,
    content: Bytes,
}

impl File {
    fn new(folder: &str, name: &str, content: Vec<u8>) -> Result<Self> {
        let content_type = match name.rsplit_once('.') {
            Some((_, "html")) => "text/html; charset=utf-8",
            Some((_, "txt")) => "text/plain; charset=utf-8",
            Some((_, "js")) => "text/javascript; charset=utf-8",
            Some((_, "css")) => "text/css; charset=utf-8",
            Some((_, "svg")) => "image/svg+xml",
            Some((_, "woff2")) => "font/woff2",
            _ => "application/octet-stream",
        };
        // Here, a file with another content gets another address.
        let cache = if folder.starts_with("/console/_next/") {
            "public, max-age=31536000, immutable"
        } else {
            "no-cache"
        };
        let mut headers = HeaderMap::from_iter([
            (header::CONTENT_TYPE, HeaderValue::from_static(content_type)),
            (header::CACHE_CONTROL, HeaderValue::from_static(cache)),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            ),
            (
                header::REFERRER_POLICY,
                HeaderValue::from_static("same-origin"),
            ),
            (
                HeaderName::from_static("cross-origin-opener-policy"),
                HeaderValue::from_static("same-origin"),
            ),
            (
                HeaderName::from_static("cross-origin-resource-policy"),
                HeaderValue::from_static("same-origin"),
            ),
        ]);
        if content_type.starts_with("text/html") {
            let policy = content_security_policy(&String::from_utf8_lossy(&content));
            headers.insert(header::CONTENT_SECURITY_POLICY, policy.try_into()?);
        }
        Ok(Self {
            headers,
            content: content.into(),
        })
    }
}

impl IntoResponse for File {
    fn into_response(self) -> Response {
        (self.headers, self.content).into_response()
    }
}

/// What a page may do. It uses nothing but this server, and only runs the scripts of the
/// console: even if someone gets a script into a page, the browser refuses it. No other
/// website can show the page as a part of its own.
fn content_security_policy(page: &str) -> String {
    let scripts: String = inline_scripts(page)
        .iter()
        .map(|script| format!(" 'sha256-{}'", STANDARD.encode(Sha256::digest(script))))
        .collect();
    format!(
        "default-src 'none'; script-src 'self'{scripts}; style-src 'self' 'unsafe-inline'; \
         img-src 'self'; font-src 'self'; connect-src 'self'; base-uri 'none'; \
         form-action 'none'; frame-ancestors 'none'"
    )
}

/// The scripts that are in the page, and not in files of their own
fn inline_scripts(mut page: &str) -> Vec<&str> {
    let mut scripts = Vec::new();
    while let Some((_, rest)) = page.split_once("<script") {
        let Some((attributes, rest)) = rest.split_once('>') else {
            break;
        };
        let Some((script, rest)) = rest.split_once("</script>") else {
            break;
        };
        if !attributes.contains(" src=") {
            scripts.push(script);
        }
        page = rest;
    }
    scripts
}
