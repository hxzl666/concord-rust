use std::io::{self, Read as _};
use std::path::{Path, PathBuf};

use bytes::Bytes;
use concord_api::Control;
use concord_common::Tasks;
use concord_common::budget::BudgetExceeded;
use concord_platform::{HomeDir, HomeEntry};
use http::header::{self, HeaderValue};
use http::{Method, Request, Response, StatusCode};
use hyper::body::Incoming;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};

use crate::http::{Body, empty, full};

const MAX_UI_FILE_BYTES: u64 = 16 * 1024 * 1024;
const UI_PATH_SEGMENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

fn build_ui_dir_location(segments: &[String], query: Option<&str>) -> String {
    let mut location = String::from("/ui/");
    for seg in segments {
        for chunk in utf8_percent_encode(seg, UI_PATH_SEGMENT) {
            location.push_str(chunk);
        }
        location.push('/');
    }
    if let Some(q) = query {
        location.push('?');
        location.push_str(q);
    }
    location
}

pub(crate) async fn serve(
    sessions: &Tasks,
    control: &Control,
    external_ui: &str,
    external_ui_name: &str,
    request: &Request<Incoming>,
    method: &Method,
    rest: &[&str],
) -> Response<Body> {
    if rest.is_empty() && !request.uri().path().ends_with('/') {
        let location = build_ui_dir_location(&[], request.uri().query());
        let mut response = empty(StatusCode::MOVED_PERMANENTLY);
        if let Ok(value) = HeaderValue::from_str(&location) {
            response.headers_mut().insert(header::LOCATION, value);
        }
        return response;
    }

    let ui_dir = external_ui.trim();
    if ui_dir.is_empty() || ui_dir.contains('\0') {
        return not_found_ui();
    }

    let ui_name = external_ui_name.trim();
    if !ui_name.is_empty()
        && (ui_name.contains('\0')
            || ui_name.contains('/')
            || ui_name.contains('\\')
            || ui_name == "."
            || ui_name == ".."
            || Path::new(ui_name).is_absolute())
    {
        return not_found_ui();
    }

    for segment in rest {
        if segment.is_empty()
            || *segment == "."
            || *segment == ".."
            || segment.contains('/')
            || segment.contains('\\')
            || segment.contains('\0')
        {
            return forbidden_ui();
        }
    }

    let Some(home) = control.engine().home() else {
        return not_found_ui();
    };

    let ui_base = PathBuf::from(ui_dir);
    let ui_name_owned = ui_name.to_string();
    let rest_owned: Vec<String> = rest.iter().map(|s| (*s).to_string()).collect();
    let req_has_trailing_slash = request.uri().path().ends_with('/');
    let req_query = request.uri().query().map(str::to_string);
    let is_head = *method == Method::HEAD;

    let outcome = sessions
        .spawn_blocking(move || {
            load_ui_file(
                home,
                ui_base,
                ui_name_owned,
                rest_owned,
                req_has_trailing_slash,
                req_query,
                is_head,
            )
        })
        .await;
    outcome_response(outcome)
}

fn load_ui_file(
    home: std::sync::Arc<HomeDir>,
    ui_base: PathBuf,
    ui_name_owned: String,
    rest_owned: Vec<String>,
    req_has_trailing_slash: bool,
    req_query: Option<String>,
    is_head: bool,
) -> Result<UiOutcome, UiError> {
    let confined_base = home.confine_read(&ui_base).map_err(|_| UiError::NotFound)?;

    // Reject home root itself (even if home is listed in SAFE_PATHS).
    let is_home_root = confined_base
        .strip_prefix(home.root())
        .is_ok_and(|rel| rel.as_os_str().is_empty())
        || std::fs::canonicalize(home.root())
            .ok()
            .and_then(|canon| {
                confined_base
                    .strip_prefix(&canon)
                    .ok()
                    .map(|rel| rel.as_os_str().is_empty())
            })
            .unwrap_or(false);
    if is_home_root {
        return Err(UiError::NotFound);
    }

    // Reject filesystem root (/ or drive root) even if listed in SAFE_PATHS.
    if confined_base.parent().is_none() {
        return Err(UiError::NotFound);
    }

    // Verify ui_base is a readable non-symlink directory.
    match home.open_read_entry_safe(&ui_base) {
        Ok(HomeEntry::Dir(_)) => {}
        _ => return Err(UiError::NotFound),
    }

    let mut target = ui_base;
    let (file, meta) = if rest_owned.is_empty() {
        if !ui_name_owned.is_empty()
            && matches!(
                home.open_read_entry_safe(target.join(&ui_name_owned)),
                Ok(HomeEntry::Dir(_))
            )
        {
            let location =
                build_ui_dir_location(std::slice::from_ref(&ui_name_owned), req_query.as_deref());
            return Ok(UiOutcome::Redirect {
                status: StatusCode::FOUND,
                location,
            });
        }

        target.push("index.html");
        match home.open_read_entry_safe(&target) {
            Ok(HomeEntry::File { file, meta }) => (file, meta),
            Ok(HomeEntry::Dir(_)) => return Err(UiError::NotFound),
            Err(err) => return Err(classify_io_error(&err)),
        }
    } else {
        for seg in &rest_owned {
            target.push(seg);
        }
        if is_denied_ui_file(&target) {
            return Err(UiError::Forbidden);
        }

        match home.open_read_entry_safe(&target) {
            Ok(HomeEntry::Dir(_)) => {
                if !req_has_trailing_slash {
                    let location = build_ui_dir_location(&rest_owned, req_query.as_deref());
                    return Ok(UiOutcome::Redirect {
                        status: StatusCode::MOVED_PERMANENTLY,
                        location,
                    });
                }
                target.push("index.html");
                match home.open_read_entry_safe(&target) {
                    Ok(HomeEntry::File { file, meta }) => (file, meta),
                    Ok(HomeEntry::Dir(_)) => return Err(UiError::NotFound),
                    Err(err) => return Err(classify_io_error(&err)),
                }
            }
            Ok(HomeEntry::File { file, meta }) => (file, meta),
            Err(err) => return Err(classify_io_error(&err)),
        }
    };

    if is_denied_ui_file(&target) {
        return Err(UiError::Forbidden);
    }

    let content_type = content_type_for(&target);
    let file_len = meta.len();
    if file_len > MAX_UI_FILE_BYTES {
        return Err(UiError::PayloadTooLarge);
    }

    if is_head {
        return Ok(UiOutcome::File {
            bytes: Bytes::new(),
            len: file_len,
            content_type,
        });
    }

    read_ui_file(file, file_len, content_type)
}

fn read_ui_file(
    file: std::fs::File,
    file_len: u64,
    content_type: &'static str,
) -> Result<UiOutcome, UiError> {
    let mut buf = Vec::with_capacity(file_len as usize);
    file.take(MAX_UI_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|err| classify_io_error(&err))?;
    if buf.len() as u64 > MAX_UI_FILE_BYTES {
        return Err(UiError::PayloadTooLarge);
    }
    let len = buf.len() as u64;
    Ok(UiOutcome::File {
        bytes: Bytes::from(buf),
        len,
        content_type,
    })
}

fn outcome_response(
    outcome: Result<Result<UiOutcome, UiError>, tokio::task::JoinError>,
) -> Response<Body> {
    match outcome {
        Ok(Ok(UiOutcome::Redirect { status, location })) => {
            let mut response = empty(status);
            if let Ok(value) = HeaderValue::from_str(&location) {
                response.headers_mut().insert(header::LOCATION, value);
            }
            response
        }
        Ok(Ok(UiOutcome::File {
            bytes,
            len,
            content_type,
        })) => {
            let mut response = Response::new(full(bytes));
            *response.status_mut() = StatusCode::OK;
            let headers = response.headers_mut();
            headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
            headers.insert(
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            );
            if let Ok(len_val) = HeaderValue::from_str(&len.to_string()) {
                headers.insert(header::CONTENT_LENGTH, len_val);
            }
            response
        }
        Ok(Err(UiError::Forbidden)) => forbidden_ui(),
        Ok(Err(UiError::PayloadTooLarge)) => empty(StatusCode::PAYLOAD_TOO_LARGE),
        Ok(Err(UiError::NotFound)) | Err(_) => not_found_ui(),
    }
}

enum UiOutcome {
    File {
        bytes: Bytes,
        len: u64,
        content_type: &'static str,
    },
    Redirect {
        status: StatusCode,
        location: String,
    },
}

fn is_denied_ui_file(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return true;
    };
    let lower = name.to_ascii_lowercase();
    if lower == ".env"
        || lower.starts_with(".env.")
        || matches!(lower.as_str(), "selected.bin" | "cache.db")
    {
        return true;
    }
    matches!(
        path.extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
            .as_deref(),
        Some("yaml" | "yml" | "pem" | "key" | "p12" | "pfx" | "jks" | "kdbx")
    )
}

enum UiError {
    NotFound,
    Forbidden,
    PayloadTooLarge,
}

fn classify_io_error(err: &io::Error) -> UiError {
    if err
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<BudgetExceeded>())
        .is_some()
    {
        return UiError::PayloadTooLarge;
    }
    match err.kind() {
        io::ErrorKind::PermissionDenied => UiError::Forbidden,
        _ => UiError::NotFound,
    }
}

fn content_type_for(path: &Path) -> &'static str {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase());
    match ext.as_deref() {
        Some("html" | "htm") => "text/html; charset=utf-8",
        Some("js" | "mjs") => "application/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("json" | "webmanifest" | "map") => "application/json; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("webp") => "image/webp",
        Some("ico") => "image/x-icon",
        Some("woff2") => "font/woff2",
        Some("woff") => "font/woff",
        Some("ttf") => "font/ttf",
        Some("wasm") => "application/wasm",
        Some("txt") => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn not_found_ui() -> Response<Body> {
    let mut response = Response::new(full("404 page not found\n"));
    *response.status_mut() = StatusCode::NOT_FOUND;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response
}

fn forbidden_ui() -> Response<Body> {
    let mut response = Response::new(full("403 forbidden\n"));
    *response.status_mut() = StatusCode::FORBIDDEN;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response
}
