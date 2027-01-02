//! What the metrics say about the operations of the API

use crate::refusals::operation;
use axum::{
    extract::{MatchedPath, Request, State},
    http::StatusCode,
    middleware::Next,
    response::Response,
};
use hsm_key_manager::KeyType;
use hsm_metrics::{MetricsCollector, Operation};
use std::{thread, time::Instant};

/// The namespace of the client. The response has it as an extension, for the metrics.
#[derive(Debug, Clone)]
pub(crate) struct ClientNamespace(pub(crate) String);

/// The type of the key that an operation used. The response has it as an extension, for the
/// metrics.
#[derive(Debug, Clone, Copy)]
pub struct UsedKey(pub KeyType);

/// Count each operation, and measure how long the client waits for it.
///
/// This is the outermost layer, because the others answer some requests themselves: when there
/// are too many, or when one takes too long. Only operations count. Health checks, the files of
/// the console and unknown addresses would hide how many operations fail.
pub(crate) async fn measure(
    State(metrics): State<MetricsCollector>,
    request: Request,
    next: Next,
) -> Response {
    let route = request.extensions().get::<MatchedPath>();
    let name = route.and_then(|route| operation(request.method(), route.as_str()));
    let Some(name) = name else {
        return next.run(request).await;
    };
    let mut running = Running {
        metrics,
        begin: Instant::now(),
        name,
        algorithm: "",
        namespace: String::new(),
        error: Some("cancelled"),
    };
    let response = next.run(request).await;
    running.error = error_type(response.status());
    if let Some(UsedKey(key_type)) = response.extensions().get() {
        running.algorithm = key_type.name();
    }
    if let Some(ClientNamespace(namespace)) = response.extensions().get() {
        running.namespace.clone_from(namespace);
    }
    response
}

/// An operation that has no answer yet
struct Running {
    metrics: MetricsCollector,
    begin: Instant,
    name: &'static str,
    algorithm: &'static str,
    namespace: String,
    error: Option<&'static str>,
}

impl Drop for Running {
    /// The answer is there, or there will be none: the client has gone away, or the operation has
    /// panicked. This counts too. Otherwise, a server that hangs would have no failures.
    fn drop(&mut self) {
        let error = if thread::panicking() {
            Some("internal")
        } else {
            self.error
        };
        self.metrics.record(&Operation {
            name: self.name,
            algorithm: self.algorithm,
            namespace: &self.namespace,
            error,
            duration: self.begin.elapsed(),
        });
    }
}

/// Why an operation with this status failed. `None` if it succeeded.
fn error_type(status: StatusCode) -> Option<&'static str> {
    Some(match status {
        // The server could not do it.
        StatusCode::REQUEST_TIMEOUT => "timeout",
        StatusCode::SERVICE_UNAVAILABLE => "unavailable",
        StatusCode::NOT_IMPLEMENTED => "not_implemented",
        _ if status.is_server_error() => "internal",
        // The server did not want to do it.
        StatusCode::UNAUTHORIZED => "unauthorized",
        StatusCode::FORBIDDEN => "forbidden",
        StatusCode::NOT_FOUND => "not_found",
        StatusCode::CONFLICT => "conflict",
        StatusCode::TOO_MANY_REQUESTS => "rate_limited",
        _ if status.is_client_error() => "bad_request",
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::Body, handler::Handler, middleware::from_fn_with_state, routing::get, Router,
    };
    use std::{future::pending, time::Duration};
    use tokio::time::timeout;
    use tower::ServiceExt;

    /// Ask for the keys, and return the reason why this fails, as the metrics have it. The
    /// client waits for a second.
    async fn reason<T: 'static>(list_keys: impl Handler<T, ()>) -> String {
        let metrics = MetricsCollector::new().unwrap();
        let layer = from_fn_with_state(metrics.clone(), measure);
        let api = Router::new().route("/keys", get(list_keys)).layer(layer);
        let request = Request::get("/keys").body(Body::empty()).unwrap();
        let client = timeout(Duration::from_secs(1), api.oneshot(request));
        let _ = tokio::spawn(client).await;

        let metrics = metrics.gather();
        let mut errors = metrics
            .iter()
            .filter(|metric| metric.name() == "hsm_operation_errors_total")
            .flat_map(|metric| metric.get_metric());
        let error = errors.next().expect("the operation should have failed");
        assert_eq!(error.get_counter().value(), 1.0);
        assert!(errors.next().is_none());
        let labels = error.get_label().iter();
        labels
            .map(|label| label.value())
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// A server that hangs or panics gives no answer, so there is no status to count.
    #[tokio::test(start_paused = true)]
    async fn operations_without_an_answer_have_failed() {
        assert_eq!(reason(pending::<()>).await, "cancelled list_keys");

        async fn panics() {
            panic!("a bug");
        }
        assert_eq!(reason(panics).await, "internal list_keys");
    }

    #[test]
    fn each_failure_has_a_reason() {
        for (status, reason) in [
            (200, None),
            (201, None),
            (204, None),
            (400, Some("bad_request")),
            (401, Some("unauthorized")),
            (403, Some("forbidden")),
            (404, Some("not_found")),
            (408, Some("timeout")),
            (409, Some("conflict")),
            (413, Some("bad_request")),
            (415, Some("bad_request")),
            (422, Some("bad_request")),
            (429, Some("rate_limited")),
            (500, Some("internal")),
            (501, Some("not_implemented")),
            (503, Some("unavailable")),
        ] {
            let status = StatusCode::from_u16(status).unwrap();
            assert_eq!(error_type(status), reason, "{status}");
        }
    }
}
