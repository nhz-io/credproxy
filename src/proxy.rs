//! The HTTP side: http://127.0.0.1:<port>/<service>/<route>/... with the token in the service's auth header → Host and token
//! check → allowlist → upstream with the key in place of the token → scrubbed reply. S3 routes instead sign the
//! request with SigV4 (the secret never goes upstream) and stream bodies both ways. B2 routes (b2.rs) use the token
//! the key was traded for at unlock.

use crate::b2;
use crate::config::Route;
use crate::graphql;
use crate::log;
use crate::s3;
use crate::vault::Vault;
use bytes::Bytes;
use futures_util::TryStreamExt;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, Limited, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::{Request, Response, StatusCode};
use std::sync::Arc;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

pub const MAX_REQUEST: usize = 1 << 20;
pub const MAX_RESPONSE: usize = 16 << 20;
/// Largest S3 request body (one PutObject or UploadPart). RunPod's limit per part is 500 MB.
pub const MAX_S3_BODY: u64 = 512 << 20;
pub const USER_AGENT: &str = concat!("credproxy/", env!("CARGO_PKG_VERSION"));
/// Upstream TCP connect (DNS included) for key-in-header routes; S3 uses the config's s3_connect_timeout.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// How S3 refusals and failures after a state-changing request may have reached the upstream say so.
pub(crate) const OUTCOME_UNKNOWN: &str = "the outcome is unknown (it may still complete); check the object (HEAD, ListParts) before retrying";
/// Whole upstream call for key-in-header routes.
pub(crate) const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(60);
/// A client that takes this long to send a small (key-in-header) body is refused. S3 calls use the config's
/// `s3_idle` and `s3_reply_wait` instead (defaults 60 s and 2 h: RunPod's docs say a CompleteMultipartUpload of a
/// 10 GB+ file can take long and suggest a 2 h read timeout), enforced by the connection watchdog (serve.rs);
/// they have no overall time limit.
pub(crate) const IDLE: Duration = Duration::from_secs(60);

/// What a connection's watchdog (serve.rs) needs to know: whether it carries an allowed streaming call (S3, a stream route,
/// a B2 download), when bytes last
/// moved, and until when silence is expected (Touch ID, the upstream preparing its reply).
pub struct Progress {
    state: std::sync::Mutex<ProgressState>,
}

struct ProgressState {
    /// Some("service METHOD path") once the connection carries an allowed streaming call (S3, a B2 download),
    /// named in the log if cut
    label: Option<String>,
    /// The call's own idle limit (stream routes); None = the watchdog's default (`s3_idle`)
    idle: Option<Duration>,
    last: tokio::time::Instant,
    quiet_until: Option<tokio::time::Instant>,
}

impl Default for Progress {
    fn default() -> Self {
        Progress {
            state: std::sync::Mutex::new(ProgressState {
                label: None,
                idle: None,
                last: tokio::time::Instant::now(),
                quiet_until: None,
            }),
        }
    }
}

impl Progress {
    pub fn is_streaming(&self) -> bool {
        self.state.lock().unwrap().label.is_some()
    }

    pub(crate) fn mark_streaming(&self, label: String) {
        let mut s = self.state.lock().unwrap();
        s.label = Some(label);
        s.last = tokio::time::Instant::now();
    }

    /// A streaming call with its own idle limit instead of the watchdog's default.
    pub(crate) fn mark_streaming_idle(&self, label: String, idle: Duration) {
        self.mark_streaming(label);
        self.state.lock().unwrap().idle = Some(idle);
    }

    /// The idle limit this connection is held to.
    pub fn idle(&self, default: Duration) -> Duration {
        self.state.lock().unwrap().idle.unwrap_or(default)
    }

    pub fn label(&self) -> String {
        self.state.lock().unwrap().label.clone().unwrap_or_default()
    }

    /// Bytes moved.
    pub(crate) fn touch(&self) {
        let mut s = self.state.lock().unwrap();
        s.last = tokio::time::Instant::now();
        s.quiet_until = None;
    }

    /// Silence is expected for up to `d` from now.
    pub(crate) fn quiet_for(&self, d: Duration) {
        self.state.lock().unwrap().quiet_until = Some(tokio::time::Instant::now() + d);
    }

    /// No bytes for the call's idle limit (`default` unless it set its own), and no expected silence left.
    pub fn stalled(&self, default: Duration) -> bool {
        let s = self.state.lock().unwrap();
        let mut deadline = s.last + s.idle.unwrap_or(default);
        if let Some(q) = s.quiet_until {
            deadline = deadline.max(q);
        }
        tokio::time::Instant::now() >= deadline
    }
}

type BoxError = Box<dyn std::error::Error + Send + Sync>;
pub type Body = BoxBody<Bytes, BoxError>;

/// Upstream HTTP clients: one for key-in-header APIs, one for S3. S3 goes over HTTP/1.1 only, the protocol the
/// tests exercise (an S3 endpoint behind a CDN would otherwise negotiate HTTP/2).
#[derive(Clone)]
pub struct Clients {
    pub(crate) api: reqwest::Client,
    pub(crate) s3: reqwest::Client,
}

fn api_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(CONNECT_TIMEOUT)
        .user_agent(USER_AGENT)
        .no_proxy()
}

fn s3_builder(connect: Duration) -> reqwest::ClientBuilder {
    api_builder().http1_only().connect_timeout(connect)
}

pub fn clients(s3_connect: Duration) -> Clients {
    Clients {
        api: api_builder().build().expect("http client"),
        s3: s3_builder(s3_connect).build().expect("http client"),
    }
}

pub(crate) fn full(b: impl Into<Bytes>) -> Body {
    Full::new(b.into()).map_err(|n| match n {}).boxed()
}

pub(crate) fn reply(status: StatusCode, msg: &str) -> Response<Body> {
    Response::builder()
        .status(status)
        .header("content-type", "text/plain; charset=utf-8")
        .body(full(format!("credproxy: {msg}\n")))
        .unwrap()
}

const MARK: &[u8] = b"[REDACTED]";

/// `scrub` for a reply that arrives in chunks: a key split across chunks is still caught. Holds back only the
/// longest chunk tail that could be the start of the key (at most key length − 1 bytes), so text that can't be part
/// of a key goes out at once.
pub struct Scrubber {
    key: Zeroizing<Vec<u8>>,
    held: Vec<u8>,
}

impl Scrubber {
    pub fn new(key: &[u8]) -> Self {
        Scrubber {
            key: Zeroizing::new(key.to_vec()),
            held: Vec::new(),
        }
    }

    /// The next chunk: what can go out now.
    pub fn push(&mut self, chunk: &[u8]) -> Vec<u8> {
        let key: &[u8] = &self.key;
        if key.is_empty() {
            return chunk.to_vec();
        }
        let mut buf = std::mem::take(&mut self.held);
        buf.extend_from_slice(chunk);
        let k = key.len();
        let mut out = Vec::with_capacity(buf.len());
        let mut i = 0;
        while i + k <= buf.len() {
            if &buf[i..i + k] == key {
                out.extend_from_slice(MARK);
                i += k;
            } else {
                out.push(buf[i]);
                i += 1;
            }
        }
        let tail = &buf[i..];
        let hold = (1..=tail.len())
            .rev()
            .find(|&n| key.starts_with(&tail[tail.len() - n..]))
            .unwrap_or(0);
        out.extend_from_slice(&tail[..tail.len() - hold]);
        self.held = tail[tail.len() - hold..].to_vec();
        out
    }

    /// The end of the reply: whatever was held back (not a whole key).
    pub fn finish(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.held)
    }
}

/// Replace every occurrence of `key` in `body`.
pub fn scrub(body: &[u8], key: &[u8]) -> Vec<u8> {
    if key.is_empty() || body.len() < key.len() {
        return body.to_vec();
    }
    let mut out = Vec::with_capacity(body.len());
    let mut i = 0;
    while i < body.len() {
        if body[i..].starts_with(key) {
            out.extend_from_slice(MARK);
            i += key.len();
        } else {
            out.push(body[i]);
            i += 1;
        }
    }
    out
}

/// The token the client presented in the service's own auth header (e.g. "Bearer <token>").
fn presented<'a>(headers: &'a hyper::HeaderMap, header: &str, format: &str) -> Option<&'a [u8]> {
    let v = headers.get(header)?.as_bytes();
    let (pre, post) = format.split_once("{key}")?;
    v.strip_prefix(pre.as_bytes())?
        .strip_suffix(post.as_bytes())
}

/// Only requests addressed to this proxy by its loopback name. A DNS-rebinding page reaches 127.0.0.1 under its
/// own domain name, which the browser always puts in `Host`, so it never gets past this.
fn host_ok(headers: &hyper::HeaderMap, listen: std::net::SocketAddr) -> bool {
    let Some(h) = headers
        .get(hyper::header::HOST)
        .and_then(|h| h.to_str().ok())
    else {
        return false;
    };
    let port = listen.port();
    let ip = if listen.is_ipv6() {
        format!("[{}]", listen.ip())
    } else {
        listen.ip().to_string()
    };
    h == format!("{ip}:{port}") || h.eq_ignore_ascii_case(&format!("localhost:{port}"))
}

/// `progress` tells the connection's watchdog about an allowed streaming call (S3, a B2 download); other calls live
/// within the short limit.
pub async fn handle(
    vault: Arc<Vault>,
    http: Clients,
    req: Request<Incoming>,
    progress: Arc<Progress>,
) -> Response<Body> {
    let start = Instant::now();
    let method = req.method().as_str().to_string();
    let path = req.uri().path().to_string();
    let (service, rest) = match path
        .strip_prefix('/')
        .map(|p| p.split_once('/').unwrap_or((p, "")))
    {
        Some((s, r)) => (s.to_string(), format!("/{r}")),
        None => (String::new(), String::new()),
    };
    if !host_ok(req.headers(), vault.cfg.listen) {
        log::line(
            &vault.cfg.log,
            &format!("- {method} - 403 (Host is not this proxy)"),
        );
        return reply(
            StatusCode::FORBIDDEN,
            "Host must be this proxy's loopback address",
        );
    }
    // Unknown services get the same 401 as a wrong token: callers without one can't list what's configured.
    let Some(svc) = vault.cfg.services.get(&service) else {
        log::line(
            &vault.cfg.log,
            &format!("- {method} - 401 (no such service)"),
        );
        return reply(
            StatusCode::UNAUTHORIZED,
            "send the credproxy token as the API key",
        );
    };
    let rest = if rest == "/" { String::new() } else { rest };
    let shown = if rest.is_empty() {
        "/".to_string()
    } else {
        log::printable(&rest)
    };
    let ok = match &svc.basic {
        Some(user) => req
            .headers()
            .get(svc.auth_header.as_str())
            .is_some_and(|v| vault.check_basic(&service, user, v.as_bytes())),
        None => presented(req.headers(), &svc.auth_header, &svc.auth_format)
            .is_some_and(|t| vault.check_token(&service, t)),
    };
    let res = if ok {
        forward(&vault, &http, &service, &method, &rest, req, &progress).await
    } else {
        // same text as for an unknown service
        reply(
            StatusCode::UNAUTHORIZED,
            "send the credproxy token as the API key",
        )
    };
    let status = res.status().as_u16();
    log::line(
        &vault.cfg.log,
        &format!(
            "{service} {method} {shown} {status} {}ms",
            start.elapsed().as_millis()
        ),
    );
    res
}

/// Allowlist first, then the key (unlocking if needed): a refused call never raises a Touch ID prompt.
async fn forward(
    vault: &Arc<Vault>,
    http: &Clients,
    service: &str,
    method: &str,
    rest: &str,
    req: Request<Incoming>,
    progress: &Arc<Progress>,
) -> Response<Body> {
    let svc = &vault.cfg.services[service];
    let Some((route, sub)) = svc.route(rest) else {
        return reply(StatusCode::FORBIDDEN, "path not allowed");
    };
    if let Some(b) = &route.b2 {
        return b2::forward(
            vault,
            http,
            service,
            method,
            &route.prefix,
            b,
            &sub,
            req,
            progress,
        )
        .await;
    }
    if route.s3.is_some() {
        return forward_s3(vault, &http.s3, service, method, route, &sub, req, progress).await;
    }
    if route.stream.is_some() {
        return forward_stream(
            vault, &http.api, service, method, route, &sub, req, progress,
        )
        .await;
    }
    let (parts, body) = req.into_parts();
    let body = match read_small(body, IDLE).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    // GraphQL: send only the checked request, as JSON, without the client's query string or content type.
    let graphql = route.graphql_queries.is_some();
    let body = if let Some(fields) = &route.graphql_queries {
        if method != "POST" || !sub.is_empty() {
            return reply(StatusCode::FORBIDDEN, "GraphQL: POST to the endpoint only");
        }
        match graphql::check(&body, fields) {
            Ok(canonical) => Bytes::from(canonical),
            Err(e) => return reply(StatusCode::FORBIDDEN, &format!("GraphQL: {e}")),
        }
    } else {
        let p = if sub.is_empty() { "/" } else { sub.as_str() };
        if !route.allow.iter().any(|r| r.matches(method, p)) {
            return reply(
                StatusCode::FORBIDDEN,
                &format!("{method} {} not allowed", log::printable(p)),
            );
        }
        body
    };

    let key = match vault.key(service, false).await {
        Ok(k) => k,
        Err(e) => return reply(StatusCode::SERVICE_UNAVAILABLE, &e),
    };
    let key = &key;
    let mut url = format!("{}{sub}", route.upstream);
    if let Some(q) = parts.uri.query().filter(|_| !graphql) {
        url.push('?');
        url.push_str(q);
    }
    let Ok(m) = reqwest::Method::from_bytes(method.as_bytes()) else {
        return reply(StatusCode::METHOD_NOT_ALLOWED, "bad method");
    };
    let auth = match &svc.basic {
        Some(user) => crate::basic::credential(user, key),
        None => Zeroizing::new(svc.auth_format.replace("{key}", key)),
    };
    let Ok(mut auth_value) = reqwest::header::HeaderValue::from_str(&auth) else {
        return reply(StatusCode::INTERNAL_SERVER_ERROR, "bad auth header");
    };
    auth_value.set_sensitive(true);
    // Scrubbed from the reply: the key, and for Basic also the encoded pair, which decodes back to it (a server
    // echoing the Authorization header would otherwise hand it out).
    let mut secrets: Vec<&[u8]> = vec![key.as_bytes()];
    if svc.basic.is_some() {
        secrets.push(&auth.as_bytes()[crate::basic::PREFIX.len()..]);
    }
    // Only these client headers go upstream; cookies, auth and anything else are dropped. Replies must come back
    // uncompressed, or the key couldn't be scrubbed from them.
    let mut out = http
        .api
        .request(m, &url)
        .timeout(UPSTREAM_TIMEOUT)
        .header(svc.auth_header.as_str(), auth_value)
        .header("accept-encoding", "identity");
    if graphql {
        out = out.header("content-type", "application/json");
    } else if let Some(v) = parts.headers.get("content-type") {
        out = out.header("content-type", v.clone());
    }
    if let Some(v) = parts.headers.get("accept") {
        out = out.header("accept", v.clone());
    }
    if !body.is_empty() {
        out = out.body(body);
    }
    let res = match out.send().await {
        Ok(r) => r,
        Err(e) => return upstream_failed(&e),
    };
    buffered_reply(res, &secrets, None).await
}

/// A small client body (≤ MAX_REQUEST), read within `limit`.
#[allow(clippy::result_large_err)]
pub(crate) async fn read_small(body: Incoming, limit: Duration) -> Result<Bytes, Response<Body>> {
    read_body(body, MAX_REQUEST, limit).await
}

/// A client body of at most `max` bytes, read within `limit`.
#[allow(clippy::result_large_err)]
pub(crate) async fn read_body(
    body: Incoming,
    max: usize,
    limit: Duration,
) -> Result<Bytes, Response<Body>> {
    match tokio::time::timeout(limit, Limited::new(body, max).collect()).await {
        Ok(Ok(b)) => Ok(b.to_bytes()),
        Ok(Err(e))
            if e.downcast_ref::<http_body_util::LengthLimitError>()
                .is_some() =>
        {
            Err(reply(
                StatusCode::PAYLOAD_TOO_LARGE,
                "request body too large",
            ))
        }
        // e.g. the client hung up mid-body
        Ok(Err(_)) => Err(reply(StatusCode::BAD_REQUEST, "request body broken")),
        Err(_) => Err(reply(StatusCode::REQUEST_TIMEOUT, "request body too slow")),
    }
}

pub(crate) fn upstream_failed(e: &reqwest::Error) -> Response<Body> {
    let what = if e.is_timeout() {
        "timed out"
    } else if e.is_connect() {
        "cannot connect"
    } else {
        "request failed"
    };
    reply(StatusCode::BAD_GATEWAY, &format!("upstream {what}"))
}

/// The whole upstream reply (≤ MAX_RESPONSE, uncompressed) as status, content type and body, with every copy of
/// each of `secrets` replaced; or the reply to send instead.
#[allow(clippy::result_large_err)]
pub(crate) async fn read_reply(
    mut res: reqwest::Response,
    secrets: &[&[u8]],
    progress: Option<&Progress>,
) -> Result<(StatusCode, Option<hyper::header::HeaderValue>, Vec<u8>), Response<Body>> {
    let status = StatusCode::from_u16(res.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    if res
        .headers()
        .get("content-encoding")
        .is_some_and(|e| !e.as_bytes().eq_ignore_ascii_case(b"identity"))
    {
        return Err(reply(
            StatusCode::BAD_GATEWAY,
            "upstream sent a compressed reply",
        ));
    }
    let ctype = res.headers().get("content-type").cloned();
    let mut buf = Vec::new();
    loop {
        match res.chunk().await {
            Ok(Some(c)) => {
                if let Some(p) = progress {
                    p.touch();
                }
                if buf.len() + c.len() > MAX_RESPONSE {
                    return Err(reply(
                        StatusCode::BAD_GATEWAY,
                        "upstream response too large",
                    ));
                }
                buf.extend_from_slice(&c);
            }
            Ok(None) => break,
            Err(_) => {
                return Err(reply(StatusCode::BAD_GATEWAY, "upstream response broken"));
            }
        }
    }
    let clean = |b: &[u8]| secrets.iter().fold(b.to_vec(), |acc, s| scrub(&acc, s));
    let ctype =
        ctype.and_then(|ct| hyper::header::HeaderValue::from_bytes(&clean(ct.as_bytes())).ok());
    Ok((status, ctype, clean(&buf)))
}

pub(crate) fn reply_with(
    status: StatusCode,
    ctype: Option<hyper::header::HeaderValue>,
    body: Vec<u8>,
) -> Response<Body> {
    let mut b = Response::builder().status(status);
    if let Some(ct) = ctype {
        b = b.header("content-type", ct);
    }
    b.body(full(body)).unwrap()
}

/// A whole upstream reply, read and scrubbed: what `buffered_reply` sends, for callers that look at it first.
pub(crate) struct Buffered {
    pub status: StatusCode,
    pub ctype: Option<hyper::header::HeaderValue>,
    pub body: Vec<u8>,
    /// The upstream's Retry-After, scrubbed (a throttled client needs it to back off)
    pub retry_after: Option<hyper::header::HeaderValue>,
}

impl Buffered {
    pub fn into_response(self) -> Response<Body> {
        let mut r = reply_with(self.status, self.ctype, self.body);
        if let Some(v) = self.retry_after {
            r.headers_mut().insert("retry-after", v);
        }
        r
    }
}

#[allow(clippy::result_large_err)]
pub(crate) async fn read_buffered(
    res: reqwest::Response,
    secrets: &[&[u8]],
    progress: Option<&Progress>,
) -> Result<Buffered, Response<Body>> {
    let retry_after = res.headers().get("retry-after").cloned();
    let (status, ctype, body) = read_reply(res, secrets, progress).await?;
    let retry_after = retry_after.and_then(|v| {
        let b = secrets
            .iter()
            .fold(v.as_bytes().to_vec(), |acc, s| scrub(&acc, s));
        hyper::header::HeaderValue::from_bytes(&b).ok()
    });
    Ok(Buffered {
        status,
        ctype,
        body,
        retry_after,
    })
}

/// The buffered reply, plus the upstream's Retry-After, on every route.
pub(crate) async fn buffered_reply(
    res: reqwest::Response,
    secrets: &[&[u8]],
    progress: Option<&Progress>,
) -> Response<Body> {
    match read_buffered(res, secrets, progress).await {
        Ok(b) => b.into_response(),
        Err(r) => r,
    }
}

/// Key-in-header route with `stream = true` (LLM APIs, git smart HTTP): the reply streams back as it arrives,
/// scrubbed of the key on the fly (for Basic also of its encoded pair), with no overall time limit: the connection's
/// watchdog cuts the call after the route's `stream_idle` without bytes moving in either direction (connecting and
/// waiting for the reply's start included; a Touch ID prompt is not). The request body (≤ the route's `max_body`) is
/// read whole first, before the key; with `stream_body` it is passed through as it arrives instead, whatever its
/// size, and isn't read until the service is unlocked.
#[allow(clippy::too_many_arguments)]
async fn forward_stream(
    vault: &Arc<Vault>,
    http: &reqwest::Client,
    service: &str,
    method: &str,
    route: &Route,
    sub: &str,
    req: Request<Incoming>,
    progress: &Arc<Progress>,
) -> Response<Body> {
    let svc = &vault.cfg.services[service];
    let st = route.stream.as_ref().expect("stream route");
    let p = if sub.is_empty() { "/" } else { sub };
    if !route.allow.iter().any(|r| r.matches(method, p)) {
        return reply(
            StatusCode::FORBIDDEN,
            &format!("{method} {} not allowed", log::printable(p)),
        );
    }
    let Ok(m) = reqwest::Method::from_bytes(method.as_bytes()) else {
        return reply(StatusCode::METHOD_NOT_ALLOWED, "bad method");
    };
    let (parts, body) = req.into_parts();
    let declared = match parts
        .headers
        .get("content-length")
        .map(|v| v.to_str().ok().and_then(|s| s.parse::<u64>().ok()))
    {
        None => None,
        Some(Some(n)) => Some(n),
        Some(None) => return reply(StatusCode::BAD_REQUEST, "bad content-length"),
    };
    let body = if st.stream_body {
        match declared {
            // neither Content-Length nor chunked: HTTP/1.1 says the body is empty
            None if !parts.headers.contains_key("transfer-encoding") => {
                Outgoing::Small(Bytes::new())
            }
            Some(0) => Outgoing::Small(Bytes::new()),
            n => Outgoing::Unsized(body, n),
        }
    } else {
        if declared.is_some_and(|n| n > st.max_body as u64) {
            return reply(StatusCode::PAYLOAD_TOO_LARGE, "request body too large");
        }
        match read_body(body, st.max_body, IDLE).await {
            Ok(b) => Outgoing::Small(b),
            Err(r) => return r,
        }
    };

    // allowed: from now on the watchdog decides (the route's idle limit, no overall one); a Touch ID prompt and
    // connecting are expected silence
    let what = format!("{service} {method} {}{}", route.prefix, log::printable(sub));
    progress.mark_streaming_idle(what.clone(), st.idle);
    progress.quiet_for(crate::vault::UNLOCK_TIMEOUT + Duration::from_secs(10));
    let key = match vault.key(service, false).await {
        Ok(k) => k,
        Err(e) => return reply(StatusCode::SERVICE_UNAVAILABLE, &e),
    };
    // the unlock is over: from here connecting and waiting for the reply count toward the idle limit
    progress.touch();
    let mut url = format!("{}{sub}", route.upstream);
    if let Some(q) = parts.uri.query() {
        url.push('?');
        url.push_str(q);
    }
    let auth = match &svc.basic {
        Some(user) => crate::basic::credential(user, &key),
        None => Zeroizing::new(svc.auth_format.replace("{key}", &key)),
    };
    let Ok(mut auth_value) = reqwest::header::HeaderValue::from_str(&auth) else {
        return reply(StatusCode::INTERNAL_SERVER_ERROR, "bad auth header");
    };
    auth_value.set_sensitive(true);
    // Scrubbed from the reply: the key, and for Basic also the encoded pair, which decodes back to it.
    let mut secrets: Vec<&[u8]> = vec![key.as_bytes()];
    if svc.basic.is_some() {
        secrets.push(&auth.as_bytes()[crate::basic::PREFIX.len()..]);
    }
    let mut out = http
        .request(m, &url)
        .header(svc.auth_header.as_str(), auth_value)
        .header("accept-encoding", "identity");
    for n in ["content-type", "accept"]
        .iter()
        .copied()
        .chain(st.forward_headers.iter().map(String::as_str))
    {
        for v in parts.headers.get_all(n) {
            out = out.header(n, v.clone());
        }
    }
    let out = match body {
        Outgoing::Small(b) if b.is_empty() => out,
        Outgoing::Small(b) => out.body(b),
        // every chunk handed on is progress for the watchdog; a client that stops sending is cut by it
        Outgoing::Unsized(body, n) => {
            let moved = progress.clone();
            let chunks = body
                .into_data_stream()
                .inspect_ok(move |_: &Bytes| moved.touch());
            let out = match n {
                Some(n) => out.header("content-length", n),
                None => out,
            };
            out.body(reqwest::Body::wrap_stream(chunks))
        }
        Outgoing::Stream(..) => unreachable!("stream routes don't build counted bodies"),
    };
    let res = match out.send().await {
        Ok(r) => r,
        Err(e) => return upstream_failed(&e),
    };
    progress.touch();
    if res
        .headers()
        .get("content-encoding")
        .is_some_and(|e| !e.as_bytes().eq_ignore_ascii_case(b"identity"))
    {
        return reply(StatusCode::BAD_GATEWAY, "upstream sent a compressed reply");
    }
    // HTTP/1 without a length or chunked framing ends at the connection's close: a cut-off reply would look whole
    let chunked = res.headers().get_all("transfer-encoding").iter().any(|v| {
        v.as_bytes()
            .to_ascii_lowercase()
            .windows(7)
            .any(|w| w == b"chunked")
    });
    let bodiless = method == "HEAD" || res.status() == reqwest::StatusCode::NO_CONTENT;
    if res.version() < reqwest::Version::HTTP_2
        && !bodiless
        && !chunked
        && res.headers().get("content-length").is_none()
    {
        return reply(
            StatusCode::BAD_GATEWAY,
            "upstream reply has no length, so a cut-off one couldn't be told apart",
        );
    }
    let mut b = Response::builder().status(res.status().as_u16());
    for n in ["content-type", "retry-after"] {
        if let Some(v) = res.headers().get(n)
            && let Ok(v) = hyper::header::HeaderValue::from_bytes(
                &secrets
                    .iter()
                    .fold(v.as_bytes().to_vec(), |acc, s| scrub(&acc, s)),
            )
        {
            b = b.header(n, v);
        }
    }
    let stream = Scrubbed {
        inner: Box::pin(res.bytes_stream()),
        scrubbers: secrets.iter().map(|s| Scrubber::new(s)).collect(),
        progress: progress.clone(),
        log: vault.cfg.log.clone(),
        what,
        done: false,
    };
    b.body(BodyExt::boxed(StreamBody::new(stream))).unwrap()
}

/// An upstream reply's bytes, scrubbed on the fly; each chunk is progress for the watchdog. A reply the upstream
/// breaks off is an error to the client (never a short success) and gets its own log line.
struct Scrubbed<S> {
    inner: S,
    /// One per secret, in a chain: each sees what the one before let through.
    scrubbers: Vec<Scrubber>,
    progress: Arc<Progress>,
    log: std::path::PathBuf,
    what: String,
    done: bool,
}

impl<S> futures_util::Stream for Scrubbed<S>
where
    S: futures_util::Stream<Item = reqwest::Result<Bytes>> + Unpin,
{
    type Item = Result<Frame<Bytes>, BoxError>;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        use std::task::Poll;
        let this = &mut *self;
        if this.done {
            return Poll::Ready(None);
        }
        loop {
            match std::pin::Pin::new(&mut this.inner).poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Ok(c))) => {
                    this.progress.touch();
                    let out = this
                        .scrubbers
                        .iter_mut()
                        .fold(c.to_vec(), |acc, s| s.push(&acc));
                    if !out.is_empty() {
                        return Poll::Ready(Some(Ok(Frame::data(Bytes::from(out)))));
                    }
                }
                Poll::Ready(Some(Err(e))) => {
                    this.done = true;
                    log::line(
                        &this.log,
                        &format!("{} reply broke off (upstream closed)", this.what),
                    );
                    return Poll::Ready(Some(Err(BoxError::from(e))));
                }
                Poll::Ready(None) => {
                    this.done = true;
                    // what each held back goes through the ones after it, then they give up their own
                    let mut rest = Vec::new();
                    for s in this.scrubbers.iter_mut() {
                        rest = s.push(&rest);
                        rest.extend(s.finish());
                    }
                    return Poll::Ready(if rest.is_empty() {
                        None
                    } else {
                        Some(Ok(Frame::data(Bytes::from(rest))))
                    });
                }
            }
        }
    }
}

/// The only `x-amz-*` headers a client may send: the payload hash, and two the signature replaces anyway.
const S3_CLIENT_AMZ_OK: [&str; 3] = ["x-amz-content-sha256", "x-amz-date", "x-amz-user-agent"];
/// Upstream headers a successful S3 reply keeps (multipart needs the ETag).
const S3_REPLY_HEADERS: [&str; 9] = [
    "content-type",
    "content-encoding",
    "content-disposition",
    "cache-control",
    "content-length",
    "content-range",
    "accept-ranges",
    "etag",
    "last-modified",
];

/// The request body as it goes upstream, with its SHA-256 (hex) or UNSIGNED-PAYLOAD.
enum Payload {
    Small(Bytes, String),
    Stream(Incoming, u64, String),
}

/// S3: check the operation, settle the payload hash, then the key (unlocking if needed), sign, forward.
/// Successful replies stream back as they are: the secret never went upstream, so it can't come back in them.
/// Error replies are small, buffered, and scrubbed of the access key id and secret.
#[allow(clippy::too_many_arguments)]
async fn forward_s3(
    vault: &Arc<Vault>,
    http: &reqwest::Client,
    service: &str,
    method: &str,
    route: &Route,
    sub: &str,
    req: Request<Incoming>,
    progress: &Arc<Progress>,
) -> Response<Body> {
    let svc = &vault.cfg.services[service];
    let cfg = route.s3.as_ref().expect("s3 route");
    let target = match s3::classify(method, sub, req.uri().query(), &cfg.key_prefixes) {
        Ok(t) => t,
        Err(e) => return reply(StatusCode::FORBIDDEN, &e),
    };
    if !cfg.ops.contains(&target.op) {
        return reply(
            StatusCode::FORBIDDEN,
            &format!("{} not allowed", target.op.name()),
        );
    }
    let (parts, body) = req.into_parts();
    // A header-selected variant (copy, SSE, tagging, metadata, checksums) is refused rather than silently changed.
    if let Some(h) = parts
        .headers
        .keys()
        .find(|h| h.as_str().starts_with("x-amz-") && !S3_CLIENT_AMZ_OK.contains(&h.as_str()))
    {
        return reply(
            StatusCode::FORBIDDEN,
            &format!("header {} not allowed", h.as_str()),
        );
    }
    // every check is made before the key: a refused call must never raise a Touch ID prompt
    for n in s3::FORWARDED_HEADERS
        .iter()
        .chain(&["x-amz-content-sha256"])
    {
        let mut values = parts.headers.get_all(*n).iter();
        let first = values.next();
        if values.next().is_some() {
            return reply(StatusCode::BAD_REQUEST, &format!("header {n} given twice"));
        }
        // a value that isn't visible ASCII would be dropped on the way, silently changing the call
        if first.is_some_and(|v| v.to_str().is_err()) {
            return reply(
                StatusCode::BAD_REQUEST,
                &format!("header {n}: only ASCII values (percent-encode, e.g. filename*=UTF-8'')"),
            );
        }
    }
    if parts.headers.get_all("content-encoding").iter().any(|v| {
        v.as_bytes()
            .to_ascii_lowercase()
            .windows(11)
            .any(|w| w == b"aws-chunked")
    }) {
        return reply(
            StatusCode::BAD_REQUEST,
            "aws-chunked bodies are not supported; send the body's SHA-256 in x-amz-content-sha256",
        );
    }
    let claimed = match parts
        .headers
        .get("x-amz-content-sha256")
        .map(|v| v.to_str())
    {
        None => None,
        Some(Ok(v)) if v == s3::UNSIGNED_PAYLOAD => {
            if !cfg.unsigned_payload {
                return reply(
                    StatusCode::FORBIDDEN,
                    "UNSIGNED-PAYLOAD is not enabled for this route; send the body's SHA-256",
                );
            }
            Some(v.to_string())
        }
        Some(v) => match v.ok().and_then(s3::client_hash) {
            Some(h) => Some(h),
            None => {
                return reply(
                    StatusCode::BAD_REQUEST,
                    "x-amz-content-sha256 must be the body's SHA-256 (hex)",
                );
            }
        },
    };
    let length = match parts
        .headers
        .get("content-length")
        .map(|v| v.to_str().ok().and_then(|s| s.parse::<u64>().ok()))
    {
        // neither Content-Length nor chunked: HTTP/1.1 says the body is empty
        None if !parts.headers.contains_key("transfer-encoding") => Some(0),
        None => None,
        Some(Some(n)) => Some(n),
        Some(None) => return reply(StatusCode::BAD_REQUEST, "bad content-length"),
    };
    let payload = match (claimed, target.op.streams_body()) {
        (Some(hash), true) => {
            let Some(n) = length else {
                return reply(StatusCode::LENGTH_REQUIRED, "content-length required");
            };
            if n > MAX_S3_BODY {
                return reply(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    &format!(
                        "body over {} MiB: use a multipart upload with smaller parts",
                        MAX_S3_BODY >> 20
                    ),
                );
            }
            Payload::Stream(body, n, hash)
        }
        (claimed, streams) => {
            if length.is_some_and(|n| n > MAX_REQUEST as u64) {
                let msg = if streams {
                    "bodies over 1 MiB need x-amz-content-sha256 (the body's SHA-256)"
                } else {
                    "request body too large"
                };
                return reply(StatusCode::PAYLOAD_TOO_LARGE, msg);
            }
            let b = match read_small(body, vault.cfg.s3_idle).await {
                Ok(b) => b,
                Err(r) => return r,
            };
            let hash = s3::sha256_hex(&b);
            if claimed.is_some_and(|c| c != hash && c != s3::UNSIGNED_PAYLOAD) {
                return reply(
                    StatusCode::BAD_REQUEST,
                    "x-amz-content-sha256 does not match the body",
                );
            }
            Payload::Small(b, hash)
        }
    };

    // allowed: from now on the watchdog (not the short limit) decides, and a Touch ID prompt is expected silence.
    // The watchdog is the one place S3 stalls are handled, in both directions: it also sees a client that stops
    // reading or an upstream that stops accepting, where nothing polls the streams.
    let what = format!("{service} {method} {}{}", route.prefix, log::printable(sub));
    progress.mark_streaming(what.clone());
    progress.quiet_for(crate::vault::UNLOCK_TIMEOUT + Duration::from_secs(10));
    let key = match vault.key(service, false).await {
        Ok(k) => k,
        Err(e) => return reply(StatusCode::SERVICE_UNAVAILABLE, &e),
    };
    // connecting to the upstream (and TLS) comes before any byte can move: expected silence too
    let (idle_limit, connect_limit) = (vault.cfg.s3_idle, vault.cfg.s3_connect_timeout);
    progress.quiet_for(connect_limit + idle_limit);
    let Some((access_key, secret)) = key.split_once('\n') else {
        return reply(StatusCode::INTERNAL_SERVER_ERROR, "bad key");
    };
    let mut url = format!("{}{}", route.upstream, target.path);
    if !target.query.is_empty() {
        url.push('?');
        url.push_str(&target.query);
    }
    // (all ASCII: checked above)
    let forwarded: Vec<(&str, &str)> = s3::FORWARDED_HEADERS
        .iter()
        .filter_map(|n| Some((*n, parts.headers.get(*n)?.to_str().ok()?)))
        .collect();
    let hash = match &payload {
        Payload::Small(_, h) | Payload::Stream(_, _, h) => h.as_str(),
    };
    let signed = match s3::sign_headers(
        method,
        &url,
        &forwarded,
        hash,
        &cfg.region,
        svc.sigv4.as_deref().unwrap_or("s3"),
        access_key,
        secret,
    ) {
        Ok(h) => h,
        Err(e) => return reply(StatusCode::INTERNAL_SERVER_ERROR, &e),
    };
    let Ok(m) = reqwest::Method::from_bytes(method.as_bytes()) else {
        return reply(StatusCode::METHOD_NOT_ALLOWED, "bad method");
    };
    let mut out = http.request(m, &url).header("accept-encoding", "identity");
    for (n, v) in forwarded.iter() {
        out = out.header(*n, *v);
    }
    for (n, v) in &signed {
        let Ok(mut v) = reqwest::header::HeaderValue::from_str(v) else {
            return reply(StatusCode::INTERNAL_SERVER_ERROR, "bad signature header");
        };
        v.set_sensitive(n.eq_ignore_ascii_case("authorization"));
        out = out.header(n.as_str(), v);
    }
    // Once the whole request is out, the upstream may be silent before replying: up to s3_reply_wait where it
    // has real work to do (storing an upload, assembling a multipart upload), s3_idle otherwise.
    let reply_limit = if target.op.streams_body() || target.op == s3::Op::CompleteMultipartUpload {
        vault.cfg.s3_reply_wait
    } else {
        idle_limit
    };
    // A small request is handed on whole before the connection exists, so its clock includes connecting; a
    // streamed one is only counted sent once its last byte went through the open connection.
    let small = !matches!(payload, Payload::Stream(..));
    let reply_clock = reply_limit + if small { connect_limit } else { Duration::ZERO };
    let changes = method != "GET" && method != "HEAD";
    // when a small request (e.g. CompleteMultipartUpload) went out: its reply, body included, must be done
    // within reply_limit of this
    let sent_at = tokio::time::Instant::now();
    let outgoing = match payload {
        // hyper sends no Content-Length for an empty body; some S3 front ends answer a bodiless POST/PUT with 411
        Payload::Small(b, _) if b.is_empty() && matches!(method, "POST" | "PUT") => {
            out = out.header("content-length", "0");
            Outgoing::Small(b)
        }
        Payload::Small(b, _) => Outgoing::Small(b),
        Payload::Stream(body, n, _) => Outgoing::Stream(body, n),
    };
    let res = match send_watched(out, outgoing, progress, reply_clock, idle_limit).await {
        Ok(r) => r,
        // a connect error means nothing reached the upstream, whatever the clock says
        Err(NotDone {
            sent: true,
            error: Some(e),
        }) if changes && !e.is_connect() => {
            return reply(
                StatusCode::BAD_GATEWAY,
                &format!("upstream failed after the request was sent: {OUTCOME_UNKNOWN}"),
            );
        }
        Err(NotDone { error: Some(e), .. }) => return upstream_failed(&e),
        Err(NotDone { error: None, .. }) => {
            return reply(
                StatusCode::GATEWAY_TIMEOUT,
                &format!(
                    "upstream sent no reply in time (s3_idle, or s3_reply_wait for uploads and completions): \
                     {OUTCOME_UNKNOWN}"
                ),
            );
        }
    };
    progress.touch();
    if !res.status().is_success() {
        // 304 and 412 need the validators, 416 the object size; a redirect's Location is not passed on
        // (Retry-After is kept by buffered_reply)
        let keep: Vec<_> = ["etag", "last-modified", "content-range"]
            .iter()
            .filter_map(|n| Some((*n, res.headers().get(*n)?.clone())))
            .collect();
        let mut r = buffered_reply(
            res,
            &[access_key.as_bytes(), secret.as_bytes()],
            Some(progress),
        )
        .await;
        for (n, v) in keep {
            r.headers_mut().insert(n, v);
        }
        return r;
    }
    // S3 may answer CompleteMultipartUpload with 200 and an <Error> body (the failure shows up after the headers
    // went out). A client checking only the status would think the object exists: make it a 502.
    if target.op == s3::Op::CompleteMultipartUpload {
        // The whole reply counts as the upstream's work: S3 may send the headers at once, then keep-alive spaces
        // (or nothing) while it assembles the parts, then the result. Silence is expected throughout, up to
        // s3_reply_wait.
        let left = reply_clock.saturating_sub(sent_at.elapsed());
        progress.quiet_for(left + idle_limit);
        let secrets = [access_key.as_bytes(), secret.as_bytes()];
        let read = read_reply(res, &secrets, None);
        let (status, ctype, body) = match tokio::time::timeout(left, read).await {
            Ok(Ok(r)) => r,
            Ok(Err(_)) => {
                return reply(
                    StatusCode::BAD_GATEWAY,
                    &format!(
                        "the upstream's CompleteMultipartUpload reply broke off or was unreadable: {OUTCOME_UNKNOWN}"
                    ),
                );
            }
            Err(_) => {
                return reply(
                    StatusCode::GATEWAY_TIMEOUT,
                    &format!(
                        "upstream did not finish CompleteMultipartUpload within s3_reply_wait: {OUTCOME_UNKNOWN}"
                    ),
                );
            }
        };
        progress.touch();
        // success is the result element, not just the absence of <Error>: an empty or cut-off body is no proof
        let has = |tag: &[u8]| body.windows(tag.len()).any(|w| w == tag);
        if has(b"<Error>") {
            return reply_with(StatusCode::BAD_GATEWAY, ctype, body);
        }
        if !has(b"<CompleteMultipartUploadResult") {
            return reply(
                StatusCode::BAD_GATEWAY,
                &format!(
                    "the upstream's CompleteMultipartUpload reply has no result: {OUTCOME_UNKNOWN}"
                ),
            );
        }
        return reply_with(status, ctype, body);
    }
    let keep: Vec<_> = S3_REPLY_HEADERS
        .iter()
        .filter_map(|n| {
            let v = res.headers().get(*n)?.clone();
            Some((hyper::header::HeaderName::from_static(n), v))
        })
        .collect();
    stream_reply(res, method, changes, keep, &vault.cfg.log, what, progress)
}

/// A request body as it goes upstream: whole, or streamed from the client (exactly `n` bytes).
pub(crate) enum Outgoing {
    Small(Bytes),
    Stream(Incoming, u64),
    /// Streamed from the client as it comes, with its length if the client declared one (stream routes with
    /// `stream_body`)
    Unsized(Incoming, Option<u64>),
}

/// Why `send_watched` has no reply: the request failed (`error`), or no reply came within the reply clock
/// (`error` None). `sent`: the whole request had been handed on, so a state-changing one may have been acted on.
pub(crate) struct NotDone {
    pub sent: bool,
    pub error: Option<reqwest::Error>,
}

/// Send `out` with `body`, keeping the connection's watchdog informed: a streamed body's bytes are progress, and
/// once the whole request is handed on, silence is expected for `reply_clock` (+ `idle`); a reply that hasn't
/// started by the end of `reply_clock` is given up on.
pub(crate) async fn send_watched(
    out: reqwest::RequestBuilder,
    body: Outgoing,
    progress: &Arc<Progress>,
    reply_clock: Duration,
    idle: Duration,
) -> Result<reqwest::Response, NotDone> {
    // Whether the whole request has been handed on: it starts the reply clock, and once a state-changing request
    // has gone out a failure can't tell whether the upstream acted on it.
    let (sent_tx, sent_rx) = tokio::sync::watch::channel(false);
    // called once the last request byte has been handed on: from then on silence is the upstream working
    let on_sent = {
        let progress = progress.clone();
        move || {
            if !sent_tx.send_replace(true) {
                progress.quiet_for(reply_clock + idle);
            }
        }
    };
    let out = match body {
        Outgoing::Small(b) => {
            // handed on whole before the connection exists (its reply clock includes connecting)
            on_sent();
            if b.is_empty() { out } else { out.body(b) }
        }
        Outgoing::Unsized(..) => unreachable!("only stream routes pass bodies through uncounted"),
        Outgoing::Stream(body, n) => {
            // counted, not waited for: hyper stops polling the body once Content-Length bytes are out, so the
            // stream's own end may never be seen
            if n == 0 {
                on_sent();
            }
            let progress = progress.clone();
            let mut sent = 0u64;
            let chunks = body.into_data_stream().inspect_ok(move |b: &Bytes| {
                progress.touch();
                sent += b.len() as u64;
                if sent >= n {
                    on_sent();
                }
            });
            out.header("content-length", n)
                .body(reqwest::Body::wrap_stream(chunks))
        }
    };
    let mut sent_seen = sent_rx.clone();
    let no_reply = async move {
        // a dropped sender (the request failed before its end) never starts the clock; send() reports that
        if sent_seen.wait_for(|s| *s).await.is_ok() {
            tokio::time::sleep(reply_clock).await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    tokio::select! {
        r = out.send() => r.map_err(|e| NotDone { sent: *sent_rx.borrow(), error: Some(e) }),
        _ = no_reply => Err(NotDone { sent: true, error: None }),
    }
}

/// A successful reply streamed back with `headers`. A body that ends when the connection closes can't be told from
/// one cut short: only replies that say how long they are (or are chunked, with an end marker) stream through.
/// `changes`: the request may have changed state, so a refused reply's outcome is unknown.
pub(crate) fn stream_reply(
    res: reqwest::Response,
    method: &str,
    changes: bool,
    headers: Vec<(hyper::header::HeaderName, hyper::header::HeaderValue)>,
    log_file: &std::path::Path,
    what: String,
    progress: &Arc<Progress>,
) -> Response<Body> {
    let chunked = res.headers().get_all("transfer-encoding").iter().any(|v| {
        v.as_bytes()
            .to_ascii_lowercase()
            .windows(7)
            .any(|w| w == b"chunked")
    });
    let bodiless = method == "HEAD" || res.status() == reqwest::StatusCode::NO_CONTENT;
    if !bodiless && !chunked && res.headers().get("content-length").is_none() {
        let msg = if changes {
            format!(
                "upstream reply has no length, so a cut-off one couldn't be told apart: {OUTCOME_UNKNOWN}"
            )
        } else {
            "upstream reply has no length, so a cut-off one couldn't be told apart".to_string()
        };
        return reply(StatusCode::BAD_GATEWAY, &msg);
    }
    let mut b = Response::builder().status(res.status().as_u16());
    for (n, v) in headers {
        b = b.header(n, v);
    }
    // The request is logged when the reply starts; a reply the upstream breaks off later gets its own line (a
    // stalled one is cut and logged by the watchdog).
    let log_file = log_file.to_path_buf();
    let moved = progress.clone();
    let stream = res
        .bytes_stream()
        .map_err(BoxError::from)
        .inspect_ok(move |_: &Bytes| moved.touch())
        .inspect_err(move |_: &BoxError| {
            log::line(
                &log_file,
                &format!("{what} reply broke off (upstream closed)"),
            )
        })
        .map_ok(Frame::data);
    b.body(BodyExt::boxed(StreamBody::new(stream))).unwrap()
}

#[cfg(test)]
mod tests {
    use super::scrub;
    use std::time::Duration;

    /// The protocol a client built from `builder` picks with a TLS server that offers both h2 and http/1.1.
    async fn negotiated(builder: reqwest::ClientBuilder) -> Vec<u8> {
        use tokio::io::AsyncWriteExt;
        use tokio_rustls::rustls;
        let ck = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()]).unwrap();
        let cert = ck.cert.der().clone();
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der());
        let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.clone()], key.into())
            .unwrap();
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(cfg));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (tcp, _) = l.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let alpn = tls.get_ref().1.alpn_protocol().unwrap_or_default().to_vec();
            if alpn == b"http/1.1" {
                let _ = tls
                    .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
                    .await;
            }
            alpn
        });
        let client = builder
            .add_root_certificate(reqwest::Certificate::from_der(&cert).unwrap())
            .build()
            .unwrap();
        let _ = client
            .get(format!("https://127.0.0.1:{port}/"))
            .send()
            .await;
        server.await.unwrap()
    }

    #[tokio::test]
    async fn s3_upstreams_speak_http1_only() {
        assert_eq!(
            negotiated(super::s3_builder(Duration::from_secs(30))).await,
            b"http/1.1"
        );
        // the same server and setup do get HTTP/2 from the other client: the check can tell them apart
        assert_eq!(negotiated(super::api_builder()).await, b"h2");
    }

    #[test]
    fn host_must_be_the_proxy() {
        let listen: std::net::SocketAddr = "127.0.0.1:7777".parse().unwrap();
        let h = |v: &str| {
            let mut m = hyper::HeaderMap::new();
            m.insert(hyper::header::HOST, v.parse().unwrap());
            m
        };
        for ok in ["127.0.0.1:7777", "localhost:7777", "LocalHost:7777"] {
            assert!(super::host_ok(&h(ok), listen), "{ok}");
        }
        for bad in [
            "evil.example:7777",
            "127.0.0.1:7778",
            "127.0.0.1",
            "localhost",
            "127.0.0.1.evil.example:7777",
        ] {
            assert!(!super::host_ok(&h(bad), listen), "{bad}");
        }
        assert!(!super::host_ok(&hyper::HeaderMap::new(), listen));
    }

    /// Streaming scrubbing gives exactly what scrubbing the whole reply gives, however it's cut into chunks, and
    /// holds back nothing that can't be the start of the key.
    #[test]
    fn scrubber_matches_scrub_at_every_split() {
        use super::Scrubber;
        let key = b"sk-ab12sk-ab9";
        let body: &[u8] =
            b"x sk-ab12sk-ab9 sk-ab12sk-ab12sk-ab9 sk-a end sk-ab12sk-ab9sk-ab12sk-ab9 s";
        let want = scrub(body, key);
        for i in 0..=body.len() {
            for j in i..=body.len() {
                let mut s = Scrubber::new(key);
                let mut got = s.push(&body[..i]);
                got.extend(s.push(&body[i..j]));
                got.extend(s.push(&body[j..]));
                got.extend(s.finish());
                assert_eq!(got, want, "split at {i},{j}");
            }
        }
        // byte by byte
        let mut s = Scrubber::new(key);
        let mut got: Vec<u8> = body.iter().flat_map(|b| s.push(&[*b])).collect();
        got.extend(s.finish());
        assert_eq!(got, want);
        // an SSE event that can't end in a key prefix goes out whole, at once
        let mut s = Scrubber::new(key);
        assert_eq!(s.push(b"data: {}\n\n"), b"data: {}\n\n");
        // a possible start of the key is held until the next chunk shows it isn't one
        assert_eq!(s.push(b"data: sk-a"), b"data: ");
        assert_eq!(s.push(b"x\n\n"), b"sk-ax\n\n");
    }

    #[test]
    fn scrubs_every_copy() {
        assert_eq!(
            scrub(b"a KEY b KEYKEY", b"KEY"),
            b"a [REDACTED] b [REDACTED][REDACTED]"
        );
        assert_eq!(scrub(b"KE", b"KEY"), b"KE");
        assert_eq!(scrub(b"nothing", b"KEY"), b"nothing");
    }
}
