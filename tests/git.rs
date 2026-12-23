//! Git smart HTTP end to end (a stream route with `stream_body` on a Basic service): real daemon, real `age`, fake
//! key, the real `git` client, and `git http-backend` behind an upstream that wants the key as HTTP Basic.

use bytes::Bytes;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::Frame;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

mod common;
use common::{BIN, age_identity, free_port, seal, sh, start_daemon};

/// What the upstream saw.
#[derive(Default)]
struct Seen {
    /// "METHOD path" of every request that carried the right credential
    calls: Vec<String>,
    /// Requests without it
    refused: usize,
    /// The credential as the upstream wants it (`Basic …`)
    auth: String,
    /// Largest request body, and whether one came without a Content-Length (chunked)
    largest_body: usize,
    chunked: bool,
    git_protocol: Vec<String>,
}

type Body = http_body_util::combinators::BoxBody<Bytes, std::convert::Infallible>;

fn chunked(data: Vec<u8>) -> Body {
    let chunks: Vec<_> = data
        .chunks(64 << 10)
        .map(|c| Ok::<_, std::convert::Infallible>(Frame::data(Bytes::copy_from_slice(c))))
        .collect();
    BodyExt::boxed(StreamBody::new(futures_util::stream::iter(chunks)))
}

/// One request handed to `git http-backend` as CGI; its reply goes back without a length (chunked).
async fn cgi(
    root: &Path,
    req: hyper::Request<hyper::body::Incoming>,
    seen: &Mutex<Seen>,
) -> hyper::Response<Body> {
    let h = |n: &str| {
        req.headers()
            .get(n)
            .map(|v| v.to_str().unwrap().to_string())
    };
    let mut cmd = tokio::process::Command::new("git");
    cmd.arg("http-backend")
        .env("GIT_PROJECT_ROOT", root)
        .env("GIT_HTTP_EXPORT_ALL", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("REQUEST_METHOD", req.method().as_str())
        .env("PATH_INFO", req.uri().path().strip_prefix("/git").unwrap())
        .env("QUERY_STRING", req.uri().query().unwrap_or(""))
        // a logged-in user: http-backend then accepts pushes
        .env("REMOTE_USER", "tester")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null());
    for (header, var) in [
        ("content-type", "CONTENT_TYPE"),
        ("content-encoding", "HTTP_CONTENT_ENCODING"),
        ("git-protocol", "GIT_PROTOCOL"),
    ] {
        if let Some(v) = h(header) {
            cmd.env(var, v);
        }
    }
    {
        let mut s = seen.lock().unwrap();
        s.chunked |= req.method() == "POST" && h("content-length").is_none();
        s.git_protocol.extend(h("git-protocol"));
    }
    let mut child = cmd.spawn().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = child.stdout.take().unwrap();
    let mut body = req.into_body();
    let feed = async {
        let mut n = 0;
        while let Some(Ok(f)) = body.frame().await {
            if let Ok(d) = f.into_data() {
                n += d.len();
                if stdin.write_all(&d).await.is_err() {
                    break;
                }
            }
        }
        drop(stdin);
        n
    };
    let mut out = Vec::new();
    let (n, _) = tokio::join!(feed, stdout.read_to_end(&mut out));
    let _ = child.wait().await;
    {
        let mut s = seen.lock().unwrap();
        s.largest_body = s.largest_body.max(n);
    }
    let cut = out.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let mut res = hyper::Response::builder();
    for line in String::from_utf8_lossy(&out[..cut]).split("\r\n") {
        let (name, value) = line.split_once(": ").unwrap();
        if name.eq_ignore_ascii_case("status") {
            res = res.status(value[..3].parse::<u16>().unwrap());
        } else {
            res = res.header(name, value);
        }
    }
    res.body(chunked(out[cut + 4..].to_vec())).unwrap()
}

async fn upstream(root: PathBuf, seen: Arc<Mutex<Seen>>) -> u16 {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (c, _) = l.accept().await.unwrap();
            let (root, seen) = (root.clone(), seen.clone());
            tokio::spawn(async move {
                let svc = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                    let (root, seen) = (root.clone(), seen.clone());
                    async move {
                        let auth = req
                            .headers()
                            .get("authorization")
                            .map(|v| v.to_str().unwrap().to_string())
                            .unwrap_or_default();
                        let call = format!("{} {}", req.method(), req.uri().path());
                        {
                            let mut s = seen.lock().unwrap();
                            if auth != s.auth {
                                s.refused += 1;
                                return Ok(hyper::Response::builder()
                                    .status(401)
                                    .body(Full::new(Bytes::new()).boxed())
                                    .unwrap());
                            }
                            s.calls.push(call);
                        }
                        let res = if req.uri().path() == "/git/echo" {
                            // the credential back, whole and cut in two
                            let a = auth.strip_prefix("Basic ").unwrap().as_bytes();
                            let (x, y) = a.split_at(a.len() / 2);
                            let frames = [
                                [b"whole:".as_slice(), a, b"\nsplit:", x].concat(),
                                [y, b"\n"].concat(),
                            ]
                            .map(|c| Ok(Frame::data(Bytes::from(c))));
                            hyper::Response::builder()
                                .header("content-type", "text/plain")
                                .body(BodyExt::boxed(StreamBody::new(futures_util::stream::iter(
                                    frames,
                                ))))
                                .unwrap()
                        } else {
                            cgi(&root, req, &seen).await
                        };
                        Ok::<_, std::convert::Infallible>(res)
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(c), svc)
                    .await;
            });
        }
    });
    port
}

struct Env {
    dir: tempfile::TempDir,
    cfg: PathBuf,
    key: String,
    base: String,
    seen: Arc<Mutex<Seen>>,
    daemon: Option<Child>,
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = Command::new(BIN)
            .arg("stop")
            .env("CREDPROXY_CONFIG", &self.cfg)
            .output();
        if let Some(mut d) = self.daemon.take() {
            let _ = d.wait();
        }
    }
}

impl Env {
    fn path(&self, p: &str) -> PathBuf {
        self.dir.path().join(p)
    }

    fn token(&self) -> String {
        let out = sh(Command::new(BIN)
            .args(["token", "ado"])
            .env("CREDPROXY_CONFIG", &self.cfg))
        .stdout;
        String::from_utf8(out).unwrap().trim().to_string()
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.path("credproxy.log")).unwrap_or_default()
    }

    /// `git <args>` in `cwd`, with no config but its own: the token comes from a credential helper that asks
    /// credproxy, and goes out on the first request (credproxy's 401 carries no challenge).
    fn git(&self, cwd: &Path, args: &[&str]) -> Output {
        let helper = format!(
            "!f() {{ test \"$1\" = get && printf 'username=\\npassword=%s\\n' \"$('{BIN}' token ado)\"; }}; f"
        );
        Command::new("git")
            .current_dir(cwd)
            .args(["-c", "credential.helper="])
            .args(["-c", &format!("credential.helper={helper}")])
            .args(["-c", "http.proactiveAuth=basic"])
            .args(["-c", "protocol.version=2"])
            .args(args)
            .env("CREDPROXY_CONFIG", &self.cfg)
            .env("HOME", self.dir.path())
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@example.invalid")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@example.invalid")
            .output()
            .unwrap()
    }

    fn git_ok(&self, cwd: &Path, args: &[&str]) -> String {
        let o = self.git(cwd, args);
        assert!(
            o.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        self.no_secret(&o);
        String::from_utf8_lossy(&o.stdout).trim().to_string()
    }

    /// Nothing git printed holds the key or its Basic encoding.
    fn no_secret(&self, o: &Output) {
        let pair = self.seen.lock().unwrap().auth.clone();
        let pair = pair.strip_prefix("Basic ").unwrap();
        for out in [&o.stdout, &o.stderr] {
            let s = String::from_utf8_lossy(out);
            assert!(!s.contains(&self.key) && !s.contains(pair), "{s}");
        }
    }
}

/// `n` bytes that don't compress, so packs carrying them are at least that large.
fn noise(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    for c in v.chunks_mut(256) {
        getrandom::fill(c).unwrap();
    }
    v
}

async fn setup() -> Env {
    let dir = tempfile::Builder::new().prefix("cp").tempdir().unwrap();
    let d = dir.path();
    let mut rnd = [0u8; 12];
    getrandom::fill(&mut rnd).unwrap();
    let key = format!(
        "fk_{}",
        rnd.iter().map(|b| format!("{b:02x}")).collect::<String>()
    );
    let b64 = sh(Command::new("/bin/sh")
        .arg("-c")
        .arg(format!("printf ':%s' '{key}' | base64")))
    .stdout;
    let seen = Arc::new(Mutex::new(Seen {
        auth: format!("Basic {}", String::from_utf8(b64).unwrap().trim()),
        ..Seen::default()
    }));
    std::fs::create_dir_all(d.join("up")).unwrap();
    let port = upstream(d.join("up"), seen.clone()).await;
    let listen = free_port();
    let public = age_identity(d);
    seal(&public, d.join("secrets/ado/pat.age"), &format!("{key}\n"));
    let cfg = d.join("config.toml");
    std::fs::write(
        &cfg,
        format!(
            r#"listen = "127.0.0.1:{listen}"
identity = "{d}/id.txt"
secrets_dir = "{d}/secrets"
runtime_dir = "{d}/run"
log = "{d}/credproxy.log"

[services.ado]
secret = "ado/pat"
auth = {{ basic = {{}} }}

[[services.ado.routes]]
prefix = "/git"
upstream = "http://127.0.0.1:{port}/git"
allow = ["GET /{{repo}}/info/refs", "POST /{{repo}}/git-upload-pack", "POST /repo.git/git-receive-pack",
         "GET /echo"]
stream = true
stream_body = true
stream_idle = "30s"
forward_headers = ["Git-Protocol", "Content-Encoding"]
"#,
            d = d.display(),
        ),
    )
    .unwrap();
    let daemon = start_daemon(&cfg).await;
    sh(Command::new(BIN)
        .args(["unlock", "ado"])
        .env("CREDPROXY_CONFIG", &cfg));
    let env = Env {
        dir,
        cfg,
        key,
        base: format!("http://127.0.0.1:{listen}/ado/git"),
        seen,
        daemon: Some(daemon),
    };
    // two repositories at the upstream, each with one commit holding 18 MiB of noise (more than the 16 MiB a
    // buffered reply may have)
    let seed = env.path("seed");
    std::fs::create_dir_all(&seed).unwrap();
    env.git_ok(&seed, &["init", "-q", "-b", "main"]);
    std::fs::write(seed.join("big.bin"), noise(18 << 20)).unwrap();
    env.git_ok(&seed, &["add", "big.bin"]);
    env.git_ok(&seed, &["commit", "-q", "-m", "seed"]);
    for repo in ["repo.git", "other.git"] {
        let bare = env.path("up").join(repo);
        env.git_ok(
            &seed,
            &["clone", "-q", "--bare", ".", bare.to_str().unwrap()],
        );
    }
    env
}

/// Clone, push (a pack larger than any buffered body, sent chunked), fetch and delete a branch, all through
/// credproxy with the token from a credential helper; the bytes arrive exactly, and neither the key nor its Basic
/// encoding shows up in anything git prints or credproxy logs.
#[tokio::test(flavor = "multi_thread")]
async fn clone_push_fetch_and_delete_a_branch() {
    let env = setup().await;
    let d = env.dir.path().to_path_buf();
    let url = format!("{}/repo.git", env.base);
    env.git_ok(&d, &["clone", "-q", &url, "work"]);
    let work = env.path("work");
    assert_eq!(
        std::fs::read(work.join("big.bin")).unwrap(),
        std::fs::read(env.path("seed/big.bin")).unwrap()
    );
    // the remote URL holds no credential
    assert_eq!(env.git_ok(&work, &["remote", "get-url", "origin"]), url);

    env.git_ok(&work, &["switch", "-q", "-c", "scratch"]);
    std::fs::write(work.join("more.bin"), noise(12 << 20)).unwrap();
    env.git_ok(&work, &["add", "more.bin"]);
    env.git_ok(&work, &["commit", "-q", "-m", "more"]);
    env.git_ok(&work, &["push", "-q", "origin", "scratch"]);
    let head = env.git_ok(&work, &["rev-parse", "HEAD"]);
    let bare = env.path("up/repo.git");
    assert_eq!(
        env.git_ok(&bare, &["rev-parse", "refs/heads/scratch"]),
        head
    );
    assert_eq!(
        env.git_ok(&bare, &["cat-file", "-s", "scratch:more.bin"]),
        (12 << 20).to_string()
    );
    {
        let s = env.seen.lock().unwrap();
        // the push's pack went through whole, without a declared length: nothing buffered it
        assert!(s.largest_body > 12 << 20, "{}", s.largest_body);
        assert!(s.chunked);
        assert!(s.git_protocol.iter().any(|p| p == "version=2"));
        assert_eq!(s.refused, 0);
    }

    // a second clone sees the pushed branch; a fetch after it is deleted prunes it
    env.git_ok(&d, &["clone", "-q", "--branch", "scratch", &url, "second"]);
    let second = env.path("second");
    assert_eq!(
        std::fs::read(second.join("more.bin")).unwrap(),
        std::fs::read(work.join("more.bin")).unwrap()
    );
    env.git_ok(&work, &["push", "-q", "origin", "--delete", "scratch"]);
    assert!(
        !env.git(
            &bare,
            &["rev-parse", "--verify", "-q", "refs/heads/scratch"]
        )
        .status
        .success()
    );
    env.git_ok(&second, &["fetch", "-q", "--prune", "origin"]);
    let remote = env.git_ok(
        &second,
        &["for-each-ref", "--format=%(refname)", "refs/remotes"],
    );
    assert!(
        remote.contains("refs/remotes/origin/main") && !remote.contains("scratch"),
        "{remote}"
    );

    let log = env.log();
    assert!(
        log.contains("ado POST /git/repo.git/git-receive-pack 200"),
        "{log}"
    );
    let pair = env.seen.lock().unwrap().auth.clone();
    assert!(!log.contains(&env.key) && !log.contains(pair.strip_prefix("Basic ").unwrap()));
}

/// A repository the allowlist lets git read but not push to: the clone works, the push is refused by credproxy and
/// its pack never reaches the upstream.
#[tokio::test(flavor = "multi_thread")]
async fn push_needs_its_own_rule() {
    let env = setup().await;
    let d = env.dir.path().to_path_buf();
    env.git_ok(
        &d,
        &["clone", "-q", &format!("{}/other.git", env.base), "other"],
    );
    let other = env.path("other");
    std::fs::write(other.join("f"), "x").unwrap();
    env.git_ok(&other, &["add", "f"]);
    env.git_ok(&other, &["commit", "-q", "-m", "f"]);
    let o = env.git(&other, &["push", "origin", "HEAD:refs/heads/scratch"]);
    assert!(!o.status.success());
    env.no_secret(&o);
    assert!(String::from_utf8_lossy(&o.stderr).contains("403"));
    let s = env.seen.lock().unwrap();
    assert!(
        !s.calls
            .iter()
            .any(|c| c == "POST /git/other.git/git-receive-pack"),
        "{:?}",
        s.calls
    );
    assert!(
        env.log()
            .contains("ado POST /git/other.git/git-receive-pack 403")
    );
}

/// Without the token nothing reaches the upstream, and a streamed reply that echoes the credential comes back
/// without the key's Basic encoding, whole or cut across chunks.
#[tokio::test(flavor = "multi_thread")]
async fn token_needed_and_credential_scrubbed() {
    let env = setup().await;
    let http = reqwest::Client::new();
    let refs = format!("{}/repo.git/info/refs?service=git-upload-pack", env.base);
    for req in [
        http.get(&refs),
        http.get(&refs).basic_auth("", Some("wrong")),
        http.get(&refs).bearer_auth(env.token()),
        // the key itself is not a way in
        http.get(&refs).basic_auth("", Some(&env.key)),
    ] {
        assert_eq!(req.send().await.unwrap().status(), 401);
    }
    assert!(env.seen.lock().unwrap().calls.is_empty());
    // paths git never asks for (dumb HTTP, other services) are refused
    for path in ["/repo.git/HEAD", "/repo.git/objects/info/packs"] {
        let r = http
            .get(format!("{}{path}", env.base))
            .basic_auth("", Some(env.token()))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 403, "{path}");
    }
    assert!(env.seen.lock().unwrap().calls.is_empty());

    let r = http
        .get(format!("{}/echo", env.base))
        .basic_auth("", Some(env.token()))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(
        r.text().await.unwrap(),
        "whole:[REDACTED]\nsplit:[REDACTED]\n"
    );
    assert_eq!(env.seen.lock().unwrap().refused, 0);
}
