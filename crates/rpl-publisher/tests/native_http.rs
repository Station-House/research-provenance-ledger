//! `ReqwestHttp` (m4) against small loopback servers in the test: redirects are never followed
//! (so the bearer credential never travels to another origin), the size cap holds for an
//! announced length and for a chunked body, requests time out, and errors carry no URL. Nothing
//! leaves the machine.

#![cfg(feature = "native")]

use std::{
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
    time::Duration,
};

use rpl_publisher::{Http, HttpError, native::ReqwestHttp};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

/// Reads one request (headers, and a body of its `Content-Length`); returns its head.
async fn read_request(stream: &mut TcpStream) -> String {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let end = loop {
        let n = stream.read(&mut chunk).await.unwrap_or(0);
        if n == 0 {
            return String::from_utf8_lossy(&buf).into_owned();
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
    };
    let head = String::from_utf8_lossy(&buf[..end]).into_owned();
    let len: usize = head
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse().ok())?
        })
        .unwrap_or(0);
    while buf.len() < end + len {
        let n = stream.read(&mut chunk).await.unwrap_or(0);
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    head
}

/// A server on an ephemeral loopback port answering every request with `response` (or never,
/// with `None`), counting requests and keeping the last request's head.
struct Server {
    url: String,
    requests: Arc<AtomicU32>,
    last_head: Arc<std::sync::Mutex<String>>,
    task: tokio::task::JoinHandle<()>,
}

impl Server {
    async fn start(response: Option<Vec<u8>>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let requests = Arc::new(AtomicU32::new(0));
        let last_head = Arc::new(std::sync::Mutex::new(String::new()));
        let (count, last) = (Arc::clone(&requests), Arc::clone(&last_head));
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let response = response.clone();
                let (count, last) = (Arc::clone(&count), Arc::clone(&last));
                tokio::spawn(async move {
                    let head = read_request(&mut stream).await;
                    count.fetch_add(1, Ordering::SeqCst);
                    *last.lock().unwrap() = head;
                    match response {
                        Some(r) => {
                            let _ = stream.write_all(&r).await;
                            let _ = stream.shutdown().await;
                        }
                        // Never answer; hold the connection open.
                        None => tokio::time::sleep(Duration::from_secs(30)).await,
                    }
                });
            }
        });
        Self {
            url,
            requests,
            last_head,
            task,
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn http(timeout_ms: u64) -> ReqwestHttp {
    ReqwestHttp::new(Duration::from_millis(timeout_ms)).unwrap()
}

#[tokio::test]
async fn redirects_are_returned_never_followed() {
    let elsewhere = Server::start(Some(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec(),
    ))
    .await;
    let redirect = format!(
        "HTTP/1.1 302 Found\r\nLocation: {}/stolen\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        elsewhere.url
    );
    let log = Server::start(Some(redirect.into_bytes())).await;
    let resp = http(5_000)
        .post(
            &format!("{}/seal", log.url),
            "application/octet-stream",
            &[("authorization", "Bearer secret-seal-token")],
            b"body",
            1024,
        )
        .await
        .unwrap();
    assert_eq!(resp.status, 302);
    assert_eq!(log.requests.load(Ordering::SeqCst), 1);
    assert!(
        log.last_head.lock().unwrap().contains("secret-seal-token"),
        "sent to the log itself"
    );
    assert_eq!(
        elsewhere.requests.load(Ordering::SeqCst),
        0,
        "the redirect target never saw a request (nor the token)"
    );
    // GETs too.
    let resp = http(5_000).get(&log.url, 1024).await.unwrap();
    assert_eq!(resp.status, 302);
    assert_eq!(elsewhere.requests.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn an_announced_length_over_the_cap_is_refused() {
    let mut response =
        b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\nConnection: close\r\n\r\n".to_vec();
    response.extend(vec![b'x'; 1000]);
    let server = Server::start(Some(response)).await;
    assert_eq!(
        http(5_000).get(&server.url, 999).await.unwrap_err(),
        HttpError::TooLarge { max: 999 }
    );
    let ok = http(5_000).get(&server.url, 1000).await.unwrap();
    assert_eq!(ok.body.len(), 1000);
}

#[tokio::test]
async fn a_chunked_body_over_the_cap_is_refused() {
    let mut response =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
    for _ in 0..10 {
        response.extend(b"64\r\n");
        response.extend(vec![b'y'; 100]);
        response.extend(b"\r\n");
    }
    response.extend(b"0\r\n\r\n");
    let server = Server::start(Some(response)).await;
    assert_eq!(
        http(5_000).get(&server.url, 950).await.unwrap_err(),
        HttpError::TooLarge { max: 950 }
    );
    let ok = http(5_000).get(&server.url, 1000).await.unwrap();
    assert_eq!(ok.body, vec![b'y'; 1000]);
}

#[tokio::test]
async fn a_silent_server_times_out() {
    let server = Server::start(None).await;
    let started = std::time::Instant::now();
    assert_eq!(
        http(300).get(&server.url, 1024).await.unwrap_err(),
        HttpError::Timeout
    );
    assert!(started.elapsed() < Duration::from_secs(10));
}

#[tokio::test]
async fn transport_errors_carry_no_url() {
    // A port nobody listens on: bind, note it, close.
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let url = format!("http://127.0.0.1:{port}/secret-path");
    match http(2_000).get(&url, 1024).await.unwrap_err() {
        HttpError::Transport(msg) => {
            assert!(!msg.contains("secret-path"), "{msg}");
            assert!(!msg.contains(&port.to_string()), "{msg}");
        }
        other => panic!("{other:?}"),
    }
}
