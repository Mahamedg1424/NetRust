//! Regression tests for vendored `meow-transport` stream correctness.
//!
//! `vendor/meow-transport` is excluded from the workspace, so CI's `--lib`
//! suites never execute tests inside that crate. Keeping these unit tests in
//! `netrust-core` exercises the public `GrpcLayer` and `XhttpLayer` surfaces
//! against real local sockets / pipes in every workspace test run.

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use meow_transport::Transport as _;
use meow_transport::grpc::{GrpcConfig, GrpcLayer, decode_gun_frame, encode_gun_frame};
use meow_transport::xhttp::{XhttpConfig, XhttpLayer};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

/// Decode chunked HTTP/1.1 body once the terminal zero chunk has arrived.
fn decode_http_chunks(raw: &[u8]) -> Option<Vec<u8>> {
    let head_end = raw.windows(4).position(|window| window == b"\r\n\r\n")?;
    let body = &raw[head_end + 4..];
    let mut pos = 0;
    let mut out = Vec::new();
    loop {
        let line_end = body[pos..]
            .windows(2)
            .position(|window| window == b"\r\n")?
            + pos;
        let line = std::str::from_utf8(&body[pos..line_end]).ok()?;
        let size = usize::from_str_radix(line.split(';').next().unwrap_or("").trim(), 16).ok()?;
        pos = line_end + 2;
        if size == 0 {
            return Some(out);
        }
        let end = pos.checked_add(size)?;
        if body.len() < end + 2 {
            return None;
        }
        out.extend_from_slice(&body[pos..end]);
        pos = end + 2;
    }
}

#[tokio::test]
async fn xhttp_h1_large_chunk_backpressure_never_duplicates_payload() {
    // 4 KiB pipe cannot hold a 16 KiB chunk in one pass, and the 32 KiB write
    // exceeds H1_WRITE_CHUNK so a retry with the full buffer must not re-queue
    // the already-flushed prefix.
    let (client_io, mut server_io) = tokio::io::duplex(4_096);
    let layer = XhttpLayer::new(XhttpConfig {
        path: String::from("/"),
        hosts: vec![String::from("cdn.example.com")],
        scheme: String::from("http"),
        mode: String::from("stream-one"),
        http1: true,
        ..XhttpConfig::default()
    });
    let mut stream = layer
        .connect(Box::new(client_io))
        .await
        .expect("xhttp http1 connect");

    let payload: Vec<u8> = (0..32_768usize).map(|index| (index % 251) as u8).collect();
    let writer_payload = payload.clone();
    let writer = tokio::spawn(async move {
        stream.write_all(&writer_payload).await?;
        stream.shutdown().await
    });

    // With the server not reading, the writer must remain parked on pipe
    // backpressure rather than claiming bytes it has not sent.
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert!(!writer.is_finished(), "writer bypassed pipe backpressure");

    let mut raw = Vec::new();
    let mut buf = [0u8; 8_192];
    let decoded = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(body) = decode_http_chunks(&raw) {
                return body;
            }
            let read = server_io.read(&mut buf).await.expect("read server bytes");
            assert!(read > 0, "server closed before terminal chunk");
            raw.extend_from_slice(&buf[..read]);
        }
    })
    .await
    .expect("complete chunked body arrived");

    writer
        .await
        .expect("writer task joined")
        .expect("writer flushed cleanly");
    assert_eq!(
        decoded, payload,
        "chunked body bytes must match exactly once"
    );
}

#[tokio::test]
async fn grpc_gun_write_stops_at_flow_control_window_until_released() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind local h2 server");
    let address = listener.local_addr().expect("local addr");
    let payload = vec![0xABu8; 32 * 1024];
    let expected_wire = encode_gun_frame(&payload);
    let expected_len = expected_wire.len();

    let (initial_done_tx, initial_done_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel();

    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.expect("accept gRPC client");
        let mut builder = h2::server::Builder::new();
        builder
            .initial_window_size(4_096)
            .initial_connection_window_size(4_096);
        let mut connection = builder
            .handshake::<_, &'static [u8]>(socket)
            .await
            .expect("h2 server handshake");
        let (request, mut respond) = connection
            .accept()
            .await
            .expect("connection accept some")
            .expect("connection accept ok");
        let response = http::Response::builder()
            .status(http::StatusCode::OK)
            .body(())
            .expect("response");
        let _response_send = respond
            .send_response(response, false)
            .expect("send response headers");
        let driver = tokio::spawn(async move {
            while let Some(accepted) = connection.accept().await {
                if accepted.is_err() {
                    break;
                }
            }
        });

        let mut body = request.into_body();
        let mut received = Vec::new();
        let mut held = Vec::new();
        let initial_deadline = tokio::time::Instant::now() + Duration::from_millis(250);
        loop {
            let now = tokio::time::Instant::now();
            if now >= initial_deadline {
                break;
            }
            let remaining = initial_deadline.saturating_duration_since(now);
            match tokio::time::timeout(remaining, body.data()).await {
                Ok(Some(Ok(bytes))) => {
                    received.extend_from_slice(&bytes);
                    held.push(bytes);
                }
                Ok(Some(Err(error))) => panic!("server body error: {error}"),
                Ok(None) | Err(_) => break,
            }
        }
        let initial_count = received.len();
        let _ = initial_done_tx.send(initial_count);

        let _ = release_rx.await;
        for chunk in held.drain(..) {
            let _ = body.flow_control().release_capacity(chunk.len());
        }
        while received.len() < expected_len {
            match tokio::time::timeout(Duration::from_secs(5), body.data())
                .await
                .expect("remaining body arrives")
            {
                Some(Ok(bytes)) => {
                    received.extend_from_slice(&bytes);
                    let _ = body.flow_control().release_capacity(bytes.len());
                }
                Some(Err(error)) => panic!("server body error after release: {error}"),
                None => break,
            }
        }
        driver.abort();
        received
    });

    let tcp = tokio::net::TcpStream::connect(address)
        .await
        .expect("dial local h2 server");
    let layer = GrpcLayer::new(GrpcConfig {
        service_name: String::from("GunService"),
        authority: String::from("edge.example.com"),
        path: Some(String::from("/GunService/Tun")),
    });
    let mut stream = layer.connect(Box::new(tcp)).await.expect("gRPC connect");

    let write_finished = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&write_finished);
    let client_write = tokio::spawn(async move {
        let result = stream.write(&payload).await;
        flag.store(true, Ordering::SeqCst);
        result.map(|_| stream)
    });

    let initial_bytes = tokio::time::timeout(Duration::from_secs(5), initial_done_rx)
        .await
        .expect("initial window phase finished")
        .expect("initial count delivered");
    assert!(
        initial_bytes <= 4_096,
        "server received {initial_bytes} bytes beyond 4096 window without WINDOW_UPDATE"
    );
    assert!(
        !write_finished.load(Ordering::SeqCst),
        "client write reported completion before peer released flow-control window"
    );

    let _ = release_tx.send(());
    let client_stream = tokio::time::timeout(Duration::from_secs(5), client_write)
        .await
        .expect("client write completed after window release")
        .expect("client write task joined")
        .expect("client write succeeded");
    drop(client_stream);

    let received = tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .expect("server finished reading")
        .expect("server task joined");
    assert_eq!(
        received, expected_wire,
        "one write of one payload must arrive as one complete gun frame"
    );
}

#[tokio::test]
async fn grpc_gun_partial_frame_then_eof_is_unexpected_eof() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind local h2 server");
    let address = listener.local_addr().expect("local addr");
    let (done_tx, done_rx) = tokio::sync::oneshot::channel();

    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.expect("accept gRPC client");
        let mut connection = h2::server::handshake(socket)
            .await
            .expect("h2 server handshake");
        let (request, mut respond) = connection
            .accept()
            .await
            .expect("connection accept some")
            .expect("connection accept ok");
        let response = http::Response::builder()
            .status(http::StatusCode::OK)
            .body(())
            .expect("response");
        let mut response_send = respond
            .send_response(response, false)
            .expect("send response headers");
        response_send
            .send_data(vec![0u8; 3].into(), true)
            .expect("send truncated gun frame");
        let driver = tokio::spawn(async move {
            while let Some(accepted) = connection.accept().await {
                if accepted.is_err() {
                    break;
                }
            }
        });
        let _ = done_rx.await;
        driver.abort();
        drop(request);
        drop(response_send);
    });

    let tcp = tokio::net::TcpStream::connect(address)
        .await
        .expect("dial local h2 server");
    let layer = GrpcLayer::new(GrpcConfig {
        service_name: String::from("GunService"),
        authority: String::from("edge.example.com"),
        path: Some(String::from("/GunService/Tun")),
    });
    let mut stream = layer.connect(Box::new(tcp)).await.expect("gRPC connect");
    let mut buf = [0u8; 64];
    let error = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
        .await
        .expect("read resolves with truncation error")
        .expect_err("truncated gun frame must not be a clean EOF");
    assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);

    let _ = done_tx.send(());
    server.await.expect("server task joined");
}

#[test]
fn gun_frame_decoder_rejects_wrapped_u64_varint() {
    // inner = 0x0A tag + 10-byte varint whose 10th byte is 0x02: shifting
    // `2 << 63` wraps to 0 in u64, which previously made payload_len = 0 and
    // was silently accepted as an empty payload.
    let varint: [u8; 10] = [0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02];
    let inner_len = 1 + varint.len();
    let mut frame = Vec::with_capacity(5 + inner_len);
    frame.push(0x00);
    frame.extend_from_slice((inner_len as u32).to_be_bytes().as_slice());
    frame.push(0x0A);
    frame.extend_from_slice(&varint);
    assert!(decode_gun_frame(&frame).is_err());

    let valid = encode_gun_frame(&[0x5Au8; 300]);
    assert_eq!(
        decode_gun_frame(&valid).expect("valid two-byte varint frame"),
        &[0x5Au8; 300][..]
    );
}
