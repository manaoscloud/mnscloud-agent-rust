use agent_rust_helper::{
    decode_frame, encode_request, serve_with_uid, HelperConfig, Operation, Request, Response,
    BUILD_TARGET, MAX_REQUEST_BYTES,
};
use std::{io, time::Duration};
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
};

fn config(temp: &TempDir) -> HelperConfig {
    HelperConfig {
        socket: temp.path().join("helper.sock"),
        agent_user: String::new(),
        agent_uid: nix::unistd::getuid().as_raw(),
        releases_root: temp.path().join("releases"),
        state_dir: temp.path().join("state"),
        root_state_dir: temp.path().join("root-state"),
        staging_dir: temp.path().join("staging"),
        target: BUILD_TARGET.into(),
        trusted_keys: Vec::new(),
        operation_timeout: Duration::from_secs(1),
        request_deadline: Duration::from_millis(200),
        version: "socket-test".into(),
        watchdog_deadline_secs: 180,
        systemctl_path: "systemctl".into(),
        ..Default::default()
    }
}

async fn start(temp: &TempDir, uid: u32) -> (tokio::task::JoinHandle<()>, std::path::PathBuf) {
    let cfg = config(temp);
    let path = cfg.socket.clone();
    let task = tokio::spawn(async move {
        let _ = serve_with_uid(cfg, uid).await;
    });
    for _ in 0..50 {
        if path.exists() {
            return (task, path);
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("helper socket did not start");
}

#[tokio::test]
async fn allowed_uid_answers_ping() {
    let temp = tempfile::tempdir().unwrap();
    let uid = nix::unistd::geteuid().as_raw();
    let (task, path) = start(&temp, uid).await;
    let mut stream = UnixStream::connect(path).await.unwrap();
    stream
        .write_all(
            &encode_request(&Request {
                operation: Operation::Ping,
            })
            .unwrap(),
        )
        .await
        .unwrap();
    let response = read_response(&mut stream).await.unwrap();
    assert_eq!(
        response.result,
        Some(agent_rust_helper::ResultValue::Version {
            version: "socket-test".into(),
            update_in_progress: false,
        })
    );
    task.abort();
}

#[tokio::test]
async fn disallowed_uid_connection_is_closed_without_answer() {
    if nix::unistd::geteuid().is_root() {
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let uid = nix::unistd::geteuid().as_raw().saturating_add(1);
    let (task, path) = start(&temp, uid).await;
    let mut stream = UnixStream::connect(path).await.unwrap();
    let mut byte = [0; 1];
    let read = tokio::time::timeout(Duration::from_millis(300), stream.read(&mut byte))
        .await
        .unwrap();
    assert_eq!(read.unwrap(), 0);
    task.abort();
}

#[tokio::test]
async fn idle_client_is_dropped_after_request_deadline() {
    let temp = tempfile::tempdir().unwrap();
    let uid = nix::unistd::geteuid().as_raw();
    let (task, path) = start(&temp, uid).await;
    let mut stream = UnixStream::connect(path).await.unwrap();
    let mut byte = [0; 1];
    let read = tokio::time::timeout(Duration::from_millis(500), stream.read(&mut byte))
        .await
        .unwrap();
    assert_eq!(read.unwrap(), 0);
    task.abort();
}

#[tokio::test]
async fn oversized_declared_frame_is_refused() {
    let temp = tempfile::tempdir().unwrap();
    let uid = nix::unistd::geteuid().as_raw();
    let (task, path) = start(&temp, uid).await;
    let mut stream = UnixStream::connect(path).await.unwrap();
    stream
        .write_all(&((MAX_REQUEST_BYTES as u32) + 1).to_be_bytes())
        .await
        .unwrap();
    let mut byte = [0; 1];
    let read = tokio::time::timeout(Duration::from_millis(300), stream.read(&mut byte))
        .await
        .unwrap();
    assert_eq!(read.unwrap(), 0);
    task.abort();
}

async fn read_response(stream: &mut UnixStream) -> io::Result<Response> {
    let mut prefix = [0; 4];
    stream.read_exact(&mut prefix).await?;
    let length = u32::from_be_bytes(prefix) as usize;
    let mut body = vec![0; length];
    stream.read_exact(&mut body).await?;
    decode_frame(
        &[prefix.as_slice(), body.as_slice()].concat(),
        agent_rust_helper::MAX_RESPONSE_BYTES,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}
