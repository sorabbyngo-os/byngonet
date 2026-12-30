#![cfg(target_os = "linux")]

use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use byngonet::core_server::CoreServer;
use byngonet::core_service::{
    CoreOperation, CoreRequest, CoreResponse, CoreResponseStatus, SameUidCoreAuthorizer,
};
use byngonet::ipc::correlation::RequestTracker;
use byngonet::ipc::protocol::IpcMessageType;
use byngonet::ipc::transport::{IpcConnection, connect};
use prost::Message;

fn connect_with_retry(path: &std::path::Path) -> IpcConnection {
    for _ in 0..100 {
        match connect(path) {
            Ok(connection) => return connection,
            Err(_) => thread::sleep(Duration::from_millis(10)),
        }
    }

    panic!("core server did not accept connections");
}

#[test]
fn core_handles_concurrent_clients_and_shuts_down_cleanly() {
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();

    let directory = std::env::temp_dir().join(format!(
        "byngonet-core-test-{}-{unique}",
        std::process::id()
    ));

    std::fs::create_dir(&directory).unwrap();
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();

    let socket_path = directory.join("core.sock");
    let server_path = socket_path.clone();
    let uid = unsafe { libc::geteuid() };
    let shutdown = Arc::new(AtomicBool::new(false));
    let server_shutdown = Arc::clone(&shutdown);

    let server = thread::spawn(move || {
        let server = CoreServer::bind(server_path, SameUidCoreAuthorizer::new(uid)).unwrap();
        server.run_until(server_shutdown)
    });

    // Keep this connection idle while the second client makes a request.
    let idle_connection = connect_with_retry(&socket_path);
    let mut active_connection = connect_with_retry(&socket_path);

    let mut tracker = RequestTracker::new().unwrap();
    let request = tracker
        .create_request(
            CoreRequest {
                operation: CoreOperation::Ping as i32,
            }
            .encode_to_vec(),
        )
        .unwrap();

    active_connection.write_message(&request).unwrap();

    let response = active_connection
        .read_message()
        .unwrap()
        .expect("core closed connection without a response");

    assert_eq!(response.kind().unwrap(), IpcMessageType::Response);

    let response_payload = response.payload.clone();
    tracker.accept_response(response).unwrap();

    let payload = CoreResponse::decode(response_payload.as_slice()).unwrap();
    assert_eq!(payload.status, CoreResponseStatus::Ok as i32);
    assert_eq!(payload.message, "pong");

    drop(active_connection);
    drop(idle_connection);

    shutdown.store(true, Ordering::Release);
    server.join().unwrap().unwrap();

    assert!(!socket_path.exists());
    std::fs::remove_dir_all(directory).unwrap();
}
