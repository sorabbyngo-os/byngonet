use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::Duration;

use crate::core_service::{CoreAuthorizer, CoreResponse, CoreResponseStatus, CoreService};
use crate::ipc::protocol::{IpcEnvelope, IpcMessageType};
use crate::ipc::transport::{IpcConnection, IpcListener};

pub const CORE_WORKER_COUNT: usize = 8;
pub const CORE_WORKER_QUEUE_CAPACITY: usize = 4;
const ACCEPT_POLL_INTERVAL: Duration = Duration::from_millis(10);

pub struct CoreServer<A> {
    listener: IpcListener,
    service: CoreService<A>,
}

impl<A: CoreAuthorizer> CoreServer<A> {
    pub fn bind(socket_path: impl AsRef<Path>, authorizer: A) -> io::Result<Self> {
        Ok(Self {
            listener: IpcListener::bind(socket_path)?,
            service: CoreService::new(authorizer),
        })
    }

    pub fn socket_path(&self) -> &Path {
        self.listener.path()
    }

    pub fn run(self) -> io::Result<()>
    where
        A: Send + Sync + 'static,
    {
        self.run_until(Arc::new(AtomicBool::new(false)))
    }

    /// Runs until the supplied shutdown flag is set.
    ///
    /// Shutdown stops accepting new clients, drains queued connections,
    /// waits for active client sessions to finish, and joins every worker.
    pub fn run_until(self, shutdown: Arc<AtomicBool>) -> io::Result<()>
    where
        A: Send + Sync + 'static,
    {
        println!(
            "byngonet-core listening on {}",
            self.socket_path().display()
        );

        self.listener.set_nonblocking(true)?;

        let service = Arc::new(self.service);
        let mut senders = Vec::with_capacity(CORE_WORKER_COUNT);
        let mut worker_handles = Vec::with_capacity(CORE_WORKER_COUNT);

        for worker_index in 0..CORE_WORKER_COUNT {
            let (sender, receiver) =
                mpsc::sync_channel::<IpcConnection>(CORE_WORKER_QUEUE_CAPACITY);
            let worker_service = Arc::clone(&service);

            let handle = thread::Builder::new()
                .name(format!("byngonet-core-{worker_index}"))
                .spawn(move || {
                    while let Ok(connection) = receiver.recv() {
                        if let Err(error) = serve_connection(&worker_service, connection) {
                            eprintln!(
                                "byngonet-core: worker {worker_index} client connection ended: {error}"
                            );
                        }
                    }
                })?;

            senders.push(sender);
            worker_handles.push(handle);
        }

        let mut next_worker = 0;
        let mut run_error = None;

        while !shutdown.load(Ordering::Acquire) {
            let connection = match self.listener.accept() {
                Ok(connection) => connection,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(ACCEPT_POLL_INTERVAL);
                    continue;
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => {
                    run_error = Some(error);
                    break;
                }
            };

            let mut pending = Some(connection);
            let mut dispatched = false;
            let mut disconnected_workers = 0;

            for offset in 0..senders.len() {
                let worker_index = (next_worker + offset) % senders.len();
                let connection = pending
                    .take()
                    .expect("pending connection must be available");

                match senders[worker_index].try_send(connection) {
                    Ok(()) => {
                        next_worker = (worker_index + 1) % senders.len();
                        dispatched = true;
                        break;
                    }
                    Err(mpsc::TrySendError::Full(connection)) => {
                        pending = Some(connection);
                    }
                    Err(mpsc::TrySendError::Disconnected(connection)) => {
                        pending = Some(connection);
                        disconnected_workers += 1;
                    }
                }
            }

            if !dispatched {
                if disconnected_workers == senders.len() {
                    run_error = Some(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "all core IPC workers have stopped",
                    ));
                    break;
                }

                // All available worker queues are full. Reject this connection.
                drop(pending);
            }
        }

        // Closing all senders lets workers finish after their queued work.
        drop(senders);

        let mut worker_panicked = false;
        for handle in worker_handles {
            if handle.join().is_err() {
                worker_panicked = true;
            }
        }

        if let Some(error) = run_error {
            return Err(error);
        }

        if worker_panicked {
            return Err(io::Error::other("a core IPC worker panicked"));
        }

        Ok(())
    }
}

fn serve_connection<A: CoreAuthorizer>(
    service: &CoreService<A>,
    mut connection: IpcConnection,
) -> Result<(), String> {
    let peer = connection.peer_credentials();

    loop {
        let envelope = connection
            .read_message()
            .map_err(|error| error.to_string())?;

        let Some(envelope) = envelope else {
            return Ok(());
        };

        let request_id: [u8; 16] = envelope
            .request_id
            .as_slice()
            .try_into()
            .map_err(|_| "invalid request ID length".to_owned())?;

        let response = match service.handle(peer, envelope) {
            Ok(response) => response,
            Err(error) => {
                let payload = CoreResponse {
                    status: CoreResponseStatus::Error as i32,
                    service_name: "byngonet-core".to_owned(),
                    version: env!("CARGO_PKG_VERSION").to_owned(),
                    message: error.to_string(),
                    capabilities: Vec::new(),
                };

                IpcEnvelope::new(
                    IpcMessageType::Error,
                    request_id,
                    prost::Message::encode_to_vec(&payload),
                )
            }
        };

        connection
            .write_message(&response)
            .map_err(|error| error.to_string())?;
    }
}
