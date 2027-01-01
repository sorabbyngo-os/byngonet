//! Native Bluetooth L2CAP message transport adapter.

use std::io;
use std::os::fd::OwnedFd;
use std::time::Instant;

use byngonet_security::wire_v2::MAX_SECURITY_MESSAGE_V2_SIZE;

use super::connector_v2::{ConnectedTransport, TransportError};

pub struct BluetoothTransportV2 {
    socket: Option<OwnedFd>,
}

impl BluetoothTransportV2 {
    pub fn new(socket: OwnedFd) -> Self {
        Self {
            socket: Some(socket),
        }
    }
}

impl ConnectedTransport for BluetoothTransportV2 {
    fn send_message(&mut self, message: &[u8], deadline: Instant) -> Result<(), TransportError> {
        let socket = self.socket.as_ref().ok_or(TransportError::Closed)?;
        if message.is_empty() {
            return Err(TransportError::InvalidMessageBoundary);
        }
        if message.len() > MAX_SECURITY_MESSAGE_V2_SIZE {
            return Err(TransportError::MessageTooLarge);
        }
        let result = byngonet_bluetooth::l2cap::send_record_until(socket, message, deadline)
            .map(|_| ())
            .map_err(map_io_error);
        if let Err(error) = &result {
            if !matches!(error, TransportError::Timeout) {
                self.socket.take();
            }
        }
        result
    }

    fn receive_message(
        &mut self,
        buffer: &mut [u8; MAX_SECURITY_MESSAGE_V2_SIZE],
        deadline: Instant,
    ) -> Result<usize, TransportError> {
        let socket = self.socket.as_ref().ok_or(TransportError::Closed)?;
        let record = match byngonet_bluetooth::l2cap::receive_record_until(socket, deadline) {
            Ok(record) => record,
            Err(error) => {
                let error = map_io_error(error);
                if !matches!(error, TransportError::Timeout) {
                    self.socket.take();
                }
                return Err(error);
            }
        };
        if record.is_empty() {
            self.socket.take();
            return Err(TransportError::InvalidMessageBoundary);
        }
        if record.len() > buffer.len() {
            self.socket.take();
            return Err(TransportError::MessageTooLarge);
        }
        buffer[..record.len()].copy_from_slice(&record);
        Ok(record.len())
    }

    fn close(&mut self) -> Result<(), TransportError> {
        self.socket.take();
        Ok(())
    }
}

fn map_io_error(error: io::Error) -> TransportError {
    match error.kind() {
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => TransportError::Timeout,
        io::ErrorKind::UnexpectedEof
        | io::ErrorKind::BrokenPipe
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::NotConnected => TransportError::Closed,
        io::ErrorKind::InvalidData => TransportError::InvalidMessageBoundary,
        _ => TransportError::IoFailure,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receive_timeout_preserves_socket_for_retry() {
        let socket = byngonet_bluetooth::l2cap::socket().unwrap();
        let mut transport = BluetoothTransportV2::new(socket);
        let mut buffer = [0_u8; MAX_SECURITY_MESSAGE_V2_SIZE];
        let deadline = Instant::now() - std::time::Duration::from_millis(1);

        assert_eq!(
            transport.receive_message(&mut buffer, deadline),
            Err(TransportError::Timeout)
        );
        assert!(transport.socket.is_some());
    }
}
