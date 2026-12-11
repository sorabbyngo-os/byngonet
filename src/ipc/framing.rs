//! Bounded length-prefixed message framing.
//!
//! Each frame consists of a four-byte, unsigned, big-endian payload length,
//! followed by exactly that many payload bytes. Payloads are opaque to this
//! module; callers are responsible for serialization and authorization.

use std::fmt;
use std::io::{self, Read, Write};

/// Default maximum payload size: one mebibyte.
pub const DEFAULT_MAX_FRAME_SIZE: usize = 1024 * 1024;

/// Errors produced while reading or writing a framed message.
#[derive(Debug)]
pub enum FrameError {
    /// An underlying reader or writer returned an I/O error.
    Io(io::Error),
    /// The declared or attempted payload exceeds the configured limit.
    FrameTooLarge {
        /// Payload size in bytes.
        length: usize,
        /// Maximum permitted payload size in bytes.
        max: usize,
    },
    /// The stream ended after only part of the four-byte header arrived.
    TruncatedHeader,
    /// The stream ended before the declared payload was fully received.
    TruncatedPayload {
        /// Number of payload bytes declared by the header.
        expected: usize,
    },
}

impl fmt::Display for FrameError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "frame I/O error: {error}"),
            Self::FrameTooLarge { length, max } => {
                write!(formatter, "frame size {length} exceeds maximum {max}")
            }
            Self::TruncatedHeader => write!(formatter, "truncated frame header"),
            Self::TruncatedPayload { expected } => {
                write!(
                    formatter,
                    "truncated frame payload; expected {expected} bytes"
                )
            }
        }
    }
}

impl std::error::Error for FrameError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

/// Reads one frame using [`DEFAULT_MAX_FRAME_SIZE`].
///
/// Returns `Ok(None)` only when the stream reaches EOF before any byte of a
/// new frame header is received. A partial header or payload is an error.
pub fn read_frame<R: Read>(reader: &mut R) -> Result<Option<Vec<u8>>, FrameError> {
    read_frame_with_limit(reader, DEFAULT_MAX_FRAME_SIZE)
}

/// Reads one frame while enforcing `max_frame_size`.
///
/// The length limit is checked before allocating the payload buffer.
pub fn read_frame_with_limit<R: Read>(
    reader: &mut R,
    max_frame_size: usize,
) -> Result<Option<Vec<u8>>, FrameError> {
    let mut header = [0_u8; 4];

    loop {
        match reader.read(&mut header[..1]) {
            Ok(0) => return Ok(None),
            Ok(_) => break,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(FrameError::Io(error)),
        }
    }

    reader.read_exact(&mut header[1..]).map_err(|error| {
        if error.kind() == io::ErrorKind::UnexpectedEof {
            FrameError::TruncatedHeader
        } else {
            FrameError::Io(error)
        }
    })?;

    let length = u32::from_be_bytes(header) as usize;

    if length > max_frame_size {
        return Err(FrameError::FrameTooLarge {
            length,
            max: max_frame_size,
        });
    }

    let mut payload = vec![0_u8; length];

    reader.read_exact(&mut payload).map_err(|error| {
        if error.kind() == io::ErrorKind::UnexpectedEof {
            FrameError::TruncatedPayload { expected: length }
        } else {
            FrameError::Io(error)
        }
    })?;

    Ok(Some(payload))
}

/// Writes one frame using [`DEFAULT_MAX_FRAME_SIZE`].
pub fn write_frame<W: Write>(writer: &mut W, payload: &[u8]) -> Result<(), FrameError> {
    write_frame_with_limit(writer, payload, DEFAULT_MAX_FRAME_SIZE)
}

/// Writes one frame while enforcing `max_frame_size`.
///
/// The frame header is written only after the payload size has been validated.
pub fn write_frame_with_limit<W: Write>(
    writer: &mut W,
    payload: &[u8],
    max_frame_size: usize,
) -> Result<(), FrameError> {
    let length = payload.len();
    let effective_max = max_frame_size.min(u32::MAX as usize);

    if length > effective_max {
        return Err(FrameError::FrameTooLarge {
            length,
            max: effective_max,
        });
    }

    let header = (length as u32).to_be_bytes();
    writer.write_all(&header).map_err(FrameError::Io)?;
    writer.write_all(payload).map_err(FrameError::Io)?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn writes_and_reads_a_frame() {
        let payload = b"byngonet local ipc";
        let mut encoded = Vec::new();

        write_frame(&mut encoded, payload).expect("frame write should succeed");

        assert_eq!(&encoded[..4], &(payload.len() as u32).to_be_bytes());

        let mut reader = Cursor::new(encoded);
        assert_eq!(
            read_frame(&mut reader).expect("frame read should succeed"),
            Some(payload.to_vec())
        );
        assert_eq!(read_frame(&mut reader).expect("EOF should be clean"), None);
    }

    #[test]
    fn supports_empty_payloads() {
        let mut encoded = Vec::new();
        write_frame(&mut encoded, &[]).expect("empty frame should be valid");

        let mut reader = Cursor::new(encoded);
        assert_eq!(read_frame(&mut reader).unwrap(), Some(Vec::new()));
    }

    #[test]
    fn reads_multiple_frames_from_one_stream() {
        let mut encoded = Vec::new();
        write_frame(&mut encoded, b"first").unwrap();
        write_frame(&mut encoded, b"second").unwrap();

        let mut reader = Cursor::new(encoded);
        assert_eq!(read_frame(&mut reader).unwrap(), Some(b"first".to_vec()));
        assert_eq!(read_frame(&mut reader).unwrap(), Some(b"second".to_vec()));
        assert_eq!(read_frame(&mut reader).unwrap(), None);
    }

    #[test]
    fn distinguishes_clean_eof_from_truncated_header() {
        let mut clean = Cursor::new(Vec::<u8>::new());
        assert!(read_frame(&mut clean).unwrap().is_none());

        let mut truncated = Cursor::new(vec![0_u8, 0_u8]);
        assert!(matches!(
            read_frame(&mut truncated),
            Err(FrameError::TruncatedHeader)
        ));
    }

    #[test]
    fn rejects_oversized_frame_before_payload_allocation() {
        let mut encoded = Vec::new();
        encoded.extend_from_slice(&5_u32.to_be_bytes());

        let mut reader = Cursor::new(encoded);
        assert!(matches!(
            read_frame_with_limit(&mut reader, 4),
            Err(FrameError::FrameTooLarge { length: 5, max: 4 })
        ));
    }

    #[test]
    fn detects_truncated_payload() {
        let mut encoded = Vec::new();
        encoded.extend_from_slice(&3_u32.to_be_bytes());
        encoded.extend_from_slice(b"ab");

        let mut reader = Cursor::new(encoded);
        assert!(matches!(
            read_frame(&mut reader),
            Err(FrameError::TruncatedPayload { expected: 3 })
        ));
    }

    #[test]
    fn rejects_oversized_write_without_writing_header() {
        let mut encoded = Vec::new();

        assert!(matches!(
            write_frame_with_limit(&mut encoded, b"12345", 4),
            Err(FrameError::FrameTooLarge { length: 5, max: 4 })
        ));

        assert!(encoded.is_empty());
    }
}
