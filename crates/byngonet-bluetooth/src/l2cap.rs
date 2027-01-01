use std::io;
use std::mem::size_of;
use std::os::fd::{FromRawFd, OwnedFd};

const AF_BLUETOOTH: libc::c_int = 31;
const BTPROTO_L2CAP: libc::c_int = 0;
const SOCK_SEQPACKET: libc::c_int = libc::SOCK_SEQPACKET;

#[derive(Clone, Copy)]
#[repr(C)]
struct SockAddrL2 {
    family: libc::sa_family_t,
    psm: u16,
    address: [u8; 6],
    cid: u16,
    address_type: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct L2capPeerAddress {
    pub address: [u8; 6],
    pub address_type: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct L2capAddress {
    pub address: [u8; 6],
    pub psm: u16,
    pub address_type: u8,
}

impl L2capAddress {
    pub fn new(address: [u8; 6], psm: u16, address_type: u8) -> io::Result<Self> {
        if psm == 0 || psm & 1 == 0 || psm & 0x0100 != 0 {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        if address_type > 2 {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        Ok(Self {
            address,
            psm,
            address_type,
        })
    }

    fn sockaddr(&self) -> SockAddrL2 {
        SockAddrL2 {
            family: AF_BLUETOOTH as libc::sa_family_t,
            psm: self.psm.to_le(),
            address: self.address,
            cid: 0,
            address_type: self.address_type,
        }
    }
}

pub fn socket() -> io::Result<OwnedFd> {
    let fd = unsafe {
        libc::socket(
            AF_BLUETOOTH,
            SOCK_SEQPACKET | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            BTPROTO_L2CAP,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

pub fn bind(fd: &OwnedFd, address: &L2capAddress) -> io::Result<()> {
    let raw = address.sockaddr();
    let result = unsafe {
        libc::bind(
            std::os::fd::AsRawFd::as_raw_fd(fd),
            (&raw as *const SockAddrL2).cast(),
            size_of::<SockAddrL2>() as libc::socklen_t,
        )
    };
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub fn connect(fd: &OwnedFd, address: &L2capAddress) -> io::Result<()> {
    let raw = address.sockaddr();
    let result = unsafe {
        libc::connect(
            std::os::fd::AsRawFd::as_raw_fd(fd),
            (&raw as *const SockAddrL2).cast(),
            size_of::<SockAddrL2>() as libc::socklen_t,
        )
    };
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub fn listen(fd: &OwnedFd, backlog: u32) -> io::Result<()> {
    if backlog == 0 || backlog > 128 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let result =
        unsafe { libc::listen(std::os::fd::AsRawFd::as_raw_fd(fd), backlog as libc::c_int) };
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub fn accept_with_peer(fd: &OwnedFd) -> io::Result<(OwnedFd, L2capPeerAddress)> {
    let mut peer = std::mem::MaybeUninit::<SockAddrL2>::zeroed();
    let mut length = size_of::<SockAddrL2>() as libc::socklen_t;
    let accepted = unsafe {
        libc::accept4(
            std::os::fd::AsRawFd::as_raw_fd(fd),
            peer.as_mut_ptr().cast(),
            &mut length,
            libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
        )
    };
    if accepted < 0 {
        return Err(io::Error::last_os_error());
    }
    let accepted = unsafe { OwnedFd::from_raw_fd(accepted) };
    if length as usize != size_of::<SockAddrL2>() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let peer = unsafe { peer.assume_init() };
    let address = decode_peer_address(peer)?;
    Ok((accepted, address))
}

fn decode_peer_address(peer: SockAddrL2) -> io::Result<L2capPeerAddress> {
    if peer.family as libc::c_int != AF_BLUETOOTH {
        return Err(io::ErrorKind::InvalidData.into());
    }
    if peer.address_type > 2 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(L2capPeerAddress {
        address: peer.address,
        address_type: peer.address_type,
    })
}

pub fn accept(fd: &OwnedFd) -> io::Result<OwnedFd> {
    accept_with_peer(fd).map(|(socket, _)| socket)
}

pub fn take_socket_error(fd: &OwnedFd) -> io::Result<Option<io::Error>> {
    let mut error: libc::c_int = 0;
    let mut length = size_of::<libc::c_int>() as libc::socklen_t;
    let result = unsafe {
        libc::getsockopt(
            std::os::fd::AsRawFd::as_raw_fd(fd),
            libc::SOL_SOCKET,
            libc::SO_ERROR,
            (&mut error as *mut libc::c_int).cast(),
            &mut length,
        )
    };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((error != 0).then(|| io::Error::from_raw_os_error(error)))
}

pub const MAX_L2CAP_RECORD_BYTES: usize = 64 * 1024;

pub fn send_record(fd: &OwnedFd, record: &[u8]) -> io::Result<usize> {
    if record.is_empty() || record.len() > MAX_L2CAP_RECORD_BYTES {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let sent = unsafe {
        libc::send(
            std::os::fd::AsRawFd::as_raw_fd(fd),
            record.as_ptr().cast(),
            record.len(),
            libc::MSG_NOSIGNAL,
        )
    };
    if sent < 0 {
        Err(io::Error::last_os_error())
    } else if sent as usize != record.len() {
        Err(io::ErrorKind::WriteZero.into())
    } else {
        Ok(sent as usize)
    }
}

pub fn receive_record(fd: &OwnedFd) -> io::Result<Vec<u8>> {
    let mut buffer = vec![0u8; MAX_L2CAP_RECORD_BYTES];
    let received = unsafe {
        libc::recv(
            std::os::fd::AsRawFd::as_raw_fd(fd),
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            libc::MSG_TRUNC | libc::MSG_DONTWAIT,
        )
    };
    if received < 0 {
        return Err(io::Error::last_os_error());
    }
    if received == 0 || received as usize > buffer.len() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    buffer.truncate(received as usize);
    Ok(buffer)
}

pub fn any_address(psm: u16) -> io::Result<L2capAddress> {
    L2capAddress::new([0; 6], psm, 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sockaddr_l2_matches_linux_abi() {
        assert_eq!(size_of::<SockAddrL2>(), 14);
        assert_eq!(std::mem::align_of::<SockAddrL2>(), 2);
        assert_eq!(std::mem::offset_of!(SockAddrL2, address), 4);
        assert_eq!(std::mem::offset_of!(SockAddrL2, cid), 10);
        assert_eq!(std::mem::offset_of!(SockAddrL2, address_type), 12);
    }

    #[test]
    fn decodes_peer_address() {
        let peer = SockAddrL2 {
            family: AF_BLUETOOTH as libc::sa_family_t,
            psm: 0x1001u16.to_le(),
            address: [1, 2, 3, 4, 5, 6],
            cid: 0,
            address_type: 0,
        };
        assert_eq!(
            decode_peer_address(peer).unwrap(),
            L2capPeerAddress {
                address: [1, 2, 3, 4, 5, 6],
                address_type: 0
            }
        );
    }

    #[test]
    fn rejects_malformed_peer_address() {
        let mut peer = SockAddrL2 {
            family: 0,
            psm: 0x1001u16.to_le(),
            address: [0; 6],
            cid: 0,
            address_type: 0,
        };
        assert_eq!(
            decode_peer_address(peer).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        peer.family = AF_BLUETOOTH as libc::sa_family_t;
        peer.psm = 0;
        assert!(decode_peer_address(peer).is_ok());
        peer.address_type = 3;
        assert_eq!(
            decode_peer_address(peer).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn validates_psm_and_address_type() {
        assert!(L2capAddress::new([0; 6], 0x1001, 0).is_ok());
        assert!(L2capAddress::new([0; 6], 0x0003, 0).is_ok());
        assert!(L2capAddress::new([0; 6], 0x0101, 0).is_err());
        assert!(L2capAddress::new([0; 6], 0, 0).is_err());
        assert!(L2capAddress::new([0; 6], 0x1002, 0).is_err());
        assert!(L2capAddress::new([0; 6], 0x1105, 0).is_err());
        assert!(L2capAddress::new([0; 6], 0x1001, 3).is_err());
    }
}
