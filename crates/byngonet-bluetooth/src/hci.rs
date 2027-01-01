use std::io;
use std::mem::size_of;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::Instant;

const AF_BLUETOOTH: libc::c_int = 31;
const BTPROTO_HCI: libc::c_int = 1;
const HCI_CHANNEL_RAW: u16 = 0;
pub const MAX_HCI_ADAPTERS: u16 = 16;

const HCIGETDEVLIST: libc::c_ulong = 0x8004_48d2;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct HciDevReq {
    device: u16,
    options: u32,
}

#[repr(C)]
struct HciDevList {
    count: u16,
    padding: u16,
    devices: [HciDevReq; MAX_HCI_ADAPTERS as usize],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HciAdapter {
    pub device: u16,
    pub options: u32,
}

fn parse_adapter_entries(
    count: u16,
    entries: &[HciDevReq; MAX_HCI_ADAPTERS as usize],
) -> io::Result<Vec<HciAdapter>> {
    let count = usize::from(count);
    if count > entries.len() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut adapters = Vec::with_capacity(count);
    for entry in entries.iter().take(count) {
        if entry.device >= MAX_HCI_ADAPTERS
            || adapters
                .iter()
                .any(|adapter: &HciAdapter| adapter.device == entry.device)
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        adapters.push(HciAdapter {
            device: entry.device,
            options: entry.options,
        });
    }
    Ok(adapters)
}

pub fn list_adapters() -> io::Result<Vec<HciAdapter>> {
    let raw_fd = unsafe {
        libc::socket(
            AF_BLUETOOTH,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            BTPROTO_HCI,
        )
    };
    if raw_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    let mut list = HciDevList {
        count: MAX_HCI_ADAPTERS,
        padding: 0,
        devices: [HciDevReq::default(); MAX_HCI_ADAPTERS as usize],
    };
    let result = unsafe { libc::ioctl(fd.as_raw_fd(), HCIGETDEVLIST, &mut list) };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    parse_adapter_entries(list.count, &list.devices)
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SockAddrHci {
    family: libc::sa_family_t,
    device: u16,
    channel: u16,
}

pub fn open_raw_device(device: u16) -> io::Result<OwnedFd> {
    if device >= MAX_HCI_ADAPTERS {
        return Err(io::ErrorKind::InvalidInput.into());
    }

    let fd = unsafe {
        libc::socket(
            AF_BLUETOOTH,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            BTPROTO_HCI,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };

    let address = SockAddrHci {
        family: AF_BLUETOOTH as libc::sa_family_t,
        device,
        channel: HCI_CHANNEL_RAW,
    };
    let result = unsafe {
        libc::bind(
            std::os::fd::AsRawFd::as_raw_fd(&fd),
            (&address as *const SockAddrHci).cast(),
            size_of::<SockAddrHci>() as libc::socklen_t,
        )
    };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    let filter = event_filter(&[EVT_CMD_COMPLETE, EVT_CMD_STATUS, EVT_LE_META_EVENT]);
    let result = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            0,
            2,
            (&filter as *const HciFilter).cast(),
            size_of::<HciFilter>() as libc::socklen_t,
        )
    };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_list_matches_linux_abi() {
        assert_eq!(std::mem::offset_of!(HciDevList, devices), 4);
        assert_eq!(size_of::<HciDevReq>(), 8);
        assert_eq!(size_of::<HciDevList>(), 132);
        assert_eq!(std::mem::align_of::<HciDevList>(), 4);
    }

    #[test]
    fn sockaddr_hci_matches_linux_abi() {
        assert_eq!(size_of::<SockAddrHci>(), 6);
        assert_eq!(std::mem::align_of::<SockAddrHci>(), 2);
    }

    #[test]
    fn parses_adapter_entries() {
        let mut entries = [HciDevReq::default(); MAX_HCI_ADAPTERS as usize];
        entries[0] = HciDevReq {
            device: 2,
            options: 1,
        };
        let result = parse_adapter_entries(1, &entries).unwrap();
        assert_eq!(
            result,
            vec![HciAdapter {
                device: 2,
                options: 1
            }]
        );
    }

    #[test]
    fn rejects_invalid_adapter_entries() {
        let mut entries = [HciDevReq::default(); MAX_HCI_ADAPTERS as usize];
        entries[0].device = MAX_HCI_ADAPTERS;
        assert_eq!(
            parse_adapter_entries(1, &entries).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        entries[0].device = 1;
        entries[1].device = 1;
        assert_eq!(
            parse_adapter_entries(2, &entries).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            parse_adapter_entries(17, &entries).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn rejects_out_of_range_adapter_id() {
        assert_eq!(
            open_raw_device(MAX_HCI_ADAPTERS).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct HciFilter {
    type_mask: u32,
    event_mask: [u32; 2],
    opcode: u16,
}

const HCI_EVENT_PKT: u8 = 0x04;
const EVT_CMD_COMPLETE: u8 = 0x0e;
const EVT_CMD_STATUS: u8 = 0x0f;
const EVT_LE_META_EVENT: u8 = 0x3e;

fn event_filter(events: &[u8]) -> HciFilter {
    let mut filter = HciFilter {
        type_mask: 1u32 << HCI_EVENT_PKT,
        ..HciFilter::default()
    };
    for &event in events {
        filter.event_mask[(event / 32) as usize] |= 1u32 << (event % 32);
    }
    filter
}

#[cfg(test)]
mod filter_tests {
    use super::*;

    #[test]
    fn hci_filter_matches_linux_abi() {
        assert_eq!(size_of::<HciFilter>(), 16);
        assert_eq!(std::mem::align_of::<HciFilter>(), 4);
    }

    #[test]
    fn filter_selects_command_and_le_events() {
        let filter = event_filter(&[EVT_CMD_COMPLETE, EVT_CMD_STATUS, EVT_LE_META_EVENT]);
        assert_eq!(filter.type_mask, 1 << HCI_EVENT_PKT);
        for event in [EVT_CMD_COMPLETE, EVT_CMD_STATUS, EVT_LE_META_EVENT] {
            assert_ne!(
                filter.event_mask[(event / 32) as usize] & (1 << (event % 32)),
                0
            );
        }
    }
}

const HCI_COMMAND_PKT: u8 = 0x01;
const OGF_LE_CTL: u16 = 0x08;
const OCF_LE_SET_SCAN_PARAMETERS: u16 = 0x000b;
const OCF_LE_SET_SCAN_ENABLE: u16 = 0x000c;

pub fn send_command(fd: &OwnedFd, opcode: u16, parameters: &[u8]) -> io::Result<()> {
    if parameters.len() > u8::MAX as usize {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut packet = Vec::with_capacity(4 + parameters.len());
    packet.push(HCI_COMMAND_PKT);
    packet.extend_from_slice(&opcode.to_le_bytes());
    packet.push(parameters.len() as u8);
    packet.extend_from_slice(parameters);
    let sent = unsafe {
        libc::send(
            fd.as_raw_fd(),
            packet.as_ptr().cast(),
            packet.len(),
            libc::MSG_NOSIGNAL,
        )
    };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    if sent as usize != packet.len() {
        return Err(io::ErrorKind::WriteZero.into());
    }
    Ok(())
}

pub fn configure_le_scan(
    fd: &OwnedFd,
    interval: u16,
    window: u16,
    deadline: Instant,
) -> io::Result<()> {
    if !(0x0004..=0x4000).contains(&interval) || !(0x0004..=interval).contains(&window) {
        return Err(io::ErrorKind::InvalidInput.into());
    }

    let opcode = (OGF_LE_CTL << 10) | OCF_LE_SET_SCAN_PARAMETERS;
    send_command(
        fd,
        opcode,
        &[
            0,
            interval as u8,
            (interval >> 8) as u8,
            window as u8,
            (window >> 8) as u8,
            0,
            0,
        ],
    )?;
    wait_command_complete(fd, opcode, deadline)
}

pub fn set_le_scan_enabled(fd: &OwnedFd, enabled: bool, deadline: Instant) -> io::Result<()> {
    let opcode = (OGF_LE_CTL << 10) | OCF_LE_SET_SCAN_ENABLE;
    send_command(fd, opcode, &[u8::from(enabled), 1])?;
    wait_command_complete(fd, opcode, deadline)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HciEvent<'a> {
    pub code: u8,
    pub parameters: &'a [u8],
}

pub fn parse_event(packet: &[u8]) -> io::Result<HciEvent<'_>> {
    if packet.len() < 3 || packet[0] != HCI_EVENT_PKT || packet[2] as usize != packet.len() - 3 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(HciEvent {
        code: packet[1],
        parameters: &packet[3..],
    })
}

#[cfg(test)]
mod command_completion_tests {
    use super::*;

    #[test]
    fn accepts_matching_command_complete() {
        let event = HciEvent {
            code: EVT_CMD_COMPLETE,
            parameters: &[1, 0x0b, 0x20, 0],
        };
        assert_eq!(command_event_status(event, 0x200b).unwrap(), Some(0));
    }

    #[test]
    fn ignores_unrelated_command_complete() {
        let event = HciEvent {
            code: EVT_CMD_COMPLETE,
            parameters: &[1, 0x0c, 0x20, 0],
        };
        assert_eq!(command_event_status(event, 0x200b).unwrap(), None);
    }

    #[test]
    fn successful_command_status_is_intermediate() {
        let event = HciEvent {
            code: EVT_CMD_STATUS,
            parameters: &[0, 1, 0x0b, 0x20],
        };
        assert_eq!(command_event_status(event, 0x200b).unwrap(), None);
    }

    #[test]
    fn rejects_controller_command_failure() {
        let event = HciEvent {
            code: EVT_CMD_STATUS,
            parameters: &[0x0c, 1, 0x0b, 0x20],
        };
        assert_eq!(command_event_status(event, 0x200b).unwrap(), Some(0x0c));
    }

    #[test]
    fn rejects_truncated_command_events() {
        for event in [
            HciEvent {
                code: EVT_CMD_COMPLETE,
                parameters: &[1, 0x0b, 0x20],
            },
            HciEvent {
                code: EVT_CMD_STATUS,
                parameters: &[0, 1, 0x0b],
            },
        ] {
            assert_eq!(
                command_event_status(event, 0x200b).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
    }
}

#[cfg(test)]
mod event_tests {
    use super::*;

    #[test]
    fn parses_valid_event() {
        assert_eq!(
            parse_event(&[4, 0x0e, 2, 1, 0]).unwrap(),
            HciEvent {
                code: 0x0e,
                parameters: &[1, 0]
            }
        );
    }

    #[test]
    fn rejects_malformed_event_frames() {
        for packet in [&[][..], &[1, 0x0e, 0], &[4, 0x0e][..], &[4, 0x0e, 2, 1][..]] {
            assert_eq!(
                parse_event(packet).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
    }
}

fn command_event_status(event: HciEvent<'_>, expected_opcode: u16) -> io::Result<Option<u8>> {
    match event.code {
        EVT_CMD_COMPLETE => {
            if event.parameters.len() < 4 {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let opcode = u16::from_le_bytes([event.parameters[1], event.parameters[2]]);
            if opcode != expected_opcode {
                return Ok(None);
            }
            Ok(Some(event.parameters[3]))
        }
        EVT_CMD_STATUS => {
            if event.parameters.len() < 4 {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let opcode = u16::from_le_bytes([event.parameters[2], event.parameters[3]]);
            if opcode != expected_opcode {
                return Ok(None);
            }
            let status = event.parameters[0];
            if status != 0 {
                return Ok(Some(status));
            }
            Ok(None)
        }
        _ => Ok(None),
    }
}

/// Waits for the matching command's successful Command Complete event.
/// Successful Command Status events are intermediate and do not complete
/// the command. The absolute monotonic deadline bounds the entire wait.
pub fn wait_command_complete(
    fd: &OwnedFd,
    expected_opcode: u16,
    deadline: Instant,
) -> io::Result<()> {
    let mut buffer = [0u8; MAX_HCI_EVENT_BYTES];

    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }

        let remaining = deadline.saturating_duration_since(now);
        let timeout_ms = remaining
            .as_millis()
            .saturating_add(u128::from(remaining.subsec_nanos() % 1_000_000 != 0))
            .clamp(1, i32::MAX as u128) as i32;

        let mut descriptor = libc::pollfd {
            fd: fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };

        let ready = unsafe { libc::poll(&mut descriptor, 1, timeout_ms) };

        if ready < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }

        if ready == 0 {
            return Err(io::ErrorKind::TimedOut.into());
        }

        if descriptor.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
            return Err(io::ErrorKind::BrokenPipe.into());
        }

        if descriptor.revents & libc::POLLIN == 0 {
            continue;
        }

        let event = match receive_event(fd, &mut buffer) {
            Ok(event) => event,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
            Err(error) => return Err(error),
        };

        if let Some(status) = command_event_status(event, expected_opcode)? {
            if status != 0 {
                return Err(io::Error::from_raw_os_error(libc::EIO));
            }
            if event.code == EVT_CMD_COMPLETE {
                return Ok(());
            }
        }
    }
}

pub const MAX_HCI_EVENT_BYTES: usize = 260;

pub fn receive_event<'a>(
    fd: &OwnedFd,
    buffer: &'a mut [u8; MAX_HCI_EVENT_BYTES],
) -> io::Result<HciEvent<'a>> {
    let received = unsafe {
        libc::recv(
            fd.as_raw_fd(),
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            libc::MSG_DONTWAIT | libc::MSG_TRUNC,
        )
    };
    if received < 0 {
        return Err(io::Error::last_os_error());
    }
    if received as usize > buffer.len() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    parse_event(&buffer[..received as usize])
}

/// Explicit, caller-driven LE scanning session.
///
/// The caller must invoke `stop` with a deadline before dropping the scanner.
/// No background thread or implicit scan activation is used.
pub struct HciLeScanner {
    fd: OwnedFd,
    scanning: bool,
}

impl HciLeScanner {
    pub fn start(device: u16, interval: u16, window: u16, deadline: Instant) -> io::Result<Self> {
        let fd = open_raw_device(device)?;

        configure_le_scan(&fd, interval, window, deadline)?;

        if let Err(error) = set_le_scan_enabled(&fd, true, deadline) {
            // A timeout can leave controller state uncertain. Attempt a
            // bounded disable before returning the original activation error.
            let _ = set_le_scan_enabled(&fd, false, deadline);
            return Err(error);
        }

        Ok(Self { fd, scanning: true })
    }

    pub fn is_scanning(&self) -> bool {
        self.scanning
    }

    pub fn poll_event<'a>(
        &self,
        buffer: &'a mut [u8; MAX_HCI_EVENT_BYTES],
        deadline: Instant,
    ) -> io::Result<HciEvent<'a>> {
        if !self.scanning {
            return Err(io::ErrorKind::NotConnected.into());
        }

        wait_hci_readable(&self.fd, deadline)?;
        receive_event(&self.fd, buffer)
    }

    /// Reads one queued event without waiting for radio traffic.
    pub fn try_poll_event<'a>(
        &self,
        buffer: &'a mut [u8; MAX_HCI_EVENT_BYTES],
    ) -> io::Result<Option<HciEvent<'a>>> {
        if !self.scanning {
            return Err(io::ErrorKind::NotConnected.into());
        }
        match receive_event(&self.fd, buffer) {
            Ok(event) => Ok(Some(event)),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(error) => Err(error),
        }
    }

    pub fn stop(&mut self, deadline: Instant) -> io::Result<()> {
        if !self.scanning {
            return Ok(());
        }

        set_le_scan_enabled(&self.fd, false, deadline)?;
        self.scanning = false;
        Ok(())
    }
}

fn wait_hci_readable(fd: &OwnedFd, deadline: Instant) -> io::Result<()> {
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }

        let remaining = deadline.saturating_duration_since(now);
        let timeout_ms = remaining
            .as_millis()
            .saturating_add(u128::from(remaining.subsec_nanos() % 1_000_000 != 0))
            .clamp(1, i32::MAX as u128) as i32;

        let mut descriptor = libc::pollfd {
            fd: fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };

        let ready = unsafe { libc::poll(&mut descriptor, 1, timeout_ms) };

        if ready < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }

        if ready == 0 {
            return Err(io::ErrorKind::TimedOut.into());
        }

        if descriptor.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
            return Err(io::ErrorKind::BrokenPipe.into());
        }

        if descriptor.revents & libc::POLLIN != 0 {
            return Ok(());
        }
    }
}

pub const MAX_LE_ADVERTISING_REPORTS: usize = 25;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LeAdvertisingReport<'a> {
    pub event_type: u8,
    pub address_type: u8,
    pub address: [u8; 6],
    pub data: &'a [u8],
    pub rssi: i8,
}

pub fn parse_le_advertising_reports<'a>(
    event: HciEvent<'a>,
    reports: &mut [Option<LeAdvertisingReport<'a>>; MAX_LE_ADVERTISING_REPORTS],
) -> io::Result<usize> {
    if event.code != EVT_LE_META_EVENT || event.parameters.len() < 2 || event.parameters[0] != 0x02
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let count = event.parameters[1] as usize;
    if count > MAX_LE_ADVERTISING_REPORTS {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut parsed = [None; MAX_LE_ADVERTISING_REPORTS];
    let mut offset = 2;
    for slot in parsed.iter_mut().take(count) {
        if event.parameters.len().saturating_sub(offset) < 10 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let event_type = event.parameters[offset];
        let address_type = event.parameters[offset + 1];
        if address_type > 3 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut address = [0; 6];
        address.copy_from_slice(&event.parameters[offset + 2..offset + 8]);
        let data_len = event.parameters[offset + 8] as usize;
        let end = offset + 9 + data_len;
        if end >= event.parameters.len() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        *slot = Some(LeAdvertisingReport {
            event_type,
            address_type,
            address,
            data: &event.parameters[offset + 9..end],
            rssi: event.parameters[end] as i8,
        });
        offset = end + 1;
    }
    if offset != event.parameters.len() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    reports[..count].copy_from_slice(&parsed[..count]);
    Ok(count)
}

#[cfg(test)]
mod advertising_tests {
    use super::*;

    #[test]
    fn parses_single_advertising_report() {
        let parameters = [2, 1, 0, 0, 1, 2, 3, 4, 5, 6, 2, 0xaa, 0xbb, 0xd0];
        let mut reports = [None; MAX_LE_ADVERTISING_REPORTS];
        let count = parse_le_advertising_reports(
            HciEvent {
                code: EVT_LE_META_EVENT,
                parameters: &parameters,
            },
            &mut reports,
        )
        .unwrap();
        assert_eq!(count, 1);
        let report = reports[0].unwrap();
        assert_eq!(report.address, [1, 2, 3, 4, 5, 6]);
        assert_eq!(report.data, &[0xaa, 0xbb]);
        assert_eq!(report.rssi, -48);
    }

    #[test]
    fn malformed_later_report_does_not_publish_partial_results() {
        let parameters = [2, 2, 0, 0, 1, 2, 3, 4, 5, 6, 0, 0xd0, 0, 0, 1, 2];
        let mut reports = [None; MAX_LE_ADVERTISING_REPORTS];
        assert_eq!(
            parse_le_advertising_reports(
                HciEvent {
                    code: EVT_LE_META_EVENT,
                    parameters: &parameters
                },
                &mut reports,
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::InvalidData
        );
        assert!(reports.iter().all(Option::is_none));
    }

    #[test]
    fn rejects_truncated_advertising_report() {
        let parameters = [2, 1, 0, 0, 1, 2, 3, 4, 5, 6, 2, 0xaa];
        let mut reports = [None; MAX_LE_ADVERTISING_REPORTS];
        assert_eq!(
            parse_le_advertising_reports(
                HciEvent {
                    code: EVT_LE_META_EVENT,
                    parameters: &parameters
                },
                &mut reports
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::InvalidData
        );
    }
}
