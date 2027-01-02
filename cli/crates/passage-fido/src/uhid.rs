//! Zero-`unsafe` Linux `/dev/uhid` virtual FIDO2 HID device driver.
//!
//! Hardcodes ONLY the 34-byte FIDO Alliance (`0xF1D0`) HID report descriptor so this module can
//! never emulate a keyboard, mouse, or arbitrary HID input device.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;

use crate::ctaphid::HID_PACKET_SIZE;

// Exact packed ABI verified against `<linux/uhid.h>`:
//   sizeof(struct uhid_event) == 4380
//   offsetof(uhid_event, u)   == 4
const UHID_EVENT_SIZE: usize = 4380;
const UHID_DATA_MAX: usize = 4096;

const UHID_DESTROY: u32 = 1;
const UHID_START: u32 = 2;
const UHID_STOP: u32 = 3;
const UHID_OPEN: u32 = 4;
const UHID_CLOSE: u32 = 5;
const UHID_OUTPUT: u32 = 6;
const UHID_CREATE2: u32 = 11;
const UHID_INPUT2: u32 = 12;

const BUS_USB: u16 = 0x03;

/// Standard 34-byte FIDO Alliance CTAPHID report descriptor:
/// Usage Page (0xF1D0), Usage (0x01), 64-byte Input & Output reports.
pub const FIDO_REPORT_DESCRIPTOR: [u8; 34] = [
    0x06, 0xD0, 0xF1, // Usage Page (FIDO Alliance 0xF1D0)
    0x09, 0x01, // Usage (U2F/CTAP HID Authenticator Device)
    0xA1, 0x01, // Collection (Application)
    0x09, 0x20, //   Usage (Input Report Data)
    0x15, 0x00, //   Logical Minimum (0)
    0x26, 0xFF, 0x00, //   Logical Maximum (255)
    0x75, 0x08, //   Report Size (8 bits)
    0x95, 0x40, //   Report Count (64 bytes)
    0x81, 0x02, //   Input (Data, Var, Abs)
    0x09, 0x21, //   Usage (Output Report Data)
    0x15, 0x00, //   Logical Minimum (0)
    0x26, 0xFF, 0x00, //   Logical Maximum (255)
    0x75, 0x08, //   Report Size (8 bits)
    0x95, 0x40, //   Report Count (64 bytes)
    0x91, 0x02, //   Output (Data, Var, Abs)
    0xC0, // End Collection
];

/// Default virtual device metadata (pid.codes test range / generic FIDO virtual identifier).
pub const DEFAULT_DEVICE_NAME: &str = "Passage Virtual FIDO2";
pub const DEFAULT_VENDOR_ID: u32 = 0x1209;
pub const DEFAULT_PRODUCT_ID: u32 = 0x0001;

/// Events received from the Linux kernel `/dev/uhid` device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UhidEvent {
    Start,
    Stop,
    Open,
    Close,
    Output([u8; HID_PACKET_SIZE]),
    Other(u32),
}

/// Handle to a kernel virtual FIDO2 HID device backed by `/dev/uhid`.
pub struct UhidFidoDevice {
    file: File,
}

impl UhidFidoDevice {
    /// Creates a new FIDO-only virtual HID device on `uhid_path` (typically `/dev/uhid`).
    pub fn create(uhid_path: &Path, name: &str, phys: &str, uniq: &str) -> io::Result<Self> {
        let mut file = OpenOptions::new().read(true).write(true).open(uhid_path)?;
        let ev = encode_create2(name, phys, uniq, DEFAULT_VENDOR_ID, DEFAULT_PRODUCT_ID);
        file.write_all(&ev)?;
        Ok(Self { file })
    }

    /// Clones the underlying file descriptor so one thread can read kernel events while another
    /// sends `UHID_INPUT2` responses.
    pub fn try_clone(&self) -> io::Result<File> {
        self.file.try_clone()
    }

    /// Reads the next event from `/dev/uhid`.
    pub fn read_event(&mut self) -> io::Result<UhidEvent> {
        read_uhid_event(&mut self.file)
    }

    /// Sends one 64-byte CTAPHID IN packet to the host via `UHID_INPUT2`.
    pub fn send_input_packet(&mut self, packet: &[u8; HID_PACKET_SIZE]) -> io::Result<()> {
        send_uhid_input(&mut self.file, packet)
    }

    /// Explicitly destroys the virtual HID device.
    pub fn destroy(&mut self) -> io::Result<()> {
        let mut ev = [0u8; UHID_EVENT_SIZE];
        ev[0..4].copy_from_slice(&UHID_DESTROY.to_ne_bytes());
        self.file.write_all(&ev)
    }
}

impl Drop for UhidFidoDevice {
    fn drop(&mut self) {
        let _ = self.destroy();
    }
}

pub fn send_uhid_input(file: &mut File, packet: &[u8; HID_PACKET_SIZE]) -> io::Result<()> {
    let ev = encode_input2(packet);
    file.write_all(&ev)
}

pub fn send_uhid_destroy(file: &mut File) -> io::Result<()> {
    let mut ev = [0u8; UHID_EVENT_SIZE];
    ev[0..4].copy_from_slice(&UHID_DESTROY.to_ne_bytes());
    file.write_all(&ev)
}

pub fn read_uhid_event(file: &mut File) -> io::Result<UhidEvent> {
    let mut buf = [0u8; UHID_EVENT_SIZE];
    let n = file.read(&mut buf)?;
    if n < 4 {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short read from /dev/uhid"));
    }
    Ok(decode_event(&buf))
}

/// Encodes a `UHID_CREATE2` request with the hardcoded FIDO-only report descriptor.
pub fn encode_create2(name: &str, phys: &str, uniq: &str, vendor: u32, product: u32) -> [u8; UHID_EVENT_SIZE] {
    let mut ev = [0u8; UHID_EVENT_SIZE];
    ev[0..4].copy_from_slice(&UHID_CREATE2.to_ne_bytes());
    let u = 4; // offsetof(uhid_event, u)
    copy_cstr(&mut ev[u..u + 128], name);
    copy_cstr(&mut ev[u + 128..u + 192], phys);
    copy_cstr(&mut ev[u + 192..u + 256], uniq);
    ev[u + 256..u + 258].copy_from_slice(&(FIDO_REPORT_DESCRIPTOR.len() as u16).to_ne_bytes());
    ev[u + 258..u + 260].copy_from_slice(&BUS_USB.to_ne_bytes());
    ev[u + 260..u + 264].copy_from_slice(&vendor.to_ne_bytes());
    ev[u + 264..u + 268].copy_from_slice(&product.to_ne_bytes());
    ev[u + 268..u + 272].copy_from_slice(&1u32.to_ne_bytes()); // version
    ev[u + 272..u + 276].copy_from_slice(&0u32.to_ne_bytes()); // country
    ev[u + 276..u + 276 + FIDO_REPORT_DESCRIPTOR.len()].copy_from_slice(&FIDO_REPORT_DESCRIPTOR);
    ev
}

/// Encodes a `UHID_INPUT2` request carrying one 64-byte CTAPHID packet.
pub fn encode_input2(packet: &[u8; HID_PACKET_SIZE]) -> [u8; UHID_EVENT_SIZE] {
    let mut ev = [0u8; UHID_EVENT_SIZE];
    ev[0..4].copy_from_slice(&UHID_INPUT2.to_ne_bytes());
    let u = 4;
    ev[u..u + 2].copy_from_slice(&(HID_PACKET_SIZE as u16).to_ne_bytes());
    ev[u + 2..u + 2 + HID_PACKET_SIZE].copy_from_slice(packet);
    ev
}

/// Decodes a raw `uhid_event` buffer read from `/dev/uhid`.
pub fn decode_event(buf: &[u8; UHID_EVENT_SIZE]) -> UhidEvent {
    let kind = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]);
    match kind {
        UHID_START => UhidEvent::Start,
        UHID_STOP => UhidEvent::Stop,
        UHID_OPEN => UhidEvent::Open,
        UHID_CLOSE => UhidEvent::Close,
        UHID_OUTPUT => {
            let u = 4;
            let size = u16::from_ne_bytes([buf[u + UHID_DATA_MAX], buf[u + UHID_DATA_MAX + 1]]) as usize;
            let data = &buf[u..u + size.min(UHID_DATA_MAX)];
            let mut pkt = [0u8; HID_PACKET_SIZE];
            // When the report descriptor has no numbered reports, Linux prepends a 0x00 report ID byte.
            let slice = if data.len() == HID_PACKET_SIZE + 1 && data[0] == 0x00 { &data[1..] } else { data };
            let copy_len = slice.len().min(HID_PACKET_SIZE);
            pkt[..copy_len].copy_from_slice(&slice[..copy_len]);
            UhidEvent::Output(pkt)
        }
        other => UhidEvent::Other(other),
    }
}

fn copy_cstr(dst: &mut [u8], src: &str) {
    let bytes = src.as_bytes();
    let len = bytes.len().min(dst.len().saturating_sub(1));
    dst[..len].copy_from_slice(&bytes[..len]);
    if len < dst.len() {
        dst[len] = 0;
    }
}
