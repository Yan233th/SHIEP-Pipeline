use crate::error::{EcError, EcResult};
use crate::protocol_wire::{NATIVE_CONTROL_FRAME_LEN, NATIVE_CONTROL_MAGIC};
use std::io::{ErrorKind, Read};

/// Read one RX frame. Transport loss discards the partial frame on this stream.
pub(super) fn read_frame(stream: &mut impl Read) -> EcResult<Option<Vec<u8>>> {
    let mut prefix = [0; 4];
    if !fill(stream, &mut prefix) {
        return Ok(None);
    }

    let length = if &prefix == NATIVE_CONTROL_MAGIC {
        NATIVE_CONTROL_FRAME_LEN
    } else {
        let header_len = usize::from(prefix[0] & 0x0f) * 4;
        let total_len = usize::from(u16::from_be_bytes([prefix[2], prefix[3]]));
        if prefix[0] >> 4 != 4 || header_len < 20 || total_len < header_len {
            return Err(EcError::Runtime(format!(
                "invalid RX IPv4 header: first byte {:#04x}, total length {total_len}",
                prefix[0]
            )));
        }
        total_len
    };

    let mut frame = vec![0; length];
    frame[..4].copy_from_slice(&prefix);
    Ok(fill(stream, &mut frame[4..]).then_some(frame))
}

fn fill(stream: &mut impl Read, mut remaining: &mut [u8]) -> bool {
    while !remaining.is_empty() {
        match stream.read(remaining) {
            Ok(0) => return false,
            Ok(n) => remaining = &mut remaining[n..],
            Err(e) if e.kind() == ErrorKind::Interrupted || super::is_wouldblock_or_timeout(&e) => {
            }
            Err(_) => return false,
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{self, Cursor};

    fn packet(length: u16) -> Vec<u8> {
        let mut packet = vec![0xab; length.into()];
        packet[0] = 0x46; // IPv4 header with options.
        packet[2..4].copy_from_slice(&length.to_be_bytes());
        packet
    }

    struct Chunks<'a> {
        first: &'a [u8],
        second: &'a [u8],
        interruption: Option<ErrorKind>,
    }

    impl Read for Chunks<'_> {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            if !self.first.is_empty() {
                self.first.read(out)
            } else if let Some(kind) = self.interruption.take() {
                Err(kind.into())
            } else {
                self.second.read(out)
            }
        }
    }

    #[test]
    fn split_or_coalesced_frames_preserve_every_packet_and_control_boundary() {
        let mut ack = vec![0; NATIVE_CONTROL_FRAME_LEN];
        ack[..4].copy_from_slice(NATIVE_CONTROL_MAGIC);
        ack[4] = 1;
        let packets = [packet(24), ack, packet(101), packet(27)];
        let bytes = packets.concat();
        for split in 0..=bytes.len() {
            for kind in [
                ErrorKind::TimedOut,
                ErrorKind::Interrupted,
                ErrorKind::WouldBlock,
            ] {
                let mut stream = Chunks {
                    first: &bytes[..split],
                    second: &bytes[split..],
                    interruption: Some(kind),
                };
                for expected in &packets {
                    assert_eq!(read_frame(&mut stream).unwrap().as_ref(), Some(expected));
                }
                assert_eq!(read_frame(&mut stream).unwrap(), None);
            }
        }
    }

    #[test]
    fn incomplete_frame_is_discarded_when_a_stream_ends() {
        let packet = packet(64);
        for end in 0..packet.len() {
            assert_eq!(read_frame(&mut &packet[..end]).unwrap(), None);
            assert_eq!(
                read_frame(&mut packet.as_slice()).unwrap().as_ref(),
                Some(&packet)
            );
        }
    }

    #[test]
    fn validates_ipv4_lengths_before_reading_payload() {
        for prefix in [[0x65, 0, 0, 40], [0x44, 0, 0, 20], [0x46, 0, 0, 23]] {
            assert!(read_frame(&mut Cursor::new(prefix)).is_err());
        }
        let largest = packet(u16::MAX);
        assert_eq!(read_frame(&mut largest.as_slice()).unwrap(), Some(largest));
    }
}
