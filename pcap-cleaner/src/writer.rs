//! Streaming pcapng block emitter. STRICTLY `Write`-only — no `Seek`.

use std::io::{self, Write};

/// Per-section byte order, detected from each SHB's Byte-Order Magic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Endian {
    Little,
    Big,
}

impl Endian {
    #[inline]
    pub fn u32(self, v: u32) -> [u8; 4] {
        match self {
            Endian::Little => v.to_le_bytes(),
            Endian::Big    => v.to_be_bytes(),
        }
    }
}

/// pcapng Block Type constants we explicitly know about.
pub mod block_type {
    pub const SHB: u32 = 0x0A0D_0D0A;
    pub const IDB: u32 = 0x0000_0001;
    pub const SPB: u32 = 0x0000_0003;
    pub const EPB: u32 = 0x0000_0006;
}

/// Streaming pcapng writer. Holds the current section's endianness so EPBs
/// emitted between SHBs use the correct byte order.
pub struct PcapNgWriter<W: Write> {
    inner: W,
    endian: Endian,
}

impl<W: Write> PcapNgWriter<W> {
    /// Construct a writer. The initial endianness is a placeholder — it will
    /// be overwritten the first time `set_endian` is called (immediately after
    /// the parser observes the first SHB). For safety we default to little-endian.
    pub fn new(inner: W) -> Self {
        Self { inner, endian: Endian::Little }
    }

    /// Update the section endianness. Called by the parser on every SHB.
    pub fn set_endian(&mut self, e: Endian) {
        self.endian = e;
    }

    pub fn endian(&self) -> Endian {
        self.endian
    }

    /// Emit a complete block verbatim. Used for SHB, IDB, and any block types
    /// we do not introspect (NRB, ISB, custom, etc.).
    ///
    /// The caller is responsible for the bytes being a valid, complete block
    /// (including both Block Total Length fields and any padding).
    pub fn write_raw_block(&mut self, raw: &[u8]) -> io::Result<()> {
        self.inner.write_all(raw)
    }

    /// Emit an Enhanced Packet Block.
    ///
    /// * `iface_id`     — index into the section's IDB list.
    /// * `ts_high`,
    ///   `ts_low`       — raw 32-bit timestamp halves, forwarded verbatim from input.
    /// * `original_len` — original on-wire length (NOT incremented for padding).
    /// * `data`         — packet bytes (will be padded to 4-byte boundary in the block).
    ///
    /// `captured_len` is derived as `data.len()` (we never truncate post-mutation).
    pub fn write_epb(
        &mut self,
        iface_id: u32,
        ts_high: u32,
        ts_low: u32,
        original_len: u32,
        data: &[u8],
    ) -> io::Result<()> {
        let captured_len = data.len() as u32;
        let pad = (4 - (data.len() % 4)) % 4;

        // Block Total Length =
        //   4 (block_type) + 4 (btl) + 4 (iface_id) + 4 (ts_high) + 4 (ts_low)
        //   + 4 (captured_len) + 4 (original_len)
        //   + data.len() + pad
        //   + 4 (btl repeated)
        // = 32 + data.len() + pad
        let total_len: u32 = 32u32
            .checked_add(captured_len)
            .and_then(|n| n.checked_add(pad as u32))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "EPB too large"))?;

        let e = self.endian;
        // Header
        self.inner.write_all(&e.u32(block_type::EPB))?;
        self.inner.write_all(&e.u32(total_len))?;
        self.inner.write_all(&e.u32(iface_id))?;
        self.inner.write_all(&e.u32(ts_high))?;
        self.inner.write_all(&e.u32(ts_low))?;
        self.inner.write_all(&e.u32(captured_len))?;
        self.inner.write_all(&e.u32(original_len))?;
        // Payload + padding
        self.inner.write_all(data)?;
        if pad > 0 {
            self.inner.write_all(&[0u8; 3][..pad])?;
        }
        // Trailing total length
        self.inner.write_all(&e.u32(total_len))?;
        Ok(())
    }

    /// Emit a legacy pcap packet record (16-byte header + data).
    ///
    /// Used when mutating packets in legacy `.pcap` files.
    pub fn write_legacy_packet(
        &mut self,
        ts_sec: u32,
        ts_usec: u32,
        original_len: u32,
        data: &[u8],
    ) -> io::Result<()> {
        let caplen = data.len() as u32;
        // Legacy pcap record header is always in the file's native byte order.
        // The writer's endian tracks this (set from the pcap header's magic).
        let e = self.endian;
        self.inner.write_all(&e.u32(ts_sec))?;
        self.inner.write_all(&e.u32(ts_usec))?;
        self.inner.write_all(&e.u32(caplen))?;
        self.inner.write_all(&e.u32(original_len))?;
        self.inner.write_all(data)?;
        Ok(())
    }

    /// Flush the underlying writer. Called at end of pipeline / between sections
    /// if desired. We do NOT flush per-packet to preserve buffered-write performance.
    pub fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epb_layout_little_endian_no_padding() {
        let mut buf = Vec::new();
        {
            let mut w = PcapNgWriter::new(&mut buf);
            w.set_endian(Endian::Little);
            // 4-byte payload -> no padding needed.
            w.write_epb(0, 0x11223344, 0x55667788, 4, &[0xAA, 0xBB, 0xCC, 0xDD]).unwrap();
        }
        // Expected total length = 32 + 4 + 0 = 36
        assert_eq!(buf.len(), 36);
        // Block Type
        assert_eq!(&buf[0..4], &[0x06, 0x00, 0x00, 0x00]);
        // Block Total Length
        assert_eq!(&buf[4..8], &[36, 0, 0, 0]);
        // Iface ID
        assert_eq!(&buf[8..12], &[0, 0, 0, 0]);
        // ts_high
        assert_eq!(&buf[12..16], &0x11223344u32.to_le_bytes());
        // ts_low
        assert_eq!(&buf[16..20], &0x55667788u32.to_le_bytes());
        // captured_len
        assert_eq!(&buf[20..24], &4u32.to_le_bytes());
        // original_len
        assert_eq!(&buf[24..28], &4u32.to_le_bytes());
        // data
        assert_eq!(&buf[28..32], &[0xAA, 0xBB, 0xCC, 0xDD]);
        // trailing BTL
        assert_eq!(&buf[32..36], &[36, 0, 0, 0]);
    }

    #[test]
    fn epb_pads_payload_to_four_bytes() {
        let mut buf = Vec::new();
        {
            let mut w = PcapNgWriter::new(&mut buf);
            w.set_endian(Endian::Little);
            // 5-byte payload -> 3 bytes padding -> total = 32 + 5 + 3 = 40
            w.write_epb(0, 0, 0, 5, &[1, 2, 3, 4, 5]).unwrap();
        }
        assert_eq!(buf.len(), 40);
        assert_eq!(&buf[4..8], &40u32.to_le_bytes());
        assert_eq!(&buf[28..33], &[1, 2, 3, 4, 5]);
        assert_eq!(&buf[33..36], &[0, 0, 0]); // padding
        assert_eq!(&buf[36..40], &40u32.to_le_bytes());
    }

    #[test]
    fn epb_layout_big_endian() {
        let mut buf = Vec::new();
        {
            let mut w = PcapNgWriter::new(&mut buf);
            w.set_endian(Endian::Big);
            w.write_epb(7, 0xAABBCCDD, 0x11223344, 4, &[0xDE, 0xAD, 0xBE, 0xEF]).unwrap();
        }
        // Block Type (BE)
        assert_eq!(&buf[0..4], &[0x00, 0x00, 0x00, 0x06]);
        // BTL (BE)
        assert_eq!(&buf[4..8], &36u32.to_be_bytes());
        // Iface ID (BE)
        assert_eq!(&buf[8..12], &7u32.to_be_bytes());
        // ts_high
        assert_eq!(&buf[12..16], &0xAABBCCDDu32.to_be_bytes());
    }

    #[test]
    fn raw_block_passthrough() {
        let mut buf = Vec::new();
        {
            let mut w = PcapNgWriter::new(&mut buf);
            w.write_raw_block(&[0xAA; 16]).unwrap();
        }
        assert_eq!(buf, vec![0xAA; 16]);
    }

    #[test]
    fn no_seek_bound_required() {
        // Compile-time check: a writer over a pipe-like sink (no Seek) must work.
        fn _accepts_write_only<W: Write>(w: W) {
            let _ = PcapNgWriter::new(w);
        }
    }
}