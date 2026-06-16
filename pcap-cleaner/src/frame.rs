//! 802.11 + RadioTap dissector.
//!
//! Soft-error contract: every fallible operation returns `SoftResult`.
//! On `Err`, the caller MUST passthrough the original packet bytes
//! verbatim (Requirement #6).

use std::ops::Range;

use macaddr::MacAddr6;

use crate::error::{SoftError, SoftResult};
use crate::rules::{EapolState, LogicalAddr};

// ============================================================================
// RadioTap
// ============================================================================

/// IEEE80211_RADIOTAP_F_FCS — bit 0x10 in the Flags field indicates that the
/// hardware appended a 4-byte FCS to the end of the MAC payload.
pub const RADIOTAP_F_FCS: u8 = 0x10;

/// Bit 31 of an `it_present` word = "another `it_present` word follows".
const RADIOTAP_EXT: u32 = 1 << 31;

/// Parsed view of the RadioTap header.
#[derive(Debug, Clone, Copy)]
pub struct RadioTap {
    /// Total length of the RadioTap header (includes the 8-byte fixed prefix).
    pub header_len: usize,
    /// `true` iff the `Flags` field was located AND its `F_FCS` bit is set.
    pub has_fcs: bool,
    /// Byte offset of the `Flags` octet inside the packet, if located.
    /// Exposed for future actions that may want to clear `F_FCS` after stripping.
    pub flags_offset: Option<usize>,
}

impl RadioTap {
    /// Parse a RadioTap header from the start of `pkt`.
    pub fn parse(pkt: &[u8]) -> SoftResult<Self> {
        if pkt.len() < 8 {
            return Err(SoftError::BadRadioTap("packet shorter than radiotap fixed header"));
        }
        let version = pkt[0];
        if version != 0 {
            return Err(SoftError::BadRadioTap("unsupported radiotap version"));
        }
        // pkt[1] is pad, ignored.
        let header_len = u16::from_le_bytes([pkt[2], pkt[3]]) as usize;
        if header_len < 8 || header_len > pkt.len() {
            return Err(SoftError::BadRadioTap("it_len out of range"));
        }

        // --- 1) Drain the it_present chain ---------------------------------
        let mut cursor = 4usize;
        let first_present = u32::from_le_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]);
        cursor += 4;

        let mut last = first_present;
        while last & RADIOTAP_EXT != 0 {
            if cursor + 4 > header_len {
                return Err(SoftError::BadRadioTap("truncated it_present chain"));
            }
            last = u32::from_le_bytes([pkt[cursor], pkt[cursor + 1], pkt[cursor + 2], pkt[cursor + 3]]);
            cursor += 4;
        }

        // `cursor` now points at the start of the data area.
        // --- 2) Walk standard fields advertised by `first_present` ---------
        // We only need to reach field 1 (Flags). We still apply correct alignment+size
        // for field 0 (TSFT) so the offset arithmetic is right.
        let data_start = cursor;
        let mut off = data_start;

        // Field 0: TSFT — align 8, size 8.
        if first_present & (1 << 0) != 0 {
            off = align_up(off, data_start, 8);
            if off + 8 > header_len {
                return Err(SoftError::BadRadioTap("truncated TSFT field"));
            }
            off += 8;
        }

        // Field 1: Flags — align 1, size 1.
        let mut has_fcs = false;
        let mut flags_offset = None;
        if first_present & (1 << 1) != 0 {
            // alignment 1 -> no padding needed.
            if off + 1 > header_len {
                return Err(SoftError::BadRadioTap("truncated Flags field"));
            }
            let flags = pkt[off];
            has_fcs = flags & RADIOTAP_F_FCS != 0;
            flags_offset = Some(off);
        }
        // We deliberately stop walking here; any other fields are irrelevant to v0.1.

        Ok(RadioTap { header_len, has_fcs, flags_offset })
    }
}

/// Align `pos` up to the next multiple of `align`, where alignment is relative
/// to `base` (the start of the radiotap data area), per the RadioTap spec.
#[inline]
fn align_up(pos: usize, base: usize, align: usize) -> usize {
    let rel = pos - base;
    let padded = (rel + align - 1) & !(align - 1);
    base + padded
}

// ============================================================================
// 802.11 Frame Control + MAC header
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameType {
    Management, // 0b00
    Control,    // 0b01
    Data,       // 0b10
    Extension,  // 0b11
    Reserved,
}

#[derive(Debug, Clone, Copy)]
pub struct FrameControl {
    pub raw: u16,
    pub version: u8,
    pub frame_type: FrameType,
    pub subtype: u8,
    pub to_ds: bool,
    pub from_ds: bool,
    pub more_frag: bool,
    pub retry: bool,
    pub power_mgmt: bool,
    pub more_data: bool,
    pub protected: bool,
    pub order: bool,
}

impl FrameControl {
    pub fn parse(b0: u8, b1: u8) -> Self {
        let raw = u16::from_le_bytes([b0, b1]);
        let version = b0 & 0b0000_0011;
        let frame_type = match (b0 >> 2) & 0b11 {
            0b00 => FrameType::Management,
            0b01 => FrameType::Control,
            0b10 => FrameType::Data,
            0b11 => FrameType::Extension,
            _ => FrameType::Reserved,
        };
        let subtype = (b0 >> 4) & 0b1111;
        FrameControl {
            raw,
            version,
            frame_type,
            subtype,
            to_ds:     b1 & 0b0000_0001 != 0,
            from_ds:   b1 & 0b0000_0010 != 0,
            more_frag: b1 & 0b0000_0100 != 0,
            retry:     b1 & 0b0000_1000 != 0,
            power_mgmt:b1 & 0b0001_0000 != 0,
            more_data: b1 & 0b0010_0000 != 0,
            protected: b1 & 0b0100_0000 != 0,
            order:     b1 & 0b1000_0000 != 0,
        }
    }

    /// QoS Data subtypes have an additional 2-byte QoS Control field after the addresses.
    pub fn is_qos_data(&self) -> bool {
        self.frame_type == FrameType::Data && (self.subtype & 0b1000) != 0
    }

    /// `true` iff this Data subtype carries an LLC payload (not Null/CF-only).
    pub fn carries_payload(&self) -> bool {
        if self.frame_type != FrameType::Data { return false; }
        // Null (4), QoS Null (12), CF-Ack (5), CF-Poll (6), CF-AckPoll (7), QoS variants (13/14/15)
        // do not carry a frame body.
        !matches!(self.subtype, 4 | 5 | 6 | 7 | 12 | 13 | 14 | 15)
    }
}

// ----------------------------------------------------------------------------
// Dot11View
// ----------------------------------------------------------------------------

/// A fully-resolved view over an 802.11 frame embedded in a RadioTap-prefixed packet.
///
/// All `Range<usize>` offsets are **absolute positions into the original packet bytes**,
/// not into the MAC header — this lets the mutator splice with no rebasing.
#[derive(Debug, Clone)]
pub struct Dot11View {
    pub radiotap: RadioTap,
    pub fc: FrameControl,

    /// Start of the 802.11 MAC header (== radiotap.header_len).
    pub mac_start: usize,
    /// Start of the frame body (after addresses, sequence ctrl, optional QoS/HT ctrl).
    pub body_start: usize,
    /// End of the MAC payload (excludes FCS if present).
    pub body_end: usize,

    pub addr1: Range<usize>,
    pub addr2: Option<Range<usize>>, // Control frames may omit Addr2..Addr4
    pub addr3: Option<Range<usize>>,
    pub addr4: Option<Range<usize>>,

    /// True iff RadioTap advertised F_FCS — the last 4 bytes of `pkt` are the FCS.
    pub has_fcs: bool,
}

impl Dot11View {
    /// Parse `pkt` starting from RadioTap (offset 0). Returns a `SoftError` on any
    /// malformation; caller MUST passthrough the raw packet on Err.
    pub fn parse(pkt: &[u8]) -> SoftResult<Self> {
        let radiotap = RadioTap::parse(pkt)?;
        let mac_start = radiotap.header_len;
        let after_fcs_trim = if radiotap.has_fcs {
            pkt.len().checked_sub(4).ok_or(SoftError::Truncated { need: 4, have: pkt.len() })?
        } else {
            pkt.len()
        };

        if mac_start + 2 > after_fcs_trim {
            return Err(SoftError::Truncated { need: mac_start + 2, have: after_fcs_trim });
        }
        let fc = FrameControl::parse(pkt[mac_start], pkt[mac_start + 1]);

        // Minimum header sizes by frame type.
        // Mgmt:    Dur(2)+A1(6)+A2(6)+A3(6)+SeqCtl(2)               = 24 bytes (+ FC = 26 total from mac_start? FC already counted? recount below)
        // We'll compute Addr offsets explicitly.
        // mac_start points at FC byte 0. FC=2, Dur=2 -> addresses start at mac_start+4.
        let addr_start = mac_start + 4;

        let (addr1, addr2, addr3, addr4, after_addresses) = match fc.frame_type {
            FrameType::Management | FrameType::Data | FrameType::Extension => {
                // 3-address minimum; 4 if WDS (to_ds && from_ds in Data frames).
                let four_addr = matches!(fc.frame_type, FrameType::Data) && fc.to_ds && fc.from_ds;
                let need = if four_addr { 4 * 6 + 2 } else { 3 * 6 + 2 }; // addrs + SeqCtl
                if addr_start + need > after_fcs_trim {
                    return Err(SoftError::Truncated { need: addr_start + need, have: after_fcs_trim });
                }
                let a1 = addr_start..addr_start + 6;
                let a2 = (addr_start + 6)..(addr_start + 12);
                let a3 = (addr_start + 12)..(addr_start + 18);
                let seq_ctl_start = addr_start + 18;
                let mut after = seq_ctl_start + 2; // skip SeqCtl
                let a4 = if four_addr {
                    let r = after..(after + 6);
                    after += 6;
                    Some(r)
                } else { None };
                (a1, Some(a2), Some(a3), a4, after)
            }
            FrameType::Control => {
                // Control frames vary wildly. We expose only Addr1 (always present).
                if addr_start + 6 > after_fcs_trim {
                    return Err(SoftError::Truncated { need: addr_start + 6, have: after_fcs_trim });
                }
                let a1 = addr_start..(addr_start + 6);
                (a1, None, None, None, addr_start + 6)
            }
            FrameType::Reserved => return Err(SoftError::UnsupportedFrame(fc.subtype)),
        };

        // QoS Control (2 bytes) for QoS Data subtypes.
        let mut body_start = after_addresses;
        if fc.is_qos_data() {
            if body_start + 2 > after_fcs_trim {
                return Err(SoftError::Truncated { need: body_start + 2, have: after_fcs_trim });
            }
            body_start += 2;
        }
        // HT Control (4 bytes) when FC.order bit is set (and frame type supports it).
        if fc.order && matches!(fc.frame_type, FrameType::Data | FrameType::Management) {
            if body_start + 4 > after_fcs_trim {
                return Err(SoftError::Truncated { need: body_start + 4, have: after_fcs_trim });
            }
            body_start += 4;
        }

        Ok(Dot11View {
            radiotap,
            fc,
            mac_start,
            body_start,
            body_end: after_fcs_trim,
            addr1,
            addr2,
            addr3,
            addr4,
            has_fcs: radiotap.has_fcs,
        })
    }

    /// Resolve a logical address selector to a physical byte range, using the
    /// ToDS/FromDS semantics. Returns `None` if the selector doesn't apply
    /// (e.g. requesting Addr4 on a non-WDS frame, or any address on a control
    /// frame that omits Addr2..4).
    pub fn resolve_logical(&self, sel: LogicalAddr) -> Option<Range<usize>> {
        let a1 = Some(self.addr1.clone());
        let a2 = self.addr2.clone();
        let a3 = self.addr3.clone();
        let a4 = self.addr4.clone();

        // Reference: IEEE 802.11-2020 §9.3.2.1 Table 9-26
        // ToDS=0 FromDS=0 (IBSS / mgmt): A1=DA/RA, A2=SA/TA, A3=BSSID
        // ToDS=0 FromDS=1 (from AP):     A1=DA/RA, A2=BSSID/TA, A3=SA
        // ToDS=1 FromDS=0 (to AP):       A1=BSSID/RA, A2=SA/TA, A3=DA
        // ToDS=1 FromDS=1 (WDS 4-addr):  A1=RA, A2=TA, A3=DA, A4=SA
        match (self.fc.to_ds, self.fc.from_ds, sel) {
            // (0,0)
            (false, false, LogicalAddr::Da | LogicalAddr::Ra) => a1,
            (false, false, LogicalAddr::Sa | LogicalAddr::Ta) => a2,
            (false, false, LogicalAddr::Bssid)               => a3,
            // (0,1)
            (false, true,  LogicalAddr::Da | LogicalAddr::Ra) => a1,
            (false, true,  LogicalAddr::Bssid | LogicalAddr::Ta) => a2,
            (false, true,  LogicalAddr::Sa)                   => a3,
            // (1,0)
            (true,  false, LogicalAddr::Bssid | LogicalAddr::Ra) => a1,
            (true,  false, LogicalAddr::Sa | LogicalAddr::Ta)    => a2,
            (true,  false, LogicalAddr::Da)                       => a3,
            // (1,1) WDS
            (true,  true,  LogicalAddr::Ra)    => a1,
            (true,  true,  LogicalAddr::Ta)    => a2,
            (true,  true,  LogicalAddr::Da)    => a3,
            (true,  true,  LogicalAddr::Sa)    => a4,
            // BSSID isn't well-defined in WDS — return None.
            (true,  true,  LogicalAddr::Bssid) => None,
        }
    }

    /// True iff `mac` appears in any active Addr1..Addr4 field.
    pub fn any_addr_matches(&self, pkt: &[u8], mac: &MacAddr6) -> bool {
        let target = mac.as_bytes();
        let check = |r: &Range<usize>| pkt.get(r.clone()).map(|s| s == target).unwrap_or(false);
        check(&self.addr1)
            || self.addr2.as_ref().map_or(false, check)
            || self.addr3.as_ref().map_or(false, check)
            || self.addr4.as_ref().map_or(false, check)
    }

    /// Return the byte range of a single physical address slot (1..=4) if present.
    pub fn physical_addr(&self, n: u8) -> Option<Range<usize>> {
        match n {
            1 => Some(self.addr1.clone()),
            2 => self.addr2.clone(),
            3 => self.addr3.clone(),
            4 => self.addr4.clone(),
            _ => None,
        }
    }
}

// ============================================================================
// SSID Information Element
// ============================================================================

/// Locate the SSID information element (tag 0) within a management frame body.
/// Returns the absolute byte range of the SSID **value** (the bytes AFTER tag+len).
///
/// The caller can splice replacement bytes; if the new length differs from the
/// returned range's length, the buffer must be reallocated (Requirement #5).
pub fn locate_ssid_ie(pkt: &[u8], view: &Dot11View) -> SoftResult<SsidIe> {
    if view.fc.frame_type != FrameType::Management {
        return Err(SoftError::NoSsidIe);
    }
    // Per-subtype offset from body_start to start of tagged params.
    let fixed_len = match view.fc.subtype {
        0x00 /* Assoc Req */     => 4,
        0x01 /* Assoc Resp */    => 6,
        0x02 /* Reassoc Req */   => 10,
        0x03 /* Reassoc Resp */  => 6,
        0x04 /* Probe Req */     => 0,
        0x05 /* Probe Resp */    => 12,
        0x08 /* Beacon */        => 12,
        _ => return Err(SoftError::NoSsidIe),
    };
    let mut p = view.body_start + fixed_len;
    while p + 2 <= view.body_end {
        let tag = pkt[p];
        let len = pkt[p + 1] as usize;
        if p + 2 + len > view.body_end {
            return Err(SoftError::NoSsidIe); // malformed IE
        }
        if tag == 0x00 {
            let value_start = p + 2;
            let value_end   = value_start + len;
            return Ok(SsidIe {
                tag_offset:   p,
                len_offset:   p + 1,
                value_range:  value_start..value_end,
            });
        }
        p += 2 + len;
    }
    Err(SoftError::NoSsidIe)
}

#[derive(Debug, Clone)]
pub struct SsidIe {
    pub tag_offset: usize,
    pub len_offset: usize,
    /// Absolute byte range of the SSID **value** within the packet.
    pub value_range: Range<usize>,
}

// ============================================================================
// EAPOL
// ============================================================================

const LLC_SNAP_EAPOL: [u8; 8] = [0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x88, 0x8E];

const KI_PAIRWISE: u16 = 1 << 3;
const KI_INSTALL:  u16 = 1 << 6;
const KI_ACK:      u16 = 1 << 7;
const KI_MIC:      u16 = 1 << 8;
const KI_SECURE:   u16 = 1 << 9;

/// Fully parsed EAPOL-Key view, with absolute offsets into the packet.
#[derive(Debug, Clone)]
pub struct EapolKeyView {
    pub state: EapolState,            // M1..M4 (Any never returned here — that's a matcher convenience)
    pub key_info: u16,                // raw Key Information word (host-endian)
    pub replay_counter: u64,          // raw Replay Counter (big-endian on the wire, exposed as host u64)
    pub replay_counter_offset: usize, // absolute offset; 8 bytes long
    /// Absolute offset of the Key MIC field. Length is `mic_len`.
    /// **v0.1 assumes 16 bytes** (covers AKM 1/2 — WPA2-PSK / WPA2-Enterprise universally).
    /// WPA3/SAE/AKM>=12 use 16/24/32 byte MICs and will need an AKM-aware update.
    pub mic_offset: usize,
    pub mic_len: usize,
    /// Absolute offset of the EAPOL-Key descriptor start (Descriptor Type byte).
    pub key_descriptor_offset: usize,
}

/// Try to locate and classify the EAPOL-Key descriptor within a Data frame.
/// Returns `NoSsidIe`-style soft error if the frame isn't EAPOL-Key.
pub fn parse_eapol_key(pkt: &[u8], view: &Dot11View) -> SoftResult<EapolKeyView> {
    if view.fc.frame_type != FrameType::Data || !view.fc.carries_payload() {
        return Err(SoftError::NoSsidIe); // reuse soft error; specific variant not needed for v0.1
    }
    let llc = view.body_start;
    if llc + 8 > view.body_end {
        return Err(SoftError::Truncated { need: llc + 8, have: view.body_end });
    }
    if &pkt[llc..llc + 8] != &LLC_SNAP_EAPOL {
        return Err(SoftError::NoSsidIe);
    }
    // EAPOL header: Version(1) Type(1) Length(2 BE)
    let eapol = llc + 8;
    if eapol + 4 > view.body_end {
        return Err(SoftError::Truncated { need: eapol + 4, have: view.body_end });
    }
    let eapol_type = pkt[eapol + 1];
    // 0x03 = EAPOL-Key (per IEEE 802.1X).
    if eapol_type != 0x03 {
        return Err(SoftError::NoSsidIe);
    }
    let kd = eapol + 4; // start of Key Descriptor
    // We need at least up through the MIC field (offset 77) + 16 bytes MIC = 93 bytes.
    if kd + 95 > view.body_end {
        return Err(SoftError::Truncated { need: kd + 95, have: view.body_end });
    }
    // Key Info is big-endian on the wire at kd+1..kd+3.
    let key_info = u16::from_be_bytes([pkt[kd + 1], pkt[kd + 2]]);
    let replay_counter_offset = kd + 5;
    let replay_counter = u64::from_be_bytes(
        pkt[replay_counter_offset..replay_counter_offset + 8].try_into().unwrap(),
    );
    let mic_offset = kd + 77;
    let mic_len = 16; // v0.1 assumption — see struct doc.

    let pairwise = key_info & KI_PAIRWISE != 0;
    let install  = key_info & KI_INSTALL  != 0;
    let ack      = key_info & KI_ACK      != 0;
    let mic      = key_info & KI_MIC      != 0;
    let secure   = key_info & KI_SECURE   != 0;

    let state = match (pairwise, ack, mic, install, secure) {
        (true, true,  false, false, false) => EapolState::M1,
        (true, false, true,  false, false) => EapolState::M2,
        (true, true,  true,  true,  true ) => EapolState::M3,
        (true, false, true,  false, true ) => EapolState::M4,
        _ => return Err(SoftError::NoSsidIe),
    };

    Ok(EapolKeyView {
        state,
        key_info,
        replay_counter,
        replay_counter_offset,
        mic_offset,
        mic_len,
        key_descriptor_offset: kd,
    })
}

/// Convenience: classify an EAPOL state against a rule's matcher (handles `Any`).
pub fn eapol_state_matches(observed: EapolState, want: EapolState) -> bool {
    match want {
        EapolState::Any => true,
        other => other == observed,
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal valid RadioTap header advertising TSFT + Flags.
    /// `flags` is the Flags byte value (use RADIOTAP_F_FCS to advertise FCS).
    fn rt_with_flags(flags: u8) -> Vec<u8> {
        // it_version=0, pad=0, it_len=16, it_present=0b11 (TSFT+Flags)
        let mut v = vec![0, 0, 16, 0, 0b11, 0, 0, 0];
        v.extend_from_slice(&[0; 8]); // TSFT
        v.push(flags);                // Flags
        // pad to it_len=16 (we used 8+8+1=17 already — fix:)
        // Recompute: 8 fixed + 8 TSFT + 1 Flags = 17 bytes. We need it_len=17 actually,
        // but it_len must be at least the data we encode. Let's correct length:
        v[2] = 17;
        v
    }

    fn build_packet(rt: &[u8], mac_frame: &[u8], append_fcs: bool) -> Vec<u8> {
        let mut v = Vec::with_capacity(rt.len() + mac_frame.len() + 4);
        v.extend_from_slice(rt);
        v.extend_from_slice(mac_frame);
        if append_fcs {
            v.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        }
        v
    }

    #[test]
    fn radiotap_parses_flags_with_fcs() {
        let rt = rt_with_flags(RADIOTAP_F_FCS);
        let r = RadioTap::parse(&rt).unwrap();
        assert_eq!(r.header_len, 17);
        assert!(r.has_fcs);
        assert_eq!(r.flags_offset, Some(16));
    }

    #[test]
    fn radiotap_parses_flags_without_fcs() {
        let rt = rt_with_flags(0x00);
        let r = RadioTap::parse(&rt).unwrap();
        assert!(!r.has_fcs);
    }

    #[test]
    fn radiotap_rejects_bad_version() {
        let bad = vec![1u8, 0, 8, 0, 0, 0, 0, 0];
        assert!(RadioTap::parse(&bad).is_err());
    }

    #[test]
    fn radiotap_rejects_truncated_chain() {
        // it_present has ext bit set, but no second word fits.
        let bad = vec![0u8, 0, 8, 0, 0, 0, 0, 0x80];
        assert!(RadioTap::parse(&bad).is_err());
    }

    #[test]
    fn radiotap_walks_extension_chain() {
        // First word: ext bit set, no other bits. Second word: TSFT+Flags bits.
        // it_len: 8 fixed + 4 second-present + 8 TSFT + 1 Flags = 21
        let mut v = vec![0u8, 0, 21, 0,
                         0, 0, 0, 0x80,    // first it_present: ext only
                         0b11, 0, 0, 0];   // second it_present: TSFT+Flags
        v.extend_from_slice(&[0; 8]);      // TSFT
        v.push(0x00);                      // Flags (no FCS)
        let r = RadioTap::parse(&v).unwrap();
        assert_eq!(r.header_len, 21);
        // Our walker only consults the FIRST present word for field bits,
        // so even though TSFT/Flags are advertised in word 2, we won't decode them.
        // This is intentional and documented: v0.1 only reads first-word fields.
        assert!(!r.has_fcs);
        assert_eq!(r.flags_offset, None);
    }

    #[test]
    fn dot11_parses_data_frame_to_ds() {
        // FC: type=Data(2), subtype=0 (Data), to_ds=1, from_ds=0
        // b0 = 0b0000_1000 (subtype<<4 | type<<2 | version) = 0x08
        // b1 = 0b0000_0001 (to_ds)
        let mut mac = vec![0x08, 0x01, 0, 0]; // FC + Dur
        mac.extend_from_slice(&[0x11; 6]); // Addr1 = BSSID
        mac.extend_from_slice(&[0x22; 6]); // Addr2 = SA
        mac.extend_from_slice(&[0x33; 6]); // Addr3 = DA
        mac.extend_from_slice(&[0, 0]);     // SeqCtl
        let rt = rt_with_flags(0);
        let pkt = build_packet(&rt, &mac, false);
        let v = Dot11View::parse(&pkt).unwrap();

        assert_eq!(v.fc.frame_type, FrameType::Data);
        assert!(v.fc.to_ds && !v.fc.from_ds);

        let bssid = v.resolve_logical(LogicalAddr::Bssid).unwrap();
        let sa    = v.resolve_logical(LogicalAddr::Sa).unwrap();
        let da    = v.resolve_logical(LogicalAddr::Da).unwrap();
        assert_eq!(&pkt[bssid], &[0x11; 6]);
        assert_eq!(&pkt[sa],    &[0x22; 6]);
        assert_eq!(&pkt[da],    &[0x33; 6]);
    }

    #[test]
    fn dot11_parses_wds_four_address() {
        // FC: type=Data, to_ds=1, from_ds=1 -> 4-address
        let mut mac = vec![0x08, 0x03, 0, 0]; // to_ds+from_ds
        mac.extend_from_slice(&[0xA1; 6]); // RA
        mac.extend_from_slice(&[0xA2; 6]); // TA
        mac.extend_from_slice(&[0xA3; 6]); // DA
        mac.extend_from_slice(&[0, 0]);     // SeqCtl
        mac.extend_from_slice(&[0xA4; 6]); // SA (Addr4)
        let rt = rt_with_flags(0);
        let pkt = build_packet(&rt, &mac, false);
        let v = Dot11View::parse(&pkt).unwrap();

        assert_eq!(&pkt[v.resolve_logical(LogicalAddr::Ra).unwrap()], &[0xA1; 6]);
        assert_eq!(&pkt[v.resolve_logical(LogicalAddr::Ta).unwrap()], &[0xA2; 6]);
        assert_eq!(&pkt[v.resolve_logical(LogicalAddr::Da).unwrap()], &[0xA3; 6]);
        assert_eq!(&pkt[v.resolve_logical(LogicalAddr::Sa).unwrap()], &[0xA4; 6]);
        // BSSID isn't well-defined in WDS.
        assert!(v.resolve_logical(LogicalAddr::Bssid).is_none());
    }

    #[test]
    fn any_addr_matches_addr3() {
        let mut mac = vec![0x08, 0x01, 0, 0];
        mac.extend_from_slice(&[0x11; 6]);
        mac.extend_from_slice(&[0x22; 6]);
        mac.extend_from_slice(&[0x33; 6]);
        mac.extend_from_slice(&[0, 0]);
        let pkt = build_packet(&rt_with_flags(0), &mac, false);
        let v = Dot11View::parse(&pkt).unwrap();

        let target: MacAddr6 = "33:33:33:33:33:33".parse().unwrap();
        assert!(v.any_addr_matches(&pkt, &target));

        let miss: MacAddr6 = "ff:ff:ff:ff:ff:ff".parse().unwrap();
        assert!(!v.any_addr_matches(&pkt, &miss));
    }

    #[test]
    fn beacon_ssid_locate() {
        // Beacon: FC type=Mgmt(0), subtype=8 -> b0 = 0b1000_0000 = 0x80
        let mut mac = vec![0x80, 0x00, 0, 0];
        mac.extend_from_slice(&[0xFF; 6]); // Addr1 broadcast
        mac.extend_from_slice(&[0x22; 6]); // Addr2 SA/TA
        mac.extend_from_slice(&[0x22; 6]); // Addr3 BSSID
        mac.extend_from_slice(&[0, 0]);     // SeqCtl
        // Fixed: Timestamp(8) + Interval(2) + Capability(2) = 12
        mac.extend_from_slice(&[0; 12]);
        // Tagged: SSID tag=0, len=4, "WIFI"
        mac.extend_from_slice(&[0x00, 0x04, b'W', b'I', b'F', b'I']);

        let pkt = build_packet(&rt_with_flags(0), &mac, false);
        let v = Dot11View::parse(&pkt).unwrap();
        let ie = locate_ssid_ie(&pkt, &v).unwrap();
        assert_eq!(&pkt[ie.value_range.clone()], b"WIFI");
    }

    #[test]
    fn ssid_locate_fails_on_non_mgmt() {
        let mut mac = vec![0x08, 0x01, 0, 0];
        mac.extend_from_slice(&[0x11; 6]);
        mac.extend_from_slice(&[0x22; 6]);
        mac.extend_from_slice(&[0x33; 6]);
        mac.extend_from_slice(&[0, 0]);
        let pkt = build_packet(&rt_with_flags(0), &mac, false);
        let v = Dot11View::parse(&pkt).unwrap();
        assert!(matches!(locate_ssid_ie(&pkt, &v), Err(SoftError::NoSsidIe)));
    }

    #[test]
    fn eapol_m1_classification() {
        // Data frame, from_ds=1 (AP→STA), subtype=0 (Data)
        // b0 = 0x08, b1 = 0x02 (from_ds)
        let mut mac = vec![0x08, 0x02, 0, 0];
        mac.extend_from_slice(&[0xAA; 6]); // Addr1 DA
        mac.extend_from_slice(&[0xBB; 6]); // Addr2 BSSID
        mac.extend_from_slice(&[0xCC; 6]); // Addr3 SA
        mac.extend_from_slice(&[0, 0]);     // SeqCtl

        // LLC/SNAP for EAPOL
        mac.extend_from_slice(&LLC_SNAP_EAPOL);
        // EAPOL header: ver=2, type=3 (Key), len=BE(95)
        mac.extend_from_slice(&[0x02, 0x03, 0x00, 0x5F]);
        // Key descriptor:
        //   type(1)=2, key_info(2 BE) for M1: Pairwise+Ack -> bits 3 and 7 -> 0b0000_0000_1000_1000 = 0x0088
        //   then: key_len(2), replay(8)=0x0102030405060708, nonce(32), iv(16), rsc(8), rsvd(8), mic(16), kd_len(2)=0
        mac.push(0x02);                                  // Descriptor Type
        mac.extend_from_slice(&[0x00, 0x88]);            // Key Info BE
        mac.extend_from_slice(&[0x00, 0x10]);            // Key Len
        mac.extend_from_slice(&[1,2,3,4,5,6,7,8]);       // Replay Counter
        mac.extend_from_slice(&[0; 32]);                 // Nonce
        mac.extend_from_slice(&[0; 16]);                 // IV
        mac.extend_from_slice(&[0; 8]);                  // RSC
        mac.extend_from_slice(&[0; 8]);                  // Reserved
        mac.extend_from_slice(&[0xCC; 16]);              // MIC (zero in real M1, marker here)
        mac.extend_from_slice(&[0, 0]);                  // KD Len = 0

        let pkt = build_packet(&rt_with_flags(0), &mac, false);
        let v = Dot11View::parse(&pkt).unwrap();
        let e = parse_eapol_key(&pkt, &v).unwrap();
        assert_eq!(e.state, EapolState::M1);
        assert_eq!(e.replay_counter, 0x0102030405060708);
        assert_eq!(e.mic_len, 16);
        assert_eq!(&pkt[e.mic_offset..e.mic_offset + e.mic_len], &[0xCC; 16]);
    }

    #[test]
    fn eapol_m3_classification() {
        // M3: Pairwise + Ack + MIC + Install + Secure -> bits 3,6,7,8,9
        // = 0b0000_0011_1100_1000 = 0x03C8
        let mut mac = vec![0x08, 0x02, 0, 0];
        mac.extend_from_slice(&[0xAA; 6]);
        mac.extend_from_slice(&[0xBB; 6]);
        mac.extend_from_slice(&[0xCC; 6]);
        mac.extend_from_slice(&[0, 0]);
        mac.extend_from_slice(&LLC_SNAP_EAPOL);
        mac.extend_from_slice(&[0x02, 0x03, 0x00, 0x5F]);
        mac.push(0x02);
        mac.extend_from_slice(&[0x03, 0xC8]);
        mac.extend_from_slice(&[0x00, 0x10]);
        mac.extend_from_slice(&[0; 8]);
        mac.extend_from_slice(&[0; 32]);
        mac.extend_from_slice(&[0; 16]);
        mac.extend_from_slice(&[0; 8]);
        mac.extend_from_slice(&[0; 8]);
        mac.extend_from_slice(&[0xCC; 16]);
        mac.extend_from_slice(&[0, 0]);

        let pkt = build_packet(&rt_with_flags(0), &mac, false);
        let v = Dot11View::parse(&pkt).unwrap();
        let e = parse_eapol_key(&pkt, &v).unwrap();
        assert_eq!(e.state, EapolState::M3);
    }

    #[test]
    fn fcs_trimmed_from_body_end_when_advertised() {
        let mut mac = vec![0x08, 0x01, 0, 0];
        mac.extend_from_slice(&[0x11; 6]);
        mac.extend_from_slice(&[0x22; 6]);
        mac.extend_from_slice(&[0x33; 6]);
        mac.extend_from_slice(&[0, 0]);
        let pkt = build_packet(&rt_with_flags(RADIOTAP_F_FCS), &mac, true);
        let v = Dot11View::parse(&pkt).unwrap();
        assert!(v.has_fcs);
        assert_eq!(v.body_end, pkt.len() - 4);
    }
}