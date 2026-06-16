//! Rule matching + action application.
//!
//! Algorithm:
//!   1. Parse Dot11View on the borrowed input. On failure -> Keep(Borrowed).
//!   2. Iterate rules in priority order (already sorted ascending by weight).
//!   3. For each matching rule, execute actions in declaration order.
//!      * Drop          -> short-circuit, return Drop.
//!      * RewriteMac    -> lazy-clone working buffer, splice 6 bytes.
//!      * RewriteSsid   -> lazy-clone; if length differs, reallocate via Vec::splice
//!                         and re-parse the view (offsets after IE have shifted).
//!   4. If working buffer was ever allocated:
//!        - Strip trailing 4 bytes iff the ORIGINAL view advertised F_FCS.
//!        - Recompute CRC32 over the 802.11 MAC frame (post-RadioTap).
//!        - Append CRC32 little-endian.
//!      Return Keep(Owned). Otherwise Keep(Borrowed).

use std::borrow::Cow;

use macaddr::MacAddr6;

use crate::frame::{self, Dot11View, FrameType};
use crate::rules::{Action, CompiledRules, LogicalAddr, MatchSet, Rule};

/// Per-packet outcome.
pub enum MutateOutcome<'a> {
    Drop,
    Keep(Cow<'a, [u8]>),
}

/// Apply all rules to a single packet.
pub fn apply<'a>(rules: &CompiledRules, pkt: &'a [u8]) -> MutateOutcome<'a> {
    // Empty ruleset -> nothing to do.
    if rules.is_empty() {
        return MutateOutcome::Keep(Cow::Borrowed(pkt));
    }

    // Dissect the original packet. On any parse failure, soft-passthrough.
    let original_view = match Dot11View::parse(pkt) {
        Ok(v) => v,
        Err(e) => {
            log::trace!("packet dissection failed ({e}); passthrough");
            return MutateOutcome::Keep(Cow::Borrowed(pkt));
        }
    };

    // State machine: pristine -> mutated on first owning action.
    let mut state = Working::Pristine { pkt, view: original_view.clone() };
    let mac_start = original_view.mac_start;
    let originally_had_fcs = original_view.has_fcs;

    for rule in rules.iter() {
        if !rule_matches(rule, state.bytes(), state.view()) {
            continue;
        }
        log::trace!("rule matched: {:?}", rule.name);

        for action in &rule.actions {
            match action {
                Action::Drop => {
                    return MutateOutcome::Drop;
                }
                Action::RewriteMac { target, value } => {
                    if let Err(e) = state.rewrite_mac(*target, value) {
                        log::trace!("rewrite_mac skipped: {e}");
                    }
                }
                Action::RewriteSsid { value } => {
                    if let Err(e) = state.rewrite_ssid(value) {
                        log::trace!("rewrite_ssid skipped: {e}");
                    }
                }
            }
        }
    }

    // Finalize: if any mutation occurred, strip old FCS + append fresh CRC32.
    match state {
        Working::Pristine { .. } => MutateOutcome::Keep(Cow::Borrowed(pkt)),
        Working::Mutated { mut buf, .. } => {
            if originally_had_fcs {
                // Strip the old FCS and recompute.
                if buf.len() >= 4 {
                    buf.truncate(buf.len() - 4);
                }
                // CRC32 (ISO-HDLC / Ethernet) over the 802.11 MAC frame, excluding RadioTap.
                let crc = crc32fast::hash(&buf[mac_start..]);
                buf.extend_from_slice(&crc.to_le_bytes());
            }
            MutateOutcome::Keep(Cow::Owned(buf))
        }
    }
}

// ============================================================================
// Working buffer state machine
// ============================================================================

enum Working<'a> {
    Pristine {
        pkt: &'a [u8],
        view: Dot11View,
    },
    Mutated {
        buf: Vec<u8>,
        view: Dot11View,
    },
}

#[derive(Debug, thiserror::Error)]
enum MutateSkip {
    #[error("logical address selector does not apply to this frame")]
    SelectorNotApplicable,
    #[error("SSID information element not present")]
    NoSsidIe,
    #[error("re-parse of mutated frame failed: {0}")]
    ReparseFailed(String),
}

impl<'a> Working<'a> {
    #[inline]
    fn bytes(&self) -> &[u8] {
        match self {
            Working::Pristine { pkt, .. } => pkt,
            Working::Mutated { buf, .. } => buf.as_slice(),
        }
    }

    #[inline]
    fn view(&self) -> &Dot11View {
        match self {
            Working::Pristine { view, .. } => view,
            Working::Mutated { view, .. } => view,
        }
    }

    /// Transition to Mutated, cloning the input buffer if still Pristine.
    fn promote(&mut self) {
        if let Working::Pristine { pkt, view } = self {
            *self = Working::Mutated {
                buf: pkt.to_vec(),
                view: view.clone(),
            };
        }
    }

    fn rewrite_mac(&mut self, sel: LogicalAddr, value: &MacAddr6) -> Result<(), MutateSkip> {
        let range = self
            .view()
            .resolve_logical(sel)
            .ok_or(MutateSkip::SelectorNotApplicable)?;
        self.promote();
        if let Working::Mutated { buf, .. } = self {
            buf[range].copy_from_slice(value.as_bytes());
            Ok(())
        } else {
            unreachable!("promote() guarantees Mutated state")
        }
    }

    fn rewrite_ssid(&mut self, new_ssid: &str) -> Result<(), MutateSkip> {
        let new_bytes = new_ssid.as_bytes();
        // Validation already enforced new_bytes.len() <= 32 at rule load time.
        let ie = frame::locate_ssid_ie(self.bytes(), self.view())
            .map_err(|_| MutateSkip::NoSsidIe)?;
        let old_len = ie.value_range.len();
        let new_len = new_bytes.len();

        self.promote();

        if old_len == new_len {
            // Fast path: in-place overwrite. View offsets unchanged.
            if let Working::Mutated { buf, .. } = self {
                buf[ie.value_range].copy_from_slice(new_bytes);
            }
            return Ok(());
        }

        // Slow path: reallocate via splice, then update IE length byte, then re-parse view.
        if let Working::Mutated { buf, view } = self {
            // 1. Update the IE length byte to the new value (single byte, before splice).
            buf[ie.len_offset] = new_len as u8;
            // 2. Splice new SSID bytes into the value range. Vec handles the shift.
            buf.splice(ie.value_range.clone(), new_bytes.iter().copied());
            // 3. Re-parse. Offsets past the IE have all shifted; the body_end has shifted too.
            //    Note: if the original packet had an FCS, those 4 trailing bytes are still
            //    present in `buf` and the re-parse correctly accounts for them via the
            //    (unchanged) RadioTap Flags field.
            match Dot11View::parse(buf) {
                Ok(new_view) => *view = new_view,
                Err(e) => {
                    // Should be unreachable in practice — we only changed the SSID IE body,
                    // which doesn't affect RadioTap or MAC-header structural bytes.
                    // Defensive: report so the caller can decide. The buffer is left in
                    // its mutated state; subsequent actions will operate on it but may
                    // misbehave. We choose to surface this as a skip so further actions
                    // on this rule are no-ops at worst.
                    return Err(MutateSkip::ReparseFailed(format!("{e}")));
                }
            }
        }
        Ok(())
    }
}

// ============================================================================
// Predicate evaluation
// ============================================================================

fn rule_matches(rule: &Rule, pkt: &[u8], view: &Dot11View) -> bool {
    matchset_matches(&rule.match_set, pkt, view)
}

fn matchset_matches(m: &MatchSet, pkt: &[u8], view: &Dot11View) -> bool {
    // Empty match block -> matches everything.
    if m.is_empty() {
        return true;
    }

    // Logical address matchers
    if let Some(target) = &m.bssid {
        if !logical_addr_eq(view, pkt, LogicalAddr::Bssid, target) { return false; }
    }
    if let Some(target) = &m.sa {
        if !logical_addr_eq(view, pkt, LogicalAddr::Sa, target) { return false; }
    }
    if let Some(target) = &m.da {
        if !logical_addr_eq(view, pkt, LogicalAddr::Da, target) { return false; }
    }
    if let Some(target) = &m.ta {
        if !logical_addr_eq(view, pkt, LogicalAddr::Ta, target) { return false; }
    }
    if let Some(target) = &m.ra {
        if !logical_addr_eq(view, pkt, LogicalAddr::Ra, target) { return false; }
    }
    if let Some(target) = &m.any_addr {
        if !view.any_addr_matches(pkt, target) { return false; }
    }

    // SSID matcher (mgmt frames only; non-mgmt or missing IE -> no match)
    if let Some(want) = &m.ssid {
        if view.fc.frame_type != FrameType::Management { return false; }
        let ie = match frame::locate_ssid_ie(pkt, view) {
            Ok(ie) => ie,
            Err(_) => return false,
        };
        if &pkt[ie.value_range] != want.as_bytes() {
            return false;
        }
    }

    // EAPOL state matcher (data frames only)
    if let Some(want) = m.eapol {
        let observed = match frame::parse_eapol_key(pkt, view) {
            Ok(e) => e.state,
            Err(_) => return false,
        };
        if !frame::eapol_state_matches(observed, want) {
            return false;
        }
    }

    true
}

#[inline]
fn logical_addr_eq(view: &Dot11View, pkt: &[u8], sel: LogicalAddr, target: &MacAddr6) -> bool {
    match view.resolve_logical(sel) {
        Some(r) => pkt.get(r).map_or(false, |s| s == target.as_bytes()),
        None => false,
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::RADIOTAP_F_FCS;
    use crate::rules::{Action, MatchSet, Rule};

    // -------- helpers --------

    fn mac(s: &str) -> MacAddr6 { s.parse().unwrap() }

    fn rt_with_flags(flags: u8) -> Vec<u8> {
        // it_version=0, it_len=17, it_present = TSFT(bit0) + Flags(bit1) = 0b11
        let mut v = vec![0u8, 0, 17, 0, 0b11, 0, 0, 0];
        v.extend_from_slice(&[0; 8]); // TSFT
        v.push(flags);                // Flags
        v
    }

    /// Build a Data frame (ToDS=1, FromDS=0). Addresses in to-AP semantics:
    /// Addr1=BSSID, Addr2=SA, Addr3=DA. Optional body and FCS.
    fn build_data_to_ap(
        bssid: [u8; 6], sa: [u8; 6], da: [u8; 6],
        body: &[u8], append_fcs: bool, rt_flags: u8,
    ) -> Vec<u8> {
        let mut p = rt_with_flags(rt_flags);
        // FC: type=Data(2), subtype=0 -> b0=0x08; b1: to_ds=1 -> 0x01
        p.extend_from_slice(&[0x08, 0x01, 0, 0]);
        p.extend_from_slice(&bssid);
        p.extend_from_slice(&sa);
        p.extend_from_slice(&da);
        p.extend_from_slice(&[0, 0]); // SeqCtl
        p.extend_from_slice(body);
        if append_fcs {
            p.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        }
        p
    }

    /// Build a Beacon frame with the given SSID and optional FCS.
    fn build_beacon(bssid: [u8; 6], ssid: &[u8], append_fcs: bool, rt_flags: u8) -> Vec<u8> {
        let mut p = rt_with_flags(rt_flags);
        // FC: type=Mgmt(0), subtype=Beacon(8) -> b0 = (8<<4) | (0<<2) = 0x80
        p.extend_from_slice(&[0x80, 0x00, 0, 0]);
        p.extend_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]); // Addr1 broadcast
        p.extend_from_slice(&bssid); // Addr2 SA/TA
        p.extend_from_slice(&bssid); // Addr3 BSSID
        p.extend_from_slice(&[0, 0]); // SeqCtl
        p.extend_from_slice(&[0; 12]); // Timestamp + Interval + Capability
        // SSID IE
        p.push(0x00);
        p.push(ssid.len() as u8);
        p.extend_from_slice(ssid);
        // Add at least one more IE so we can verify it survives reallocation.
        // Tag 0x01 (Supported Rates), len=1, value=0x82 (1 Mbps basic).
        p.extend_from_slice(&[0x01, 0x01, 0x82]);
        if append_fcs {
            p.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        }
        p
    }

    fn compile(rules: Vec<Rule>) -> CompiledRules {
        CompiledRules::from_unsorted(rules).expect("rules validate")
    }

    fn rule(weight: i64, m: MatchSet, actions: Vec<Action>) -> Rule {
        Rule { name: Some(format!("r-{weight}")), weight, match_set: m, actions }
    }

    fn unwrap_kept<'a>(o: MutateOutcome<'a>) -> Cow<'a, [u8]> {
        match o {
            MutateOutcome::Keep(c) => c,
            MutateOutcome::Drop => panic!("expected Keep, got Drop"),
        }
    }

    fn assert_dropped(o: MutateOutcome<'_>) {
        assert!(matches!(o, MutateOutcome::Drop), "expected Drop");
    }

    // -------- tests --------

    #[test]
    fn empty_rules_passthrough_borrows() {
        let pkt = build_data_to_ap([0x11; 6], [0x22; 6], [0x33; 6], &[], false, 0);
        let rules = compile(vec![]);
        let out = unwrap_kept(apply(&rules, &pkt));
        assert!(matches!(out, Cow::Borrowed(_)));
    }

    #[test]
    fn malformed_packet_passes_through() {
        // 3 bytes: shorter than RadioTap fixed header (8). Must not panic, must passthrough.
        let pkt = vec![0u8, 0, 5];
        let rules = compile(vec![rule(
            0,
            MatchSet { any_addr: Some(mac("aa:bb:cc:dd:ee:ff")), ..MatchSet::default() },
            vec![Action::Drop],
        )]);
        let out = unwrap_kept(apply(&rules, &pkt));
        assert_eq!(&*out, &pkt[..]);
        assert!(matches!(out, Cow::Borrowed(_)));
    }

    #[test]
    fn drop_by_sa() {
        let pkt = build_data_to_ap([0x11; 6], [0x22; 6], [0x33; 6], &[], false, 0);
        let rules = compile(vec![rule(
            0,
            MatchSet { sa: Some(mac("22:22:22:22:22:22")), ..MatchSet::default() },
            vec![Action::Drop],
        )]);
        assert_dropped(apply(&rules, &pkt));
    }

    #[test]
    fn no_match_passthrough() {
        let pkt = build_data_to_ap([0x11; 6], [0x22; 6], [0x33; 6], &[], false, 0);
        let rules = compile(vec![rule(
            0,
            MatchSet { sa: Some(mac("FF:FF:FF:FF:FF:FF")), ..MatchSet::default() },
            vec![Action::Drop],
        )]);
        let out = unwrap_kept(apply(&rules, &pkt));
        assert!(matches!(out, Cow::Borrowed(_)));
    }

    #[test]
    fn drop_by_ssid_on_beacon() {
        let pkt = build_beacon([0xAA; 6], b"EvilTwin", false, 0);
        let rules = compile(vec![rule(
            0,
            MatchSet { ssid: Some("EvilTwin".into()), ..MatchSet::default() },
            vec![Action::Drop],
        )]);
        assert_dropped(apply(&rules, &pkt));
    }

    #[test]
    fn ssid_match_misses_on_non_mgmt() {
        let pkt = build_data_to_ap([0x11; 6], [0x22; 6], [0x33; 6], &[], false, 0);
        let rules = compile(vec![rule(
            0,
            MatchSet { ssid: Some("anything".into()), ..MatchSet::default() },
            vec![Action::Drop],
        )]);
        let out = unwrap_kept(apply(&rules, &pkt));
        assert!(matches!(out, Cow::Borrowed(_)));
    }

    #[test]
    fn rewrite_mac_sa_to_ap_frame() {
        let pkt = build_data_to_ap([0x11; 6], [0x22; 6], [0x33; 6], &[], false, 0);
        let rules = compile(vec![rule(
            0,
            MatchSet { sa: Some(mac("22:22:22:22:22:22")), ..MatchSet::default() },
            vec![Action::RewriteMac {
                target: LogicalAddr::Sa,
                value: mac("02:00:00:00:00:01"),
            }],
        )]);
        let out = unwrap_kept(apply(&rules, &pkt));
        let out_bytes: &[u8] = &out;
        // SA is Addr2 when ToDS=1, FromDS=0. RadioTap = 17 bytes, FC+Dur=4 -> Addr1@21, Addr2@27.
        assert_eq!(&out_bytes[27..33], &[0x02, 0, 0, 0, 0, 0x01]);
        // BSSID (Addr1) unchanged
        assert_eq!(&out_bytes[21..27], &[0x11; 6]);
        // DA (Addr3) unchanged
        assert_eq!(&out_bytes[33..39], &[0x33; 6]);
    }

    #[test]
    fn rewrite_mac_with_fcs_recomputes_crc() {
        let pkt = build_data_to_ap([0x11; 6], [0x22; 6], [0x33; 6], &[], true, RADIOTAP_F_FCS);
        let rules = compile(vec![rule(
            0,
            MatchSet { sa: Some(mac("22:22:22:22:22:22")), ..MatchSet::default() },
            vec![Action::RewriteMac {
                target: LogicalAddr::Sa,
                value: mac("02:00:00:00:00:01"),
            }],
        )]);
        let out = unwrap_kept(apply(&rules, &pkt));
        let out_bytes: &[u8] = &out;
        // Output length should equal input length (MAC unchanged length).
        assert_eq!(out_bytes.len(), pkt.len());
        // The placeholder FCS [0xDE, 0xAD, 0xBE, 0xEF] must have been replaced.
        let trailing = &out_bytes[out_bytes.len() - 4..];
        assert_ne!(trailing, &[0xDE, 0xAD, 0xBE, 0xEF]);
        // Verify it's the correct CRC32 of the (mutated) MAC frame.
        let mac_start = 17; // our RadioTap length
        let expected = crc32fast::hash(&out_bytes[mac_start..out_bytes.len() - 4]);
        assert_eq!(trailing, &expected.to_le_bytes());
    }

    #[test]
    fn rewrite_ssid_same_length_in_place() {
        let pkt = build_beacon([0xAA; 6], b"OldSSID0", false, 0); // 8 bytes
        let rules = compile(vec![rule(
            0,
            MatchSet { ssid: Some("OldSSID0".into()), ..MatchSet::default() },
            vec![Action::RewriteSsid { value: "NewSSID0".into() }], // also 8 bytes
        )]);
        let out = unwrap_kept(apply(&rules, &pkt));
        let out_bytes: &[u8] = &out;
        // Same length: total length unchanged.
        assert_eq!(out_bytes.len(), pkt.len());
        // Find "NewSSID0" in the output.
        assert!(out_bytes.windows(8).any(|w| w == b"NewSSID0"));
        assert!(!out_bytes.windows(8).any(|w| w == b"OldSSID0"));
    }

    #[test]
    fn rewrite_ssid_grow_reallocates_and_recomputes_fcs() {
        let pkt = build_beacon([0xAA; 6], b"Short", true, RADIOTAP_F_FCS); // 5 bytes SSID
        let original_len = pkt.len();
        let rules = compile(vec![rule(
            0,
            MatchSet { ssid: Some("Short".into()), ..MatchSet::default() },
            vec![Action::RewriteSsid { value: "MuchLongerSSID".into() }], // 14 bytes
        )]);
        let out = unwrap_kept(apply(&rules, &pkt));
        let out_bytes: &[u8] = &out;
        // Length grew by exactly (14 - 5) = 9 bytes.
        assert_eq!(out_bytes.len(), original_len + 9);
        // New SSID present.
        assert!(out_bytes.windows(14).any(|w| w == b"MuchLongerSSID"));
        // Original placeholder FCS is gone.
        let trailing = &out_bytes[out_bytes.len() - 4..];
        assert_ne!(trailing, &[0xDE, 0xAD, 0xBE, 0xEF]);
        // FCS is correct CRC32 over the post-RadioTap, post-mutation MAC frame.
        let mac_start = 17;
        let expected = crc32fast::hash(&out_bytes[mac_start..out_bytes.len() - 4]);
        assert_eq!(trailing, &expected.to_le_bytes());
        // SSID length byte was updated.
        // Locate the 0x00 tag byte preceding "MuchLongerSSID".
        let ssid_pos = out_bytes.windows(14).position(|w| w == b"MuchLongerSSID").unwrap();
        assert_eq!(out_bytes[ssid_pos - 2], 0x00); // tag
        assert_eq!(out_bytes[ssid_pos - 1], 14);   // new length
        // Trailing Supported Rates IE survived the shift.
        assert!(out_bytes.windows(3).any(|w| w == &[0x01, 0x01, 0x82]));
    }

    #[test]
    fn rewrite_ssid_shrink_reallocates() {
        let pkt = build_beacon([0xAA; 6], b"VeryLongSSIDName", false, 0); // 16 bytes
        let original_len = pkt.len();
        let rules = compile(vec![rule(
            0,
            MatchSet { ssid: Some("VeryLongSSIDName".into()), ..MatchSet::default() },
            vec![Action::RewriteSsid { value: "X".into() }], // 1 byte
        )]);
        let out = unwrap_kept(apply(&rules, &pkt));
        let out_bytes: &[u8] = &out;
        assert_eq!(out_bytes.len(), original_len - 15);
        // Find tag pattern: 0x00, 0x01, 'X'
        let pos = out_bytes.windows(3).position(|w| w == &[0x00, 0x01, b'X']);
        assert!(pos.is_some(), "expected shrunk SSID IE in output");
        // Trailing Supported Rates IE survived.
        assert!(out_bytes.windows(3).any(|w| w == &[0x01, 0x01, 0x82]));
    }

    #[test]
    fn drop_preempts_rewrite_via_priority() {
        // Higher-weight rewrite, lower-weight drop. After sorting, drop fires first.
        let pkt = build_data_to_ap([0x11; 6], [0x22; 6], [0x33; 6], &[], false, 0);
        let rules = compile(vec![
            rule(
                10,
                MatchSet { sa: Some(mac("22:22:22:22:22:22")), ..MatchSet::default() },
                vec![Action::RewriteMac {
                    target: LogicalAddr::Sa,
                    value: mac("02:00:00:00:00:99"),
                }],
            ),
            rule(
                0, // lower weight = higher priority
                MatchSet { sa: Some(mac("22:22:22:22:22:22")), ..MatchSet::default() },
                vec![Action::Drop],
            ),
        ]);
        assert_dropped(apply(&rules, &pkt));
    }

    #[test]
    fn stacked_mutations_accumulate() {
        let pkt = build_beacon([0xAA; 6], b"OrigSSID", false, 0);
        let rules = compile(vec![
            rule(
                0,
                MatchSet { ssid: Some("OrigSSID".into()), ..MatchSet::default() },
                vec![Action::RewriteMac {
                    target: LogicalAddr::Bssid,
                    value: mac("DE:AD:BE:EF:00:01"),
                }],
            ),
            rule(
                1,
                // Match on the NEW BSSID written by rule 0 — proves rule 1 evaluates
                // against the live working buffer / updated view.
                MatchSet { bssid: Some(mac("DE:AD:BE:EF:00:01")), ..MatchSet::default() },
                vec![Action::RewriteSsid { value: "Redacted".into() }],
            ),
        ]);
        let out = unwrap_kept(apply(&rules, &pkt));
        let out_bytes: &[u8] = &out;
        // BSSID rewrite stuck.
        assert!(out_bytes.windows(6).any(|w| w == &[0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x01]));
        // SSID rewrite stuck.
        assert!(out_bytes.windows(8).any(|w| w == b"Redacted"));
        assert!(!out_bytes.windows(8).any(|w| w == b"OrigSSID"));
    }

    #[test]
    fn any_addr_matches_addr3_then_drops() {
        let pkt = build_data_to_ap([0x11; 6], [0x22; 6], [0x33; 6], &[], false, 0);
        let rules = compile(vec![rule(
            0,
            MatchSet { any_addr: Some(mac("33:33:33:33:33:33")), ..MatchSet::default() },
            vec![Action::Drop],
        )]);
        assert_dropped(apply(&rules, &pkt));
    }

    #[test]
    fn rewrite_addr3_da_on_to_ap_frame() {
        let pkt = build_data_to_ap([0x11; 6], [0x22; 6], [0x33; 6], &[], false, 0);
        let rules = compile(vec![rule(
            0,
            MatchSet::default(),
            vec![Action::RewriteMac {
                target: LogicalAddr::Da,
                value: mac("99:99:99:99:99:99"),
            }],
        )]);
        let out = unwrap_kept(apply(&rules, &pkt));
        let out_bytes: &[u8] = &out;
        // DA = Addr3 in to-AP. Addr3 @ offset 33 (RT 17 + FC/Dur 4 + Addr1 6 + Addr2 6).
        assert_eq!(&out_bytes[33..39], &[0x99; 6]);
    }

    #[test]
    fn bssid_selector_returns_none_on_wds_frame() {
        // Build a WDS (4-address) frame: to_ds=1 from_ds=1 -> b1=0x03
        let mut p = rt_with_flags(0);
        p.extend_from_slice(&[0x08, 0x03, 0, 0]);
        p.extend_from_slice(&[0xA1; 6]); // RA
        p.extend_from_slice(&[0xA2; 6]); // TA
        p.extend_from_slice(&[0xA3; 6]); // DA
        p.extend_from_slice(&[0, 0]);     // SeqCtl
        p.extend_from_slice(&[0xA4; 6]); // SA

        let rules = compile(vec![rule(
            0,
            // BSSID isn't well-defined in WDS frames -> matcher returns false -> rule won't fire.
            MatchSet { bssid: Some(mac("A1:A1:A1:A1:A1:A1")), ..MatchSet::default() },
            vec![Action::Drop],
        )]);
        // No match -> Keep(Borrowed)
        let out = unwrap_kept(apply(&rules, &p));
        assert!(matches!(out, Cow::Borrowed(_)));
    }

    #[test]
    fn match_everything_rule_drops_all() {
        let pkt = build_data_to_ap([0x11; 6], [0x22; 6], [0x33; 6], &[], false, 0);
        let rules = compile(vec![rule(0, MatchSet::default(), vec![Action::Drop])]);
        assert_dropped(apply(&rules, &pkt));
    }
}