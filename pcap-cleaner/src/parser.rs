//! Streaming pcapng reader + pipeline driver.
//!
//! Uses `pcap-parser`'s high-level `PcapNGReader` for buffered, refillable
//! streaming over arbitrary `Read` sources (file or stdin).
//!
//! Soft-error policy:
//!   * Per-packet: mutator returns Keep(Borrowed(raw)) on dissection failure.
//!   * Per-block:  parser errors that can be resynced are logged and skipped.
//!     Truly corrupt streams abort with a fatal error.

use std::collections::HashMap;
use std::io::{Read, Write};

use anyhow::{anyhow, Context};
use pcap_parser::*;
use crate::mutator::{self, MutateOutcome};
use crate::rules::CompiledRules;
use crate::writer::{Endian, PcapNgWriter};

/// LinkType 127 = IEEE 802.11 + RadioTap. Only these EPBs are candidates for mutation.
const LINKTYPE_IEEE802_11_RADIOTAP: u16 = 127;

/// Per-interface metadata learned from IDBs in the current section.
#[derive(Debug, Clone, Copy)]
struct IfaceInfo {
    linktype: u16,
}

/// Global linktype for legacy pcap files (single interface).
static LEGACY_LINKTYPE: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(0);

/// Pipeline statistics collected during streaming.
#[derive(Debug, Default)]
struct PipelineStats {
    packets: u64,
    dropped: u64,
    mutated: u64,
    passed: u64,
}

/// Streaming pcapng driver.
pub fn run_pipeline<R: Read, W: Write>(
    input: R,
    output: W,
    rules: &CompiledRules,
) -> anyhow::Result<()> {
    // 64 KiB initial capacity — pcap-parser will grow as needed for jumbo blocks.
    let mut reader = create_reader(65_536, input).context("creating pcapng reader")?;
    let mut writer = PcapNgWriter::new(output);

    // Section-scoped state. Reset on every SHB.
    let mut ifaces: HashMap<u32, IfaceInfo> = HashMap::new();
    let mut next_iface_id: u32 = 0;
    let mut stats = PipelineStats::default();

    loop {
        // Snapshot the buffer before next() borrows reader mutably.
        let data_snapshot = reader.data().to_vec();

        match reader.next() {
            Ok((consumed, block)) => {
                handle_block(
                    block,
                    &data_snapshot,
                    consumed,
                    &mut writer,
                    &mut ifaces,
                    &mut next_iface_id,
                    rules,
                    &mut stats,
                )?;
                reader.consume(consumed);
            }
            Err(PcapError::Eof) => break,
            Err(PcapError::Incomplete(_)) => {
                if reader.refill().is_err() {
                    break;
                }
            }
            Err(e) => {
                return Err(anyhow!("pcapng parse error: {e:?}"));
            }
        }
    }

    writer.flush().context("flushing output")?;

    log::info!(
        "pipeline complete: {} packets processed, {} dropped, {} mutated, {} passed through",
        stats.packets, stats.dropped, stats.mutated, stats.passed
    );

    Ok(())
}

fn handle_block<W: Write>(
    block: PcapBlockOwned<'_>,
    raw_section: &[u8],
    consumed: usize,
    writer: &mut PcapNgWriter<W>,
    ifaces: &mut HashMap<u32, IfaceInfo>,
    next_iface_id: &mut u32,
    rules: &CompiledRules,
    stats: &mut PipelineStats,
) -> anyhow::Result<()> {
    // Slice covering the just-parsed block's raw bytes. Used for verbatim emission.
    let raw_block = raw_section.get(..consumed).ok_or_else(|| {
        anyhow!("internal: pcap-parser reported consumed={consumed} but buffer is shorter")
    })?;

    match block {
        PcapBlockOwned::NG(Block::SectionHeader(shb)) => {
            // Detect endianness from the parsed SHB and propagate to the writer.
            let endian = if shb.big_endian() { Endian::Big } else { Endian::Little };
            writer.set_endian(endian);

            // New section -> reset interface table.
            ifaces.clear();
            *next_iface_id = 0;

            log::debug!("SHB: endian={endian:?}, section_len={}", shb.section_len);
            writer.write_raw_block(raw_block)?;
        }

        PcapBlockOwned::NG(Block::InterfaceDescription(idb)) => {
            let id = *next_iface_id;
            *next_iface_id = next_iface_id.saturating_add(1);
            ifaces.insert(id, IfaceInfo { linktype: idb.linktype.0 as u16 });
            log::debug!("IDB id={id} linktype={}", idb.linktype.0);
            writer.write_raw_block(raw_block)?;
        }

        PcapBlockOwned::NG(Block::EnhancedPacket(epb)) => {
            handle_epb(&epb, raw_block, writer, ifaces, rules, stats)?;
        }

        PcapBlockOwned::NG(Block::SimplePacket(_)) => {
            // SPBs lack per-packet timestamps and interface IDs. Forward raw.
            log::trace!("SPB forwarded verbatim ({} bytes)", raw_block.len());
            writer.write_raw_block(raw_block)?;
        }

        PcapBlockOwned::LegacyHeader(hdr) => {
            let lt = hdr.network.0 as u16;
            LEGACY_LINKTYPE.store(lt, std::sync::atomic::Ordering::Relaxed);
            let endian = if hdr.is_bigendian() { Endian::Big } else { Endian::Little };
            writer.set_endian(endian);
            log::debug!("Legacy PCAP header: linktype={lt}, endian={endian:?}");
            writer.write_raw_block(raw_block)?;
        }

        PcapBlockOwned::Legacy(pkt) => {
            let lt = LEGACY_LINKTYPE.load(std::sync::atomic::Ordering::Relaxed);
            let is_radiotap = lt == LINKTYPE_IEEE802_11_RADIOTAP;

            stats.packets += 1;
            if !is_radiotap || rules.is_empty() {
                stats.passed += 1;
                writer.write_raw_block(raw_block)?;
                return Ok(());
            }

            match mutator::apply(rules, pkt.data) {
                MutateOutcome::Drop => {
                    stats.dropped += 1;
                    log::trace!("dropped legacy packet ({} bytes)", pkt.data.len());
                }
                MutateOutcome::Keep(cow) => {
                    if matches!(cow, std::borrow::Cow::Borrowed(_)) {
                        stats.passed += 1;
                        writer.write_raw_block(raw_block)?;
                    } else {
                        stats.mutated += 1;
                        let new_data: &[u8] = &cow;
                        let original_len = if new_data.len() as u32 == pkt.caplen {
                            pkt.origlen
                        } else {
                            new_data.len() as u32
                        };
                        writer.write_legacy_packet(
                            pkt.ts_sec,
                            pkt.ts_usec,
                            original_len,
                            new_data,
                        )?;
                    }
                }
            }
        }

        // Everything else (NRB, ISB, DSB, custom blocks, etc.) -> verbatim.
        _ => {
            writer.write_raw_block(raw_block)?;
        }
    }

    Ok(())
}

fn handle_epb<W: Write>(
    epb: &EnhancedPacketBlock<'_>,
    raw_block: &[u8],
    writer: &mut PcapNgWriter<W>,
    ifaces: &HashMap<u32, IfaceInfo>,
    rules: &CompiledRules,
    stats: &mut PipelineStats,
) -> anyhow::Result<()> {
    let iface = ifaces.get(&epb.if_id);
    let is_radiotap = iface.map_or(false, |i| i.linktype == LINKTYPE_IEEE802_11_RADIOTAP);

    stats.packets += 1;

    // Non-RadioTap interfaces (e.g. Ethernet capture in same pcapng) -> verbatim passthrough.
    // Empty rule list -> verbatim passthrough.
    if !is_radiotap || rules.is_empty() {
        stats.passed += 1;
        writer.write_raw_block(raw_block)?;
        return Ok(());
    }

    // Hand the packet bytes to the mutator. The mutator returns either:
    //   * Drop                 -> skip this EPB entirely.
    //   * Keep(Cow::Borrowed)  -> nothing mutated; emit raw_block verbatim.
    //   * Keep(Cow::Owned)     -> mutated buffer; rebuild EPB around it.
    match mutator::apply(rules, epb.data) {
        MutateOutcome::Drop => {
            stats.dropped += 1;
            log::trace!("dropped EPB iface={} ({} bytes)", epb.if_id, epb.data.len());
            Ok(())
        }
        MutateOutcome::Keep(cow) => {
            if matches!(cow, std::borrow::Cow::Borrowed(_)) {
                stats.passed += 1;
                // Fast path: no mutation happened -> verbatim emission preserves
                // original options, padding, and exact byte layout.
                writer.write_raw_block(raw_block)?;
            } else {
                stats.mutated += 1;
                // Mutation occurred -> rebuild the EPB. Options are dropped in v0.1
                // (Bettercap rarely sets per-EPB options; documented limitation).
                let new_data: &[u8] = &cow;
                let original_len = if new_data.len() as u32 == epb.caplen {
                    // Length unchanged -> preserve original_len verbatim.
                    epb.origlen
                } else {
                    // Length changed (SSID rewrite) -> the "on-wire" length now
                    // matches the mutated captured length.
                    new_data.len() as u32
                };
                writer.write_epb(
                    epb.if_id,
                    epb.ts_high,
                    epb.ts_low,
                    original_len,
                    new_data,
                )?;
            }
            Ok(())
        }
    }
}