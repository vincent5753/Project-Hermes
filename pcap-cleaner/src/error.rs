//! Error taxonomy for pcap-cleaner.
//!
//! Two tiers:
//!   * `FatalError`  -> abort the process (startup misconfig, I/O on output, etc.)
//!   * `SoftError`   -> log + passthrough the raw packet (per spec, never panic, never drop)

use std::io;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum FatalError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("failed to read rules file: {0}")]
    RulesIo(io::Error),

    #[error("failed to parse YAML rules: {0}")]
    RulesParse(#[from] serde_yaml::Error),

    #[error("invalid CLI rule (index {index}): {source}")]
    InlineRule {
        index: usize,
        #[source]
        source: serde_yaml::Error,
    },

    #[error("pcapng input is not a valid pcapng stream: {0}")]
    InvalidPcapng(String),

    #[error("invalid rules: {0}")]
    InvalidRules(String),
}

/// Recoverable errors during per-packet processing.
/// The caller MUST pass the raw packet through to the output on any of these.
#[derive(Debug, Error)]
pub enum SoftError {
    #[error("malformed RadioTap header: {0}")]
    BadRadioTap(&'static str),

    #[error("truncated 802.11 frame: need {need} bytes, have {have}")]
    Truncated { need: usize, have: usize },

    #[error("unsupported frame type/subtype: 0x{0:02x}")]
    UnsupportedFrame(u8),

    #[error("SSID information element not found")]
    NoSsidIe,
}

pub type FatalResult<T> = std::result::Result<T, FatalError>;
pub type SoftResult<T>  = std::result::Result<T, SoftError>;