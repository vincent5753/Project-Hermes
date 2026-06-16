//! CLI surface (clap v4) + inline-rule weight assignment.
//!
//! Inline `--rule` flags are parsed as one-line YAML objects (a single `Rule`).
//! They are appended AFTER YAML-file rules and given auto-incremented `weight`
//! values starting at `max(file_weight) + 1`, so they are always lower priority
//! than file rules, in the order specified on the command line.

use std::path::PathBuf;

use clap::Parser;

use crate::error::{FatalError, FatalResult};
use crate::rules::{CompiledRules, Rule, RuleFile};

#[derive(Debug, Parser)]
#[command(name = "pcap-cleaner",
    about = "Streaming 802.11 pcapng cleaner/mutator with a YAML rule DSL",
    version)]
pub struct Cli {
    /// Input pcapng file (reads from stdin if omitted)
    #[arg(short = 'i', long = "input", value_name = "FILE")]
    pub input: Option<PathBuf>,

    /// Output pcapng file (writes to stdout if omitted)
    #[arg(short = 'o', long = "output", value_name = "FILE")]
    pub output: Option<PathBuf>,

    /// YAML ruleset file
    #[arg(short = 'r', long = "rules", value_name = "FILE")]
    pub rules: Option<PathBuf>,

    /// Inline rule as a one-line YAML object. May be specified multiple times.
    ///
    /// Example:
    ///   --rule '{weight: 10, match: {bssid: "aa:bb:cc:dd:ee:ff"}, actions: [{type: drop}]}'
    #[arg(long = "rule", value_name = "INLINE_YAML")]
    pub inline_rules: Vec<String>,

    /// Increase log verbosity (-v, -vv). Logs go to stderr; stdout stays clean for pipes.
    #[arg(short = 'v', long = "verbose", action = clap::ArgAction::Count)]
    pub verbose: u8,
}

impl Cli {
    /// Load YAML file (if any) + inline rules, assign auto-incremented weights to
    /// inline rules, and produce a single sorted `CompiledRules`.
    pub fn load_rules(&self) -> FatalResult<CompiledRules> {
        let mut all: Vec<Rule> = Vec::new();

        // 1) File rules (explicit weights, validated by serde)
        if let Some(path) = &self.rules {
            let bytes = std::fs::read(path).map_err(FatalError::RulesIo)?;
            let file: RuleFile = serde_yaml::from_slice(&bytes)?;
            all.extend(file.rules);
        }

        // 2) Inline rules: weight auto-assigned, starting one above the max file weight.
        let mut next_weight = all.iter().map(|r| r.weight).max().unwrap_or(0).saturating_add(1);

        for (idx, raw) in self.inline_rules.iter().enumerate() {
            let mut r: Rule = serde_yaml::from_str(raw)
                .map_err(|source| FatalError::InlineRule { index: idx, source })?;
            // CLI-supplied weight is ignored / overridden to enforce the documented contract:
            // "later CLI arguments have a higher numerical weight and thus lower priority".
            r.weight = next_weight;
            next_weight = next_weight.saturating_add(1);
            all.push(r);
        }

        Ok(CompiledRules::from_unsorted(all)?)
    }
}