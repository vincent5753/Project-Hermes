//! pcap-cleaner — streaming 802.11 pcapng mutator.

mod cli;
mod error;
mod frame;
mod mutator;
mod parser;
mod rules;
mod writer;

use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read, Write};

use anyhow::Context;
use clap::Parser;

use crate::cli::Cli;

fn main() -> anyhow::Result<()> {
    let args = Cli::parse();
    init_logging(args.verbose);

    let rules = args.load_rules().context("failed to load rules")?;
    log::info!("loaded {} rule(s)", rules.len());

    // Input: file or stdin. Wrap in BufReader for efficient block reads.
    let input: Box<dyn Read> = match &args.input {
        Some(path) => Box::new(BufReader::new(
            File::open(path).with_context(|| format!("opening input {:?}", path))?,
        )),
        None => Box::new(BufReader::new(io::stdin().lock())),
    };

    // Output: file or stdout. STRICTLY no Seek — BufWriter over a write-only sink.
    let output: Box<dyn Write> = match &args.output {
        Some(path) => Box::new(BufWriter::new(
            File::create(path).with_context(|| format!("creating output {:?}", path))?,
        )),
        None => Box::new(BufWriter::new(io::stdout().lock())),
    };

    // The streaming pipeline. To be implemented in Step 4 (parser.rs + writer.rs + mutator.rs).
    parser::run_pipeline(input, output, &rules)
        .or_else(handle_broken_pipe)
        .context("pipeline failed")?;

    Ok(())
}

fn init_logging(verbosity: u8) {
    let level = match verbosity {
        0 => "warn",
        1 => "info",
        _ => "debug",
    };
    // env_logger writes to stderr by default — never pollutes stdout.
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or(level))
        .format_timestamp(None)
        .init();
}

/// A `BrokenPipe` from the downstream consumer (e.g. aircrack-ng closing early)
/// is a normal termination condition for a streaming filter, not a fatal error.
fn handle_broken_pipe(e: anyhow::Error) -> anyhow::Result<()> {
    if let Some(io_err) = e.downcast_ref::<io::Error>() {
        if io_err.kind() == io::ErrorKind::BrokenPipe {
            return Ok(());
        }
    }
    Err(e)
}