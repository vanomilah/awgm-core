use std::io::{Read, Write};

use tokio_util::sync::CancellationToken;

use awgm_scout::ScoutExitCode;
use awgm_scout::config::{MAX_STDIN_BYTES, SCOUT_VERSION, parse_config_bytes};
use awgm_scout::crypto::{zeroize_bytes, zeroize_vec};
use awgm_scout::events::ScoutEventWriter;
use awgm_scout::run_scout;
use awgm_scout::selftest::run_selftest;

fn print_scout_help() -> std::io::Result<()> {
    let mut out = std::io::stdout().lock();
    writeln!(
        out,
        "usage: awgm-warpscout [--version|--selftest] < config.json\n\
         Reads the scan configuration as one JSON object from stdin; emits JSON Lines."
    )?;
    out.flush()
}

/// Install OS termination signal handlers synchronously inside the Tokio runtime BEFORE
/// reading stdin, so an immediate SIGINT/SIGTERM/SIGHUP cannot race with task scheduling.
fn spawn_scout_signal_watcher(cancel: CancellationToken) -> tokio::task::JoinHandle<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigint = signal(SignalKind::interrupt()).ok();
        let mut sigterm = signal(SignalKind::terminate()).ok();
        let mut sighup = signal(SignalKind::hangup()).ok();
        tokio::spawn(async move {
            tokio::select! {
                _ = async {
                    if let Some(ref mut s) = sigint {
                        let _ = s.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {}
                _ = async {
                    if let Some(ref mut s) = sigterm {
                        let _ = s.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {}
                _ = async {
                    if let Some(ref mut s) = sighup {
                        let _ = s.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {}
            }
            cancel.cancel();
        })
    }
    #[cfg(not(unix))]
    {
        tokio::spawn(async move {
            let _ = tokio::signal::ctrl_c().await;
            cancel.cancel();
        })
    }
}

struct ZeroizingVec(Vec<u8>);

impl ZeroizingVec {
    fn with_capacity(cap: usize) -> Self {
        Self(Vec::with_capacity(cap))
    }

    /// Append bytes while explicitly zeroizing any previous backing allocation before reallocation.
    fn push_slice(&mut self, data: &[u8]) {
        let needed = self.0.len().saturating_add(data.len());
        if needed > self.0.capacity() {
            let new_cap = self
                .0
                .capacity()
                .saturating_mul(2)
                .max(needed)
                .min(MAX_STDIN_BYTES);
            let mut next = Vec::with_capacity(new_cap);
            next.extend_from_slice(&self.0);
            zeroize_vec(&mut self.0);
            self.0 = next;
        }
        self.0.extend_from_slice(data);
    }
}

impl Drop for ZeroizingVec {
    fn drop(&mut self) {
        zeroize_vec(&mut self.0);
    }
}

enum StdinReadOutcome {
    Data(ZeroizingVec),
    Aborted,
    TooLarge,
    IoError(std::io::Error),
}

async fn read_bounded_stdin(cancel: &CancellationToken) -> StdinReadOutcome {
    let cancel_bg = cancel.clone();
    let handle = tokio::task::spawn_blocking(move || {
        let mut stdin = std::io::stdin().lock();
        let mut buf = ZeroizingVec::with_capacity(8192);
        let mut chunk = vec![0u8; 8192];

        loop {
            if cancel_bg.is_cancelled() {
                zeroize_bytes(&mut chunk);
                return StdinReadOutcome::Aborted;
            }
            match stdin.read(&mut chunk) {
                Ok(0) => {
                    zeroize_bytes(&mut chunk);
                    return StdinReadOutcome::Data(buf);
                }
                Ok(n) => {
                    if buf.0.len().saturating_add(n) > MAX_STDIN_BYTES {
                        zeroize_bytes(&mut chunk);
                        return StdinReadOutcome::TooLarge;
                    }
                    buf.push_slice(&chunk[..n]);
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {
                    if cancel_bg.is_cancelled() {
                        zeroize_bytes(&mut chunk);
                        return StdinReadOutcome::Aborted;
                    }
                }
                Err(e) => {
                    zeroize_bytes(&mut chunk);
                    return StdinReadOutcome::IoError(e);
                }
            }
        }
    });

    tokio::select! {
        biased;
        _ = cancel.cancelled() => StdinReadOutcome::Aborted,
        res = handle => match res {
            Ok(outcome) => outcome,
            Err(_) => StdinReadOutcome::Aborted,
        },
    }
}

/// Entry point for both `awgm-core scout [...]` and direct `awgm-warpscout` symlink invocation.
pub fn cmd_scout_sync(args: &[String]) -> ScoutExitCode {
    if let Some(arg) = args.first() {
        let recognized = matches!(
            arg.as_str(),
            "--version" | "-v" | "--selftest" | "--help" | "-h"
        );
        if !recognized {
            let mut err = std::io::stderr().lock();
            let _ = writeln!(
                err,
                "unknown argument: {arg} (configuration is read from stdin only)"
            );
            return ScoutExitCode::ConfigErr;
        }
        if let Some(extra) = args.get(1) {
            let mut err = std::io::stderr().lock();
            let _ = writeln!(
                err,
                "unexpected extra argument: {extra} (configuration is read from stdin only)"
            );
            return ScoutExitCode::ConfigErr;
        }
        match arg.as_str() {
            "--version" | "-v" => {
                let mut out = std::io::stdout().lock();
                if writeln!(out, "awgm-warpscout {SCOUT_VERSION}").is_err() || out.flush().is_err()
                {
                    return ScoutExitCode::StdoutErr;
                }
                return ScoutExitCode::Ok;
            }
            "--selftest" => {
                let mut err = std::io::stderr().lock();
                let fails = run_selftest(&mut err, true);
                let _ = err.flush();
                return if fails == 0 {
                    ScoutExitCode::Ok
                } else {
                    ScoutExitCode::ConfigErr
                };
            }
            "--help" | "-h" => {
                if print_scout_help().is_err() {
                    return ScoutExitCode::StdoutErr;
                }
                return ScoutExitCode::Ok;
            }
            _ => unreachable!(),
        }
    }

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            let writer = ScoutEventWriter::stdout();
            if writer
                .emit_error(&format!("runtime init failed: {e}"))
                .is_err()
            {
                return ScoutExitCode::StdoutErr;
            }
            return ScoutExitCode::RuntimeErr;
        }
    };

    let code = rt.block_on(async move {
        let writer = ScoutEventWriter::stdout();
        let cancel = CancellationToken::new();
        let sig_cancel = cancel.child_token();
        let sig_task = spawn_scout_signal_watcher(cancel.clone());

        let raw = match read_bounded_stdin(&sig_cancel).await {
            StdinReadOutcome::Data(b) => b,
            StdinReadOutcome::Aborted => {
                sig_task.abort();
                return ScoutExitCode::Ok;
            }
            StdinReadOutcome::TooLarge => {
                sig_task.abort();
                if writer
                    .emit_error("failed to read config from stdin (exceeds 8 MiB limit)")
                    .is_err()
                {
                    return ScoutExitCode::StdoutErr;
                }
                return ScoutExitCode::ConfigErr;
            }
            StdinReadOutcome::IoError(e) => {
                sig_task.abort();
                if writer
                    .emit_error(&format!("failed to read config from stdin: {e}"))
                    .is_err()
                {
                    return ScoutExitCode::StdoutErr;
                }
                return ScoutExitCode::ConfigErr;
            }
        };

        if cancel.is_cancelled() {
            drop(raw);
            sig_task.abort();
            return ScoutExitCode::Ok;
        }

        let cfg = match parse_config_bytes(&raw.0) {
            Ok(c) => {
                drop(raw);
                c
            }
            Err(e) => {
                drop(raw);
                sig_task.abort();
                if writer.emit_error(&e.to_string()).is_err() {
                    return ScoutExitCode::StdoutErr;
                }
                return ScoutExitCode::ConfigErr;
            }
        };

        let code = run_scout(&cfg, &writer, cancel).await;
        sig_task.abort();
        code
    });

    // Do not block process exit on a detached blocking stdin thread if aborted.
    rt.shutdown_background();
    code
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scout_cli_flags_return_expected_exit_codes() {
        let s = |v: &[&str]| v.iter().map(|x| (*x).to_string()).collect::<Vec<_>>();
        assert_eq!(cmd_scout_sync(&s(&["--version"])), ScoutExitCode::Ok);
        assert_eq!(cmd_scout_sync(&s(&["-v"])), ScoutExitCode::Ok);
        assert_eq!(cmd_scout_sync(&s(&["--selftest"])), ScoutExitCode::Ok);
        assert_eq!(cmd_scout_sync(&s(&["--help"])), ScoutExitCode::Ok);
        assert_eq!(cmd_scout_sync(&s(&["-h"])), ScoutExitCode::Ok);
        assert_eq!(cmd_scout_sync(&s(&["--unknown"])), ScoutExitCode::ConfigErr);
        assert_eq!(
            cmd_scout_sync(&s(&["--version", "--extra"])),
            ScoutExitCode::ConfigErr
        );
        assert_eq!(
            cmd_scout_sync(&s(&["--selftest", "extra"])),
            ScoutExitCode::ConfigErr
        );
        assert_eq!(
            cmd_scout_sync(&s(&["--help", "extra"])),
            ScoutExitCode::ConfigErr
        );
    }

    #[test]
    fn zeroizing_vec_grows_past_initial_capacity_preserving_bytes() {
        let mut zv = ZeroizingVec::with_capacity(16);
        let chunk_a = [0xAAu8; 24];
        let chunk_b = [0x55u8; 40];
        zv.push_slice(&chunk_a);
        zv.push_slice(&chunk_b);
        assert_eq!(zv.0.len(), 64);
        assert!(zv.0[..24].iter().all(|&b| b == 0xAA));
        assert!(zv.0[24..].iter().all(|&b| b == 0x55));
    }
}
