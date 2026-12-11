use std::io::Write;
use std::sync::Mutex;

use awgm_proto::FircEvent;

/// Emits newline-delimited JSON events to stdout in the exact format parsed by `fircd` (`tunproto.c`).
pub struct FircEmitter {
    enabled: bool,
    lock: Mutex<()>,
}

impl FircEmitter {
    pub fn new(enabled: bool) -> Self {
        Self {
            enabled,
            lock: Mutex::new(()),
        }
    }

    pub fn emit(&self, ev: &FircEvent) {
        if !self.enabled {
            return;
        }
        let line = ev.to_json_line();
        let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = std::io::stdout().lock();
        let _ = writeln!(out, "{line}");
        let _ = out.flush();
    }
}
