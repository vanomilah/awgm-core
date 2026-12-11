use serde::Serialize;

/// JSON-line events emitted by `awgm-core` in `firc` / `tun-mux` mode.
/// Wire-compatible with `fircd`'s parser (`firc/src/backend-c/src/tunnels/tunproto.c`).
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum FircEvent {
    Ready {
        dev: String,
        #[serde(rename = "tcpPort")]
        tcp_port: u16,
    },
    Active {
        nodes: Vec<String>,
        index: Vec<i32>,
        v6: Vec<bool>,
    },
    NodeDown {
        node: String,
        index: i32,
        why: String,
    },
    NodeUp {
        node: String,
        index: i32,
    },
    Nodes {
        count: usize,
    },
    Map {
        count: usize,
    },
    Close {
        count: usize,
    },
    Miss {
        fake: String,
    },
    Bytes {
        rx: u32,
        tx: u32,
    },
    Inbound {
        port: u16,
        state: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        why: Option<String>,
    },
    Ibytes {
        port: u16,
        rx: u32,
        tx: u32,
    },
    Inbounds {
        count: usize,
    },
    DesyncStats {
        ok: bool,
        seq: u64,
    },
    PinsFull,
    NoNode {
        retry: u32,
    },
}

impl FircEvent {
    pub fn to_json_line(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| r#"{"type":"error"}"#.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn firc_event_json_matches_tunproto() {
        let ready = FircEvent::Ready {
            dev: "tunvless0".to_string(),
            tcp_port: 12345,
        }
        .to_json_line();
        assert_eq!(
            ready,
            r#"{"type":"ready","dev":"tunvless0","tcpPort":12345}"#
        );

        let active = FircEvent::Active {
            nodes: vec!["n1".to_string()],
            index: vec![0],
            v6: vec![false],
        }
        .to_json_line();
        assert_eq!(
            active,
            r#"{"type":"active","nodes":["n1"],"index":[0],"v6":[false]}"#
        );

        let bytes = FircEvent::Bytes { rx: 2048, tx: 1024 }.to_json_line();
        assert_eq!(bytes, r#"{"type":"bytes","rx":2048,"tx":1024}"#);

        let down = FircEvent::NodeDown {
            node: "n1".to_string(),
            index: 0,
            why: "timeout".to_string(),
        }
        .to_json_line();
        assert_eq!(
            down,
            r#"{"type":"node_down","node":"n1","index":0,"why":"timeout"}"#
        );

        let miss = FircEvent::Miss {
            fake: "198.18.0.5".to_string(),
        }
        .to_json_line();
        assert_eq!(miss, r#"{"type":"miss","fake":"198.18.0.5"}"#);

        let no_node = FircEvent::NoNode { retry: 5 }.to_json_line();
        assert_eq!(no_node, r#"{"type":"no_node","retry":5}"#);

        assert_eq!(
            FircEvent::PinsFull.to_json_line(),
            r#"{"type":"pins_full"}"#
        );

        assert_eq!(
            FircEvent::DesyncStats { ok: true, seq: 42 }.to_json_line(),
            r#"{"type":"desync_stats","ok":true,"seq":42}"#
        );
    }
}
