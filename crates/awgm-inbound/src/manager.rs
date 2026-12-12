use std::sync::Arc;

use anyhow::{Result, bail};
use tokio::task::JoinHandle;

use awgm_proto::config::InboundConfig;

use crate::http_proxy::run_http_or_mixed_inbound;
use crate::redirect::{bind_redirect_listener, serve_redirect_listener};
use crate::relay::{InboundRuntime, parse_listen_addr};
use crate::socks::run_socks_inbound;
use crate::tproxy::{bind_tproxy_inbound, serve_bound_tproxy};
use crate::tun::run_tun_inbound;

fn validate_tcp_listen_cfg(ib: &mut InboundConfig, kind: &str) -> Result<()> {
    ib.listen = ib
        .listen
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let host = ib.listen.as_deref().unwrap_or("127.0.0.1");
    let port = ib
        .listen_port
        .ok_or_else(|| anyhow::anyhow!("{kind} inbound '{}' missing listen_port", ib.tag))?;
    let _ = parse_listen_addr(host, port)?;
    Ok(())
}

pub fn start_inbounds(
    inbounds: &[InboundConfig],
    rt: Arc<InboundRuntime>,
) -> Result<Vec<JoinHandle<()>>> {
    enum PreparedInbound {
        Socks(InboundConfig),
        Http(InboundConfig, bool),
        Redirect(InboundConfig, std::net::SocketAddr, tokio::net::TcpListener),
        Tproxy(InboundConfig, crate::tproxy::BoundTproxy),
        Tun(InboundConfig),
    }

    // Validate all inbound configs and synchronously bind transparent listeners before spawning
    // so misconfigurations, unsupported types, or bind/EPERM errors propagate immediately.
    let mut prepared = Vec::with_capacity(inbounds.len());
    for ib in inbounds {
        let kind = ib.inbound_type.trim().to_ascii_lowercase();
        let mut cfg = ib.clone();
        match kind.as_str() {
            "socks" | "socks5" => {
                validate_tcp_listen_cfg(&mut cfg, &kind)?;
                prepared.push(PreparedInbound::Socks(cfg));
            }
            "http" => {
                validate_tcp_listen_cfg(&mut cfg, "http")?;
                prepared.push(PreparedInbound::Http(cfg, false));
            }
            "mixed" => {
                validate_tcp_listen_cfg(&mut cfg, "mixed")?;
                prepared.push(PreparedInbound::Http(cfg, true));
            }
            "redirect" => {
                let (bind_addr, listener) = bind_redirect_listener(&cfg)?;
                prepared.push(PreparedInbound::Redirect(cfg, bind_addr, listener));
            }
            "tproxy" => {
                let bound = bind_tproxy_inbound(&cfg, &rt)?;
                prepared.push(PreparedInbound::Tproxy(cfg, bound));
            }
            "tun" => {
                prepared.push(PreparedInbound::Tun(cfg));
            }
            other => bail!("unsupported inbound type '{other}' for tag '{}'", cfg.tag),
        }
    }

    let mut handles = Vec::with_capacity(prepared.len());
    for item in prepared {
        let rt_c = Arc::clone(&rt);
        let h = match item {
            PreparedInbound::Socks(cfg) => {
                let tag = cfg.tag.clone();
                let kind = cfg.inbound_type.clone();
                tokio::spawn(async move {
                    if let Err(e) = run_socks_inbound(cfg, rt_c).await {
                        log::error!("inbound '{}' ({}) stopped with error: {e:#}", tag, kind);
                    }
                })
            }
            PreparedInbound::Http(cfg, allow_socks) => {
                let tag = cfg.tag.clone();
                let kind = cfg.inbound_type.clone();
                tokio::spawn(async move {
                    if let Err(e) = run_http_or_mixed_inbound(cfg, rt_c, allow_socks).await {
                        log::error!("inbound '{}' ({}) stopped with error: {e:#}", tag, kind);
                    }
                })
            }
            PreparedInbound::Redirect(cfg, bind_addr, listener) => {
                let tag = cfg.tag.clone();
                let kind = cfg.inbound_type.clone();
                tokio::spawn(async move {
                    if let Err(e) = serve_redirect_listener(bind_addr, listener, cfg, rt_c).await {
                        log::error!("inbound '{}' ({}) stopped with error: {e:#}", tag, kind);
                    }
                })
            }
            PreparedInbound::Tproxy(cfg, bound) => {
                let tag = cfg.tag.clone();
                let kind = cfg.inbound_type.clone();
                tokio::spawn(async move {
                    if let Err(e) = serve_bound_tproxy(bound, cfg, rt_c).await {
                        log::error!("inbound '{}' ({}) stopped with error: {e:#}", tag, kind);
                    }
                })
            }
            PreparedInbound::Tun(cfg) => {
                let tag = cfg.tag.clone();
                let kind = cfg.inbound_type.clone();
                tokio::spawn(async move {
                    if let Err(e) = run_tun_inbound(cfg, rt_c).await {
                        log::error!("inbound '{}' ({}) stopped with error: {e:#}", tag, kind);
                    }
                })
            }
        };
        handles.push(h);
    }
    Ok(handles)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_runtime() -> Arc<InboundRuntime> {
        let cfg = awgm_proto::Config::from_json_str(
            r#"{ "outbounds": [{ "type": "direct", "tag": "direct" }] }"#,
        )
        .unwrap();
        let outbounds = awgm_outbound::OutboundRegistry::from_config(&cfg).unwrap();
        let router = Arc::new(awgm_router::Router::from_config(&cfg, None).unwrap());
        Arc::new(InboundRuntime {
            router,
            outbounds,
            dns: None,
            stats: awgm_proto::StatsRegistry::new(),
        })
    }

    #[tokio::test]
    async fn start_inbounds_rejects_unknown_type_and_empty_listen_case_insensitively() {
        let rt = test_runtime();

        // Unknown inbound type must fail synchronously instead of silently inside a spawned task.
        let bad_type = InboundConfig {
            inbound_type: "bogus".to_string(),
            tag: "bad".to_string(),
            listen: Some("127.0.0.1".to_string()),
            listen_port: Some(0),
            ..Default::default()
        };
        assert!(start_inbounds(&[bad_type], Arc::clone(&rt)).is_err());

        // Uppercase "REDIRECT" with empty listen must normalize and bind cleanly on 0.0.0.0:0.
        let ok_redirect = InboundConfig {
            inbound_type: "  REDIRECT ".to_string(),
            tag: "redir-ok".to_string(),
            listen: Some("   ".to_string()),
            listen_port: Some(0),
            ..Default::default()
        };
        // Empty/whitespace `listen` on socks/http/mixed must normalize to None ("127.0.0.1")
        // so spawned tasks bind cleanly instead of failing with `invalid listen IP ''`.
        let ok_socks = InboundConfig {
            inbound_type: "SOCKS5".to_string(),
            tag: "socks-ok".to_string(),
            listen: Some("   ".to_string()),
            listen_port: Some(0),
            ..Default::default()
        };
        let ok_http = InboundConfig {
            inbound_type: "HTTP".to_string(),
            tag: "http-ok".to_string(),
            listen: Some(String::new()),
            listen_port: Some(0),
            ..Default::default()
        };
        let handles = start_inbounds(&[ok_redirect, ok_socks, ok_http], Arc::clone(&rt)).unwrap();
        assert_eq!(handles.len(), 3);
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        for h in &handles {
            assert!(
                !h.is_finished(),
                "normalized inbound task must stay running after startup"
            );
        }
        for h in handles {
            h.abort();
        }
    }
}
