use std::{path::Path, thread, time::Duration};

use rxvpn_core::{
    geodata, killswitch, net,
    node::Node,
    runner, singbox, tr, trs,
    xray::{self, RunOpts, Settings, Upstream},
};
use serde::{Deserialize, Serialize};

/// Only values used by the shared configuration generator cross this boundary.
/// Executables, directories, commands, listeners and top-level Xray sections
/// are chosen by the worker.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TunProfile {
    pub settings: Settings,
    pub rules_only: bool,
    pub nodes: Vec<Node>,
    pub site_nodes: Vec<Node>,
    pub prefer: usize,
    pub metrics_port: u16,
    pub probe_port: u16,
    pub direct: (u16, String),
    pub tor: Option<(u16, u16)>,
}

impl TunProfile {
    fn config(&self) -> Result<serde_json::Value, String> {
        let invalid = || trs!("Недопустимый профиль TUN.").to_string();
        let s = &self.settings;
        if self.tor.is_some() || !s.tun || s.zapret || self.nodes.is_empty() || self.prefer >= self.nodes.len() {
            return Err(invalid());
        }
        xray::validate_settings(s)?;
        if self.rules_only {
            if !s.kill_switch || s.route != xray::RouteMode::Global || !xray::has_vpn_rules(s) {
                return Err(invalid());
            }
            xray::validate_rules_only_dns(s)?;
        }
        let mut ports = vec![
            s.socks_port,
            s.http_port,
            self.metrics_port,
            self.probe_port,
            self.direct.0,
        ];
        ports.sort_unstable();
        if ports[0] < 1024
            || ports.windows(2).any(|p| p[0] == p[1])
            || self.direct.1.len() != 32
            || !self.direct.1.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(invalid());
        }
        let upstream = if self.nodes.len() == 1 {
            Upstream::Single(&self.nodes[0])
        } else {
            Upstream::Auto {
                nodes: &self.nodes,
                prefer: self.prefer,
            }
        };
        let sites = xray::site_routes(s, &self.site_nodes);
        let opts = RunOpts {
            rules_only: self.rules_only,
            metrics_port: Some(self.metrics_port),
            probe_port: Some(self.probe_port),
            sites: &sites,
            tor: None,
            direct: Some((self.direct.0, &self.direct.1)),
        };
        let config = xray::build_run_config(&upstream, s, &opts);
        // JSON subscription values are cleaned again by build_run_config. Only
        // protocols we ship and test may be instantiated by the elevated core.
        const PROTOCOLS: &[&str] = &[
            "vless",
            "vmess",
            "trojan",
            "shadowsocks",
            "hysteria",
            "hysteria2",
            "wireguard",
            "socks",
            "http",
            "freedom",
            "blackhole",
            "dns",
        ];
        let outs = config["outbounds"].as_array().ok_or_else(invalid)?;
        if outs.iter().any(|o| {
            o["protocol"]
                .as_str()
                .is_none_or(|p| !PROTOCOLS.contains(&p))
        }) {
            return Err(invalid());
        }
        Ok(config)
    }
}

#[derive(Default)]
pub(crate) struct TunState {
    running: Option<(u64, runner::XrayProcess)>,
    kill: Option<killswitch::KillSwitch>,
}

impl TunState {
    pub(crate) fn prepare(
        &mut self,
        root: &Path,
        kill_switch: bool,
        lists: bool,
        sidecar: bool,
    ) -> Result<(), String> {
        let core = root.join("tun-core");
        if kill_switch && self.kill.is_none() {
            // Protect applications throughout the first download. Only the
            // protected worker needs network access to prepare its engines.
            let worker = std::env::current_exe().map_err(|e| e.to_string())?;
            self.kill = Some(killswitch::KillSwitch::enable(&[worker.as_path()])
                .map_err(|e| tr!("Kill switch не включился, запуск TUN отменён: {e}"))?);
        }
        tauri::async_runtime::block_on(prepare(&core, lists, sidecar))?;
        if let Some(current) = self.kill.as_mut().filter(|_| kill_switch) {
            let xray = runner::xray_path(&core);
            let sing_box = singbox::exe_path(&core);
            let worker = std::env::current_exe().map_err(|e| e.to_string())?;
            let allow = if sing_box.is_file() {
                vec![xray.as_path(), worker.as_path(), sing_box.as_path()]
            } else {
                vec![xray.as_path(), worker.as_path()]
            };
            current.replace_apps(&allow).map_err(|e| tr!("Kill switch не включился, запуск TUN отменён: {e}"))?;
        }
        Ok(())
    }

    pub(crate) fn start(
        &mut self,
        root: &Path,
        id: u64,
        profile: TunProfile,
        reinject: Option<&killswitch::Reinject>,
    ) -> Result<(), String> {
        let config = profile.config()?;
        let bytes = serde_json::to_vec(&config).map_err(|e| e.to_string())?;
        let sidecar = bytes
            .windows(singbox::MARK.len())
            .any(|w| w == singbox::MARK.as_bytes());
        let core = root.join("tun-core");
        self.prepare(
            root,
            profile.settings.kill_switch,
            profile.settings.route == xray::RouteMode::Blocked,
            sidecar,
        )?;
        self.running.take();
        let mut process = runner::XrayProcess::start(&core, &bytes, |_| {}, || {})?;
        for _ in 0..80 {
            if !process.is_running() {
                break;
            }
            if let Some(luid) = killswitch::interface_luid(xray::TUN_NAME) {
                if profile.settings.kill_switch {
                    if let Some(kill) = self.kill.as_mut() {
                        kill.allow_interface(luid)?;
                        kill.allow_reinject(reinject)?;
                    }
                } else {
                    self.kill.take();
                }
                self.running = Some((id, process));
                return Ok(());
            }
            thread::sleep(Duration::from_millis(250));
        }
        Err(trs!("Адаптер TUN не появился.").into())
    }

    pub(crate) fn reinject(
        &mut self,
        reinject: Option<&killswitch::Reinject>,
    ) -> Result<(), String> {
        if let Some(kill) = self.kill.as_mut() {
            kill.allow_reinject(reinject)?;
        }
        Ok(())
    }

    pub(crate) fn status(&mut self, id: u64) -> u64 {
        let Some((current, process)) = self.running.as_mut() else {
            return 0;
        };
        if *current != id {
            return 0;
        }
        if !process.is_running() {
            self.running.take();
            return 0;
        }
        id
    }

    pub(crate) fn protected(&self) -> bool {
        self.kill.is_some()
    }

    pub(crate) fn stop_on_pipe_loss(&mut self) {
        self.running.take();
        let _ = self.reinject(None);
        if let Some(kill) = self.kill.take() {
            kill.keep_filters();
        }
    }

    pub(crate) fn stop(&mut self, id: u64) {
        if self
            .running
            .as_ref()
            .is_some_and(|(current, _)| *current == id)
        {
            self.running.take();
        }
    }

    pub(crate) fn release(&mut self) -> Result<(), String> {
        if self.running.is_some() {
            return Err(trs!("Останови TUN перед снятием kill switch.").into());
        }
        self.kill.take();
        if killswitch::leftover() {
            killswitch::clear()?;
        }
        Ok(())
    }
}

async fn prepare(core: &Path, lists: bool, sidecar: bool) -> Result<(), String> {
    if !runner::xray_path(core).is_file() || !core.join("wintun.dll").is_file() {
        #[cfg(target_arch = "x86_64")]
        net::install_bundled_tun(core)?;
        #[cfg(not(target_arch = "x86_64"))]
        net::install_core_zip(&net::fetch_core_zip(None).await?, core)?;
    }
    if sidecar && !singbox::installed(core) {
        singbox::install_zip(&singbox::fetch_zip(None).await?, core)?;
    }
    if lists && !geodata::present(core) {
        geodata::update(core, None).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rxvpn_core::{
        link::parse_link,
        xray::{Action, Rule},
    };
    use serde_json::json;

    fn profile() -> TunProfile {
        TunProfile {
            settings: Settings {
                tun: true,
                kill_switch: true,
                route: xray::RouteMode::Global,
                rules: vec![Rule {
                    action: Action::Proxy,
                    sites: vec!["geosite:openai".into(), "geosite:anthropic".into()],
                    ..Default::default()
                }],
                ..Default::default()
            },
            rules_only: true,
            nodes: vec![
                parse_link("vless://11111111-1111-4111-8111-111111111111@192.0.2.1:443#One")
                    .unwrap(),
                parse_link("vless://22222222-2222-4222-8222-222222222222@192.0.2.2:443#Two")
                    .unwrap(),
            ],
            site_nodes: vec![],
            prefer: 1,
            metrics_port: 16011,
            probe_port: 16012,
            direct: (16013, "0123456789abcdef0123456789abcdef".into()),
            tor: None,
        }
    }

    #[test]
    fn disabled_tor_rejects_transport_and_preserves_block() {
        let mut p = profile();
        p.rules_only = false;
        p.settings.tor_mode = xray::TorMode::Sites;
        p.settings.tor_sites = vec!["example.org".into()];
        let c = p.config().unwrap();
        assert!(c["outbounds"].as_array().unwrap().iter().any(|o| o["tag"] == "tor" && o["protocol"] == "blackhole"));
        p.tor = Some((16601, 16602));
        assert!(p.config().is_err());
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn fresh_tun_prepares_offline_with_routing_lists() {
        let root = std::env::temp_dir().join(rxvpn_core::vps::plan::uuid_v4());
        tauri::async_runtime::block_on(prepare(&root, true, false)).unwrap();
        for &(name, digest) in rxvpn_core::protect::KNOWN {
            if name != rxvpn_core::protect::LOADER {
                assert_eq!(net::sha256_hex(&std::fs::read(root.join(name)).unwrap()), digest);
            }
        }
        let config = profile().config().unwrap();
        runner::test_config(&root, &serde_json::to_vec(&config).unwrap()).unwrap();
        runner::release_core();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    #[ignore = "opens the packaged helper and creates a real Windows TUN adapter"]
    fn packaged_tun_opens_adapter() {
        use crate::zapret_worker::{connect_to, tun_prepare, RemoteRun};
        let exe = std::path::PathBuf::from(std::env::var_os("RXVPN_ARCH_V2_QA_EXE").unwrap());
        let client = connect_to(&exe, false).unwrap();
        tun_prepare(&client, false, true, false).unwrap();
        let mut profile = profile();
        profile.rules_only = false;
        profile.settings.kill_switch = false;
        let mut run = RemoteRun::start_tun(client, profile, || {}).unwrap();
        assert!(run.is_running());
        run.stop();
    }

    #[test]
    fn tun_profile_disallows_unknown_protocol_and_port_aliases() {
        let mut profile = profile();
        assert!(profile.config().is_ok());
        profile.nodes[0].raw =
            Some(json!({"outbounds": [{"tag": "proxy", "protocol": "unexpected"}]}));
        assert!(profile.config().is_err());
        profile.nodes[0].raw = None;
        profile.metrics_port = profile.probe_port;
        assert!(profile.config().is_err());
    }

    #[test]
    #[ignore = "requires an existing official Windows Xray directory"]
    fn official_xray_accepts_tun_auto_rules_without_connecting() {
        let root = std::path::PathBuf::from(std::env::var_os("RXVPN_QA_XRAY_DIR").unwrap());
        let config = profile().config().unwrap();
        runner::test_config(&root, &serde_json::to_vec(&config).unwrap()).unwrap();
    }

    #[test]
    #[ignore = "requires an existing official Windows Xray directory"]
    fn xray_sends_selective_rule_to_auto_server_on_loopback() {
        use std::io::{BufRead, BufReader, Read, Write};
        use std::net::{TcpListener, TcpStream};

        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = upstream.local_addr().unwrap().port();
        thread::spawn(move || {
            for conn in upstream.incoming().take(8).flatten() {
                let _ = conn.set_read_timeout(Some(Duration::from_secs(3)));
                let mut stream = BufReader::new(conn);
                let result = (|| -> std::io::Result<()> {
                    let mut data = [0; 256];
                    stream.read_exact(&mut data[..2])?;
                    let methods = data[1] as usize;
                    stream.read_exact(&mut data[..methods])?;
                    stream.get_mut().write_all(&[5, 0])?;
                    stream.read_exact(&mut data[..4])?;
                    let size = match data[3] {
                        1 => 4,
                        4 => 16,
                        3 => {
                            stream.read_exact(&mut data[..1])?;
                            data[0] as usize
                        }
                        _ => return Ok(()),
                    };
                    stream.read_exact(&mut data[..size])?;
                    stream.read_exact(&mut data[..2])?;
                    stream
                        .get_mut()
                        .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])?;
                    let mut line = String::new();
                    while stream.read_line(&mut line)? != 0 && !line.ends_with("\r\n\r\n") {}
                    stream.get_mut().write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nauto-two")
                })();
                let _ = result;
            }
        });

        let mut profile = profile();
        let ports = super::super::free_ports(5).unwrap();
        profile.settings.socks_port = ports[0];
        profile.settings.http_port = ports[1];
        profile.metrics_port = ports[2];
        profile.probe_port = ports[3];
        profile.direct.0 = ports[4];
        profile.settings.rules[0].sites = vec!["domain:qa.invalid".into()];
        profile.nodes[1].raw = Some(json!({"outbounds": [{
            "tag": "proxy", "protocol": "socks",
            "settings": { "servers": [{ "address": "127.0.0.1", "port": port }] },
        }]}));
        let mut config = profile.config().unwrap();
        // Exercise the production routing table from a local HTTP inbound
        // without creating a TUN interface or modifying Windows routes.
        config["inbounds"]
            .as_array_mut()
            .unwrap()
            .retain(|i| i["tag"] != "tun");
        config.as_object_mut().unwrap().remove("observatory");
        let root = std::path::PathBuf::from(std::env::var_os("RXVPN_QA_XRAY_DIR").unwrap());
        let _core =
            runner::XrayProcess::start(&root, &serde_json::to_vec(&config).unwrap(), |_| {}, || {})
                .unwrap();
        let mut conn = TcpStream::connect(("127.0.0.1", profile.settings.http_port)).unwrap();
        conn.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
        conn.write_all(
            b"GET http://qa.invalid/ HTTP/1.1\r\nHost: qa.invalid\r\nConnection: close\r\n\r\n",
        )
        .unwrap();
        let mut response = String::new();
        conn.read_to_string(&mut response).unwrap();
        assert!(response.ends_with("auto-two"), "{response}");
    }
}
