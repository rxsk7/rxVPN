use super::*;
use std::net::IpAddr;

#[tauri::command]
pub(super) fn set_screen_privacy(app: AppHandle, st: State<'_, AppState>, enabled: bool) {
    st.screen_privacy.store(enabled, Ordering::SeqCst);
    changed(&app);
}

#[tauri::command]
pub(super) fn set_sub_hours(
    app: AppHandle,
    st: State<'_, AppState>,
    id: String,
    hours: Option<u32>,
) -> Res<()> {
    if st.state_locked.load(Ordering::SeqCst) {
        return Err(trs!("Настройки заблокированы").into());
    }
    {
        let mut s = st.store.lock().unwrap();
        if !s.subscriptions.iter().any(|sub| sub.id == id) || hours.is_some_and(|h| h > 168) {
            return Err(trs!("Проверь подписку и интервал обновления").into());
        }
        let old = s.sub_intervals.remove(&id);
        if let Some(h) = hours {
            s.sub_intervals.insert(id.clone(), h);
        }
        if s.save(&st.paths.store).is_err() {
            s.sub_intervals.remove(&id);
            if let Some(h) = old {
                s.sub_intervals.insert(id, h);
            }
            return Err(trs!("Не удалось сохранить интервал").into());
        }
    }
    changed(&app);
    Ok(())
}

#[derive(Serialize)]
pub(super) struct Report {
    generation: u64,
    tun: bool,
    kill: bool,
    ipv4: Option<IpAddr>,
    ipv6: Option<IpAddr>,
    routed: Option<IpAddr>,
    https: bool,
    dns: Option<(checks::DnsLeak, String)>,
}

fn https_client(proxy: &str) -> Option<reqwest::Client> {
    reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(proxy).ok()?)
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(8))
        .build()
        .ok()
}

fn parse_address(bytes: &[u8], v6: bool) -> Option<IpAddr> {
    let ip = std::str::from_utf8(bytes)
        .ok()?
        .trim()
        .parse::<IpAddr>()
        .ok()?;
    (ip.is_ipv6() == v6 && !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast())
        .then_some(ip)
}

async fn address(client: &reqwest::Client, v6: bool) -> Option<IpAddr> {
    let url = if v6 {
        "https://api6.ipify.org/"
    } else {
        "https://api.ipify.org/"
    };
    let response = client.get(url).send().await.ok()?;
    if !response.status().is_success() {
        return None;
    }
    parse_address(&net::read_capped(response, 128).await.ok()?, v6)
}

#[tauri::command]
pub(super) async fn connection_report(st: State<'_, AppState>) -> Res<Report> {
    if st.diag_busy.swap(true, Ordering::SeqCst) {
        return Err(trs!("Проверка уже идёт").into());
    }
    let _busy = Busy(&st.diag_busy);
    let generation = st.gen.load(Ordering::SeqCst);
    let port = probe_proxy(&st).ok_or_else(|| trs!("Сначала подключись к VPN").to_string())?;
    let tun = st.tun_active.load(Ordering::SeqCst);
    let proxy = format!("socks5h://127.0.0.1:{port}");
    let normal = format!(
        "http://127.0.0.1:{}",
        st.store.lock().unwrap().settings.http_port
    );
    let trigger = if tun {
        checks::Trigger::System
    } else {
        checks::Trigger::Proxy(normal.clone())
    };
    let client =
        https_client(&proxy).ok_or_else(|| trs!("Сначала подключись к VPN").to_string())?;
    let route = async { address(&https_client(&normal)?, false).await };
    let reach = async {
        client
            .get("https://www.cloudflare.com/cdn-cgi/trace")
            .send()
            .await
            .is_ok_and(|r| r.status().is_success())
    };
    let services = checks::leak_services();
    let dns = tokio::time::timeout(
        Duration::from_secs(32),
        checks::dns_leak_any(&services, Some(&proxy), trigger),
    );
    // Stop issuing new DNS probes as soon as the active tunnel changes.
    let checks = async {
        tokio::join!(
            address(&client, false),
            address(&client, true),
            route,
            reach,
            dns
        )
    };
    let changed = async {
        while st.gen.load(Ordering::SeqCst) == generation {
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
    };
    let (ipv4, ipv6, routed, https, result) = tokio::select! {
        biased;
        _ = changed => return Err(trs!("Подключение изменилось во время проверки серверов. Повтори проверку.").into()),
        result = checks => result,
    };
    if st.gen.load(Ordering::SeqCst) != generation || !is_connected(&st) {
        return Err(
            trs!("Подключение изменилось во время проверки серверов. Повтори проверку.").into(),
        );
    }
    Ok(Report {
        generation,
        tun,
        kill: kill_is_active(&st),
        ipv4,
        ipv6,
        routed,
        https,
        dns: result.ok().and_then(Result::ok),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn addresses_match_probe_family() {
        assert!(parse_address(b" 192.0.2.1\n", false).is_some());
        assert!(parse_address(b"2001:db8::1", true).is_some());
        assert!(parse_address(b"192.0.2.1", true).is_none());
        assert!(parse_address(b"<html>", false).is_none());
        assert!(parse_address(b"::1", true).is_none());
    }
}
