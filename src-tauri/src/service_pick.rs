//! Подбор по результатам одной проверки. В окно уходят только предложения,
//! обратно принимаем ключи сервисов, а не адреса, домены или настройки.
use super::*;
use rxvpn_core::{services::ServiceResult, stats::Stats, SiteServer};

#[derive(Clone, Serialize)]
pub(super) struct Choice {
    key: &'static str,
    rule: SiteServer,
    elapsed_ms: u64,
}

#[derive(Clone, Serialize)]
pub(super) struct Preview {
    token: String,
    choices: Vec<Choice>,
}

pub(super) struct Pending {
    pub preview: Preview,
    before: Vec<SiteServer>,
    nodes: Vec<Node>,
    generation: u64,
    created: Instant,
}

impl Pending {
    pub fn build(
        keys: &[&str],
        nodes: &[Node],
        replies: &HashMap<String, Vec<ServiceResult>>,
        stats: &Stats,
        before: Vec<SiteServer>,
        generation: u64,
    ) -> Self {
        let now = unix_now();
        let mut choices = Vec::new();
        let mut checked = Vec::new();
        for &(key, name, sites) in services::SERVICES {
            if !keys.contains(&key) {
                continue;
            }
            let mut candidates: Vec<_> = nodes
                .iter()
                .filter_map(|n| {
                    let result = replies
                        .get(&n.id)?
                        .iter()
                        .find(|r| r.key == key && r.ok == Some(true))?;
                    Some((
                        stats.auto_key(&n.id, now, result.elapsed_ms),
                        n,
                        result.elapsed_ms,
                    ))
                })
                .collect();
            candidates.sort_by_key(|(rank, n, _)| (*rank, &n.id));
            let Some(&(_, main, elapsed_ms)) = candidates.first() else {
                continue;
            };
            let mut rule = SiteServer {
                name: name.into(),
                sites: sites.iter().map(|s| s.to_string()).collect(),
                server: main.id.clone(),
                sub: main.sub_id.clone().unwrap_or_default(),
                ..Default::default()
            };
            checked.push(main.clone());
            // Два протокола на одном хосте не дают независимого резерва.
            if let Some(&(_, spare, _)) = candidates.iter().skip(1).find(|(_, n, _)| {
                !n.address
                    .trim_end_matches('.')
                    .eq_ignore_ascii_case(main.address.trim_end_matches('.'))
            }) {
                rule.backup.clone_from(&spare.id);
                rule.backup_sub = spare.sub_id.clone().unwrap_or_default();
                checked.push(spare.clone());
            }
            choices.push(Choice {
                key,
                rule,
                elapsed_ms,
            });
        }
        Self {
            preview: Preview {
                token: rxvpn_core::vps::plan::uuid_v4(),
                choices,
            },
            before,
            nodes: checked,
            generation,
            created: Instant::now(),
        }
    }

    fn merge(&self, store: &Store, visible: &[Node], keys: &[String]) -> Res<Vec<SiteServer>> {
        if self.created.elapsed() > Duration::from_secs(300)
            || keys.is_empty()
            || keys.len() > self.preview.choices.len()
            || self.before != store.settings.site_servers
            || !self.nodes.iter().all(|n| visible.contains(n))
        {
            return Err(stale());
        }
        let mut next = store.settings.clone();
        for key in keys {
            let rule = &self
                .preview
                .choices
                .iter()
                .find(|c| c.key == key)
                .ok_or_else(stale)?
                .rule;
            let mut matches = next.site_servers.iter_mut().filter(|r| r.name == rule.name);
            if let Some(old) = matches.next() {
                if matches.next().is_some() || old.sites != rule.sites || old == rule {
                    return Err(stale());
                }
                old.clone_from(rule);
            } else {
                next.site_servers.push(rule.clone());
            }
        }
        validate_settings(&next)?;
        Ok(next.site_servers)
    }
}

fn stale() -> String {
    trs!("Результат устарел. Повтори подбор серверов.").into()
}

#[tauri::command]
pub(super) async fn apply_service_pick(
    app: AppHandle,
    st: State<'_, AppState>,
    token: String,
    keys: Vec<String>,
) -> Res<View> {
    let _busy = if st.svc_busy.swap(true, Ordering::SeqCst) {
        return Err(trs!("Проверка уже идёт").into());
    } else {
        Busy(&st.svc_busy)
    };
    let pending = st
        .service_pick
        .lock()
        .unwrap()
        .take()
        .filter(|p| p.preview.token == token)
        .ok_or_else(stale)?;
    let dead = dead_ids(&st);
    {
        let mut s = st.store.lock().unwrap();
        if st.state_locked.load(Ordering::SeqCst)
            || st.gen.load(Ordering::SeqCst) != pending.generation
        {
            return Err(stale());
        }
        let visible = filter::visible(&s, |id| dead.contains(id));
        s.settings.site_servers = pending.merge(&s, &visible, &keys)?;
        if let Err(e) = s.save(&st.paths.store) {
            s.settings.site_servers = pending.before;
            return Err(tr!("Не удалось сохранить маршруты: {e}"));
        }
    }
    if running(&st) {
        let result = connect_any(&app, true).await;
        refresh_tray(&app);
        result.map_err(|e| tr!("Маршруты сохранены, но переподключение не удалось: {e}"))?;
    }
    Ok(view(&st))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn example() -> (Store, HashMap<String, Vec<ServiceResult>>) {
        let mut s = Store::default();
        let mut replies = HashMap::new();
        for (i, host) in ["a.test", "a.test", "b.test", "c.test", "d.test"]
            .iter()
            .enumerate()
        {
            let mut n = rxvpn_core::parse_link(&format!("trojan://secret{i}@{host}:443")).unwrap();
            n.sub_id = Some(format!("sub{i}"));
            replies.insert(
                n.id.clone(),
                vec![ServiceResult {
                    key: "gemini",
                    name: "Gemini",
                    ok: [Some(true), Some(true), Some(true), None, Some(false)][i],
                    elapsed_ms: [100, 110, 150, 1, 2][i],
                    detail: String::new(),
                }],
            );
            s.servers.push(n);
        }
        (s, replies)
    }

    #[test]
    fn only_confirmed_distinct_hosts_and_no_secrets_in_preview() {
        let (s, replies) = example();
        let p = Pending::build(
            &["gemini", "netflix"],
            &s.servers,
            &replies,
            &Stats::default(),
            vec![],
            1,
        );
        assert_eq!(p.preview.choices.len(), 1);
        assert!(!serde_json::to_string(&p.preview)
            .unwrap()
            .contains("secret"));
        let rules = p.merge(&s, &s.servers, &["gemini".into()]).unwrap();
        assert_eq!(rules[0].sub, "sub0");
        assert_eq!(rules[0].backup_sub, "sub2");
        assert!(p.merge(&s, &s.servers, &["netflix".into()]).is_err());
        assert!(p.merge(&s, &s.servers[1..], &["gemini".into()]).is_err());
        let mut swapped = s.servers.clone();
        swapped[0].sub_id = Some("foreign".into());
        assert!(p.merge(&s, &swapped, &["gemini".into()]).is_err());
    }

    #[test]
    fn unrelated_save_does_not_rebind_routes() {
        let (s, replies) = example();
        let p = Pending::build(
            &["gemini"],
            &s.servers,
            &replies,
            &Stats::default(),
            vec![],
            1,
        );
        let mut old = s.settings.clone();
        old.site_servers = p.merge(&s, &s.servers, &["gemini".into()]).unwrap();
        old.wl_server = s.servers[0].id.clone();
        old.wl_server_sub = "sub0".into();
        let mut swapped = s.servers.clone();
        for n in &mut swapped {
            n.sub_id = Some("foreign".into());
        }
        let mut next = old.clone();
        next.autostart = !old.autostart;
        bind_site_servers(&mut next, &swapped, &old);
        assert_eq!(next.site_servers, old.site_servers);
        assert_eq!(next.wl_server_sub, old.wl_server_sub);
        next.site_servers[0].server = swapped[3].id.clone();
        bind_site_servers(&mut next, &swapped, &old);
        assert_eq!(next.site_servers[0].sub, "foreign");
        assert_eq!(next.site_servers[0].backup_sub, "sub2");
    }

    #[test]
    fn respects_history_and_preserves_manual_routes() {
        let (mut s, replies) = example();
        let mut stats = Stats::default();
        for _ in 0..10 {
            stats.record(&s.servers[2].id, unix_now(), Some(50));
        }
        let pick = |s: &Store| {
            Pending::build(
                &["gemini"],
                &s.servers,
                &replies,
                &stats,
                s.settings.site_servers.clone(),
                1,
            )
        };
        let mut p = pick(&s);
        let keys = ["gemini".into()];
        let mut rule = p.merge(&s, &s.servers, &keys).unwrap().remove(0);
        assert_eq!(rule.sub, "sub2");
        p.created -= Duration::from_secs(301);
        assert!(p.merge(&s, &s.servers, &keys).is_err());
        rule.sites = vec!["private.example".into()];
        s.settings.site_servers.push(rule);
        assert!(pick(&s).merge(&s, &s.servers, &keys).is_err());
    }
}
