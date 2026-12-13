use super::*;

#[derive(Clone, Serialize)]
struct Switch {
    at: i64,
    from: String,
    to: String,
    reason: &'static str,
}

#[derive(Default)]
pub(super) struct Tracker {
    history: Vec<Switch>,
    previous: Option<(String, String)>,
    known: HashMap<String, String>,
    generation: u64,
    id: String,
    observed: Option<(String, String)>,
    last_ip: Option<String>,
    checked: i64,
    busy: bool,
    failed: bool,
}

#[derive(Serialize)]
pub(super) struct Snapshot {
    history: Vec<Switch>,
    observed: Option<(String, String)>,
    checked: i64,
    busy: bool,
    failed: bool,
    watch: bool,
    locked: Option<String>,
    count: usize,
}

pub(super) fn allowed(s: &Store, id: &str) -> bool {
    s.exit_lock
        .as_ref()
        .is_none_or(|(_, ids)| ids.iter().any(|i| i == id))
}

pub(super) fn snapshot(st: &AppState, s: &Store, connected: bool) -> Snapshot {
    let t = st.exits.lock().unwrap();
    let live = connected && t.generation == st.gen.load(Ordering::SeqCst);
    Snapshot {
        history: t.history.clone(),
        watch: s.watch_exit,
        observed: if live { t.observed.clone() } else { None },
        checked: t.checked,
        busy: live && t.busy,
        failed: live && t.failed,
        locked: s.exit_lock.as_ref().map(|p| p.0.clone()),
        count: s.servers.iter().filter(|n| allowed(s, &n.id)).count(),
    }
}

impl Tracker {
    fn start(
        &mut self,
        generation: u64,
        id: String,
        name: String,
        auto: bool,
        reason: Option<&'static str>,
    ) {
        if let Some((old, from)) = self.previous.take() {
            if auto && old != id {
                self.history.insert(
                    0,
                    Switch {
                        at: unix_now(),
                        from,
                        to: name.clone(),
                        reason: reason.unwrap_or("restart"),
                    },
                );
                self.history.truncate(30);
            }
        }
        self.previous = auto.then(|| (id.clone(), name));
        self.generation = generation;
        self.id = id;
        self.checked = 0;
        self.observed = None;
        self.failed = false;
        self.busy = false;
    }

    fn observe(&mut self, ip: String, code: String) -> bool {
        let changed = self
            .last_ip
            .replace(ip.clone())
            .is_some_and(|old| old != ip);
        self.known.insert(self.id.clone(), code.clone());
        self.observed = Some((ip, code));
        changed
    }
}

pub(super) fn started(
    app: &AppHandle,
    st: &AppState,
    info: &RunInfo,
    auto: bool,
    reason: Option<&'static str>,
) {
    let Some(id) = info.id_of(&info.active) else {
        return;
    };
    st.exits
        .lock()
        .unwrap()
        .start(info.gen, id, info.name_of(&info.active), auto, reason);
    let app = app.clone();
    let (generation, port) = (info.gen, info.probe_port);
    tauri::async_runtime::spawn(async move {
        loop {
            let st = app.state::<AppState>();
            if st.gen.load(Ordering::SeqCst) != generation {
                return;
            }
            probe(&app, &st, generation, port, false).await;
            tokio::time::sleep(Duration::from_secs(120)).await;
        }
    });
}

fn valid(info: checks::IpInfo) -> Option<(String, String)> {
    let ip = info.ip.parse::<std::net::IpAddr>().ok()?.to_string();
    let code = info.country_code.to_ascii_uppercase();
    (code.len() == 2
        && code.bytes().all(|c| c.is_ascii_uppercase())
        && code != "ZZ"
        && code != "XX")
        .then_some((ip, code))
}

async fn probe(app: &AppHandle, st: &AppState, generation: u64, port: u16, manual: bool) {
    {
        let s = st.store.lock().unwrap();
        let mut t = st.exits.lock().unwrap();
        if (!manual && !s.watch_exit)
            || t.busy
            || t.generation != generation
            || st.gen.load(Ordering::SeqCst) != generation
        {
            return;
        }
        t.busy = true;
    }
    changed(app);
    let result = checks::tunnel_exit(port).await.ok().and_then(valid);
    let mut save = false;
    let mut alert = false;
    {
        let mut s = st.store.lock().unwrap();
        let mut t = st.exits.lock().unwrap();
        if t.generation != generation || st.gen.load(Ordering::SeqCst) != generation {
            return;
        }
        t.busy = false;
        if manual || s.watch_exit {
            t.checked = unix_now();
            t.failed = result.is_none();
            t.observed = None;
            if let Some((ip, code)) = result {
                if let Some((pinned, ids)) = &mut s.exit_lock {
                    if *pinned == code && !ids.contains(&t.id) {
                        ids.push(t.id.clone());
                        save = true
                    } else if *pinned != code && ids.contains(&t.id) {
                        ids.retain(|i| i != &t.id);
                        save = true
                    }
                }
                alert = t.observe(ip, code) && s.watch_exit;
            }
        }
    }
    if save {
        persist(st)
    }
    if alert {
        notify(
            app,
            trs!("Выходной IP изменился"),
            trs!("Проверь основной выход VPN в окне rxVPN"),
        )
    }
    changed(app);
}

#[tauri::command]
pub(super) async fn exit_action(
    app: AppHandle,
    st: State<'_, AppState>,
    action: String,
) -> Res<()> {
    if action == "refresh" {
        let run = st
            .run
            .lock()
            .unwrap()
            .clone()
            .ok_or_else(|| trs!("Сначала подключись к VPN").to_string())?;
        probe(&app, &st, run.gen, run.probe_port, true).await;
        return Ok(());
    }
    {
        let _one = st
            .core_op
            .try_lock()
            .map_err(|_| trs!("Выбор сервера изменился").to_string())?;
        let mut s = st.store.lock().unwrap();
        let mut t = st.exits.lock().unwrap();
        let old = (s.watch_exit, s.exit_lock.clone());
        match action.as_str() {
            "watch" => s.watch_exit = true,
            "stop" => {
                s.watch_exit = false;
                t.last_ip = None;
            }
            "unlock" => s.exit_lock = None,
            "lock" => {
                let code = t
                    .observed
                    .as_ref()
                    .filter(|_| {
                        t.generation == st.gen.load(Ordering::SeqCst)
                            && unix_now() - t.checked <= 300
                    })
                    .map(|pair| pair.1.clone())
                    .ok_or_else(|| trs!("Сначала обнови IP выхода").to_string())?;
                let ids = s
                    .servers
                    .iter()
                    .filter(|n| t.known.get(&n.id) == Some(&code))
                    .map(|n| n.id.clone())
                    .collect::<Vec<_>>();
                if ids.is_empty() {
                    return Err(trs!("Выбор сервера изменился").into());
                }
                s.exit_lock = Some((code, ids));
            }
            _ => return Err("Unknown exit action".into()),
        }
        if st.state_locked.load(Ordering::SeqCst) || s.save(&st.paths.store).is_err() {
            (s.watch_exit, s.exit_lock) = old;
            return Err(trs!("Не удалось сохранить настройки выхода").into());
        }
    }
    changed(&app);
    if action == "watch" {
        let run = st.run.lock().unwrap().clone();
        if let Some(r) = run {
            probe(&app, &st, r.gen, r.probe_port, false).await;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn switch_history() {
        let mut t = Tracker::default();
        for (i, (id, auto)) in [("a", false), ("b", true), ("b", true), ("c", true)]
            .into_iter()
            .enumerate()
        {
            t.start(i as u64, id.into(), id.into(), auto, Some("failure"));
        }
        assert_eq!(t.history.len(), 1);
        assert_eq!(t.history[0].reason, "failure");
        assert_eq!(t.history[0].from, "b");
        for i in 4..50 {
            t.start(i, i.to_string(), i.to_string(), true, None)
        }
        assert_eq!(t.history.len(), 30);
        assert_eq!(t.history[0].to, "49");
    }
    #[test]
    fn observations() {
        let mut t = Tracker::default();
        assert!(!t.observe("192.0.2.1".into(), "CZ".into()));
        assert!(!t.observe("192.0.2.1".into(), "CZ".into()));
        t.start(2, "b".into(), "B".into(), true, None);
        assert!(t.observed.is_none());
        assert!(t.observe("192.0.2.2".into(), "CZ".into()));
        assert!(valid(checks::IpInfo {
            ip: "::1".into(),
            country_code: "?!".into(),
            ..Default::default()
        })
        .is_none());
    }
    #[test]
    fn restricted_pool() {
        let mut s = Store::default();
        assert!(allowed(&s, "unknown"));
        s.exit_lock = Some(("CZ".into(), vec!["a".into()]));
        assert!(allowed(&s, "a"));
        assert!(!allowed(&s, "unknown"));
        s.exit_lock = Some(("CZ".into(), vec![]));
        assert!(!allowed(&s, "a"));
    }
}
