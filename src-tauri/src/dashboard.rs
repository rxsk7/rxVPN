use super::*;

#[tauri::command]
pub(super) fn pin_mini(window: tauri::WebviewWindow, pinned: bool) {
    if window.label() == "mini" {
        MINI_PIN.store(pinned, Ordering::SeqCst);
    }
}

#[tauri::command]
pub(super) fn drag_mini(window: tauri::WebviewWindow) {
    if window.label() == "mini" {
        let _ = window.start_dragging();
    }
}

#[tauri::command]
pub(super) async fn toggle_favorite(app: AppHandle, st: State<'_, AppState>, id: String, sub: String) -> Res<View> {
    {
        let mut s = st.store.lock().unwrap();
        if !s.servers.iter().any(|n| n.id == id && n.sub_id.as_deref().unwrap_or("") == sub) {
            return Err(trs!("Сервер не найден").into());
        }
        let pair = (id, sub);
        if let Some(i) = s.favorites.iter().position(|v| v == &pair) {
            s.favorites.remove(i);
        } else {
            s.favorites.push(pair);
        }
    }
    persist(&st);
    refresh_tray(&app);
    Ok(view(&st))
}

#[tauri::command]
pub(super) fn quality_history(st: State<'_, AppState>, id: String) -> Vec<rxvpn_core::stats::Bucket> {
    let hour = (unix_now() / 3600) as u32;
    st.stats.lock().unwrap().nodes.get(&id).into_iter().flatten()
        .filter(|b| b.h <= hour && hour - b.h < 168).copied().collect()
}

#[tauri::command]
pub(super) async fn undo_subscription(app: AppHandle, st: State<'_, AppState>, id: String) -> Res<View> {
    if is_connected(&st) {
        return Err(trs!("Сначала отключи VPN").into());
    }
    st.store.lock().unwrap().undo_subscription(&id, now())?;
    persist(&st);
    refresh_tray(&app);
    Ok(view(&st))
}

async fn resolve_profile(app: &AppHandle, token: &str, keep: bool) -> Res<bool> {
    let st = app.state::<AppState>();
    let result = st.store.lock().unwrap().finish_profile(token, keep, &st.paths.store);
    if matches!(result, Ok(false)) {
        return Ok(false);
    }
    let reverted = !keep || result.is_err();
    let restart = if reverted && running(&st) {
        connect_any(app, true).await
    } else {
        Ok(())
    };
    refresh_tray(app);
    let _ = app.emit("state-changed", ());
    restart?;
    result.map_err(|e| e.to_string())
}

#[tauri::command]
pub(super) async fn preview_profile(app: AppHandle, st: State<'_, AppState>, profile: rxvpn_core::store::Profile) -> Res<String> {
    if st.state_locked.load(Ordering::SeqCst) {
        return Err(trs!("Настройки заблокированы").into());
    }
    let token = st.store.lock().unwrap().preview_profile(profile)?;
    if running(&st) {
        if let Err(e) = connect_any(&app, true).await {
            resolve_profile(&app, &token, false).await?;
            return Err(e);
        }
    }
    refresh_tray(&app);
    let pending = token.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(Duration::from_secs(20)).await;
        if let Err(e) = resolve_profile(&app, &pending, false).await {
            let _ = app.emit("error-toast", e);
        }
    });
    Ok(token)
}

#[tauri::command]
pub(super) async fn finish_profile(app: AppHandle, st: State<'_, AppState>, token: String, keep: bool) -> Res<View> {
    if !resolve_profile(&app, &token, keep).await? && keep {
        return Err(trs!("Время подтверждения истекло").into());
    }
    Ok(view(&st))
}
