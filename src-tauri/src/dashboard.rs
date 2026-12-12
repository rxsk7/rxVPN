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
