//! Windows regression check for the data folder used by elevated WebView2.
//! Loads the bundled UI in two WebViews without starting a VPN or loading settings.
#[cfg(windows)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use std::sync::atomic::{AtomicU8, Ordering};
    use std::{fs, thread, time::Duration};
    use tauri::{webview::PageLoadEvent, Manager, WebviewUrl, WebviewWindowBuilder};

    if !rxvpn_core::winsys::is_admin() {
        return Err("Run this check from an elevated terminal".into());
    }
    // Match the privileged application's handling of inherited WebView overrides.
    for key in std::env::vars_os().map(|(key, _)| key) {
        if key
            .to_string_lossy()
            .to_ascii_uppercase()
            .starts_with("WEBVIEW2_")
        {
            std::env::remove_var(key);
        }
    }
    let root = rxvpn_core::protect::admin_webview_root()?;
    let profile = root.join(format!("qa-{}", std::process::id()));
    fs::create_dir(&profile)?;
    let directory = profile.clone();
    static LOADED: AtomicU8 = AtomicU8::new(0);
    tauri::Builder::default()
        .on_page_load(|view, event| {
            if matches!(event.event(), PageLoadEvent::Finished) {
                let bit = match view.label() {
                    "qa-main" => 1,
                    "qa-mini" => 2,
                    _ => return,
                };
                if LOADED.fetch_or(bit, Ordering::SeqCst) | bit == 3 {
                    view.app_handle().exit(0);
                }
            }
        })
        .setup(move |app| {
            for label in ["qa-main", "qa-mini"] {
                let page = if label == "qa-mini" { "mini.html" } else { "index.html" };
                WebviewWindowBuilder::new(app, label, WebviewUrl::App(page.into()))
                    .data_directory(directory.clone())
                    .visible(false)
                    .build()?;
            }
            let handle = app.handle().clone();
            thread::spawn(move || {
                thread::sleep(Duration::from_secs(25));
                handle.exit(0);
            });
            Ok(())
        })
        .build(tauri::generate_context!())?
        .run_return(|_, _| {});
    let loaded = LOADED.load(Ordering::SeqCst);
    let eb_webview = profile.join("EBWebView").is_dir();
    if loaded != 3 || !eb_webview {
        return Err(format!("WebView check failed: loaded={loaded:02b}, EBWebView={eb_webview}, profile={}", profile.display()).into());
    }
    println!("Both elevated WebViews loaded in {}", profile.display());
    // WebView2 can hold cache handles briefly after its windows close.
    for _ in 0..20 {
        if fs::remove_dir_all(&profile).is_ok() {
            break;
        }
        thread::sleep(Duration::from_millis(150));
    }
    Ok(())
}

#[cfg(not(windows))]
fn main() {}
