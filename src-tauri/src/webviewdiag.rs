//! Record startup information before the first WebView is available.

use std::path::Path;
use tauri::{AppHandle, Manager};

use rxvpn_core::{report, trs, winsys};

pub(crate) struct Startup<'a> {
    app: &'a AppHandle,
}

// i18n-skip-begin: machine-readable diagnostic labels.
impl<'a> Startup<'a> {
    pub(crate) fn new(app: &'a AppHandle, portable: bool, protected: bool) -> Self {
        let mut diagnostics = Self { app };
        diagnostics.record(format!(
            "Windows={} admin={} UAC={} portable={portable} protected={protected}",
            winsys::windows_version(),
            winsys::is_admin(),
            winsys::uac_enabled().map_or("unknown", |enabled| if enabled { "on" } else { "off" }),
        ));
        let runtime = tauri::webview_version().unwrap_or_else(|error| format!("unavailable: {error:?}"));
        diagnostics.record(format!("runtime={runtime}"));
        diagnostics
    }

    pub(crate) fn record(&mut self, line: impl Into<String>) {
        self.app.state::<super::AppState>().webview_startup.lock().unwrap().push(line.into());
    }

    pub(crate) fn inspect(&mut self, label: &str, path: Option<&Path>) {
        let Some(path) = path else {
            self.record(format!("{label}: default user data folder"));
            return;
        };
        self.record(format!("{label}: {}", path.display()));
        #[cfg(windows)]
        {
            let (profile, directory) = rxvpn_core::protect::webview_folder_probe(path);
            self.record(format!("{label} folder: {profile}"));
            if directory {
                let (eb_webview, _) = rxvpn_core::protect::webview_folder_probe(&path.join("EBWebView"));
                self.record(format!("{label} EBWebView: {eb_webview}"));
            }
        }
    }

    fn text(&self) -> String {
        let mut secrets = report::Secrets::default();
        secrets.add_env_user();
        let header = format!("rxvpn {} / WebView2 startup", env!("CARGO_PKG_VERSION"));
        let state = self.app.state::<super::AppState>();
        let lines = state.webview_startup.lock().unwrap().join("\n");
        report::redact(&format!("{header}\n{lines}"), &secrets)
    }
}
// i18n-skip-end

impl Startup<'_> {
    pub(crate) fn show_native(&self, offer_recovery: bool) {
        let prompt = trs!("Не удалось открыть окно rxvpn. Скопировать сведения о запуске, чтобы передать их разработчику?");
        if winsys::confirm_box("rxvpn", prompt) {
            let text = self.text();
            let copied = arboard::Clipboard::new().and_then(|mut clipboard| clipboard.set_text(&text));
            let message = if copied.is_ok() {
                trs!("Сведения скопированы. Вставь их в сообщение разработчику.").into()
            } else {
                format!("{}\n\n{text}", trs!("Не удалось скопировать сведения. Сделай снимок этого окна."))
            };
            winsys::message_box("rxvpn", &message);
        }
        if offer_recovery && winsys::confirm_box(
            "rxvpn",
            trs!("Открыть rxvpn без прав администратора? Будет доступен режим «Браузер»."),
        ) {
            if let Err(error) = winsys::restart_for_webview_recovery() {
                winsys::message_box("rxvpn", &error);
            }
        }
    }
}
