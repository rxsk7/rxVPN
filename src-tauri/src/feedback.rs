use super::{probe_proxy, AppState, Res};
use reqwest::{Client, StatusCode, Url};
use rxvpn_core::{trs, winsys};
use serde::Serialize;
use std::time::Duration;
use tauri::State;

const BOT: &str = "rxvpn666_bot";
const ENDPOINT: Option<&str> = match option_env!("RXVPN_FEEDBACK_URL") {
    Some(custom) => Some(custom),
    None => Some("https://rxvpn-feedback.rxmv-vpn.workers.dev/feedback"),
};

fn endpoint(value: Option<&str>) -> Option<Url> {
    let url = Url::parse(value?).ok()?;
    (url.scheme() == "https"
        && url.has_host()
        && url.username().is_empty()
        && url.password().is_none()
        && url.path() == "/feedback"
        && url.query().is_none()
        && url.fragment().is_none())
    .then_some(url)
}

#[derive(Serialize)]
pub(crate) struct Options {
    chat: bool,
    form: bool,
}

#[tauri::command]
pub(crate) fn feedback_options() -> Options {
    Options {
        chat: winsys::valid_feedback_bot(BOT),
        form: endpoint(ENDPOINT).is_some(),
    }
}

#[tauri::command]
pub(crate) fn feedback_open_chat() -> Res<()> {
    winsys::open_feedback_bot(BOT)
}

#[tauri::command]
pub(crate) async fn feedback_send(st: State<'_, AppState>, message: String) -> Res<()> {
    let url = endpoint(ENDPOINT).ok_or(trs!("Отправка из клиента пока не настроена."))?;
    let text = message.trim();
    if text.is_empty() || text.encode_utf16().count() > 2000 {
        return Err(trs!("Введи сообщение длиной до 2000 символов.").into());
    }
    let network_error = || {
        trs!("Не удалось подтвердить доставку. Проверь соединение или открой Telegram.").to_string()
    };
    let mut builder = Client::builder()
        .user_agent(concat!("rxvpn/", env!("CARGO_PKG_VERSION")))
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(18));
    if let Some(port) = probe_proxy(&st) {
        let proxy = reqwest::Proxy::all(format!("socks5h://127.0.0.1:{port}"))
            .map_err(|_| network_error())?;
        builder = builder.proxy(proxy);
    }
    let response = builder
        .build()
        .map_err(|_| network_error())?
        .post(url)
        .header("X-Rxvpn-Version", env!("CARGO_PKG_VERSION"))
        .header("Content-Type", "text/plain; charset=utf-8")
        .body(text.to_owned())
        .send()
        .await
        .map_err(|_| network_error())?;
    match response.status() {
        StatusCode::NO_CONTENT => Ok(()),
        StatusCode::TOO_MANY_REQUESTS => {
            Err(trs!("Слишком много сообщений. Попробуй через минуту.").into())
        }
        _ => Err(network_error()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_feedback_config() {
        assert!(endpoint(Some("https://example.org/feedback")).is_some());
        for url in [
            "http://example.org/feedback",
            "https://token@example.org/feedback",
            "https://example.org/other",
            "https://example.org/feedback?key=x",
        ] {
            assert!(endpoint(Some(url)).is_none());
        }
        assert!(winsys::valid_feedback_bot("Rxvpn_TestBot"));
        for name in [
            "",
            "@testbot",
            "bad/pathbot",
            "test bot",
            "rxsupport",
            "1testbot",
        ] {
            assert!(!winsys::valid_feedback_bot(name));
        }
    }
}
