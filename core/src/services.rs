//! Какие сервисы работают через сервер: страна выхода и доступность ChatGPT,
//! Gemini, YouTube Premium, Netflix. Только обычные GET-запросы, как браузер,
//! без входа в аккаунты. Признаки взяты из открытого RegionRestrictionCheck и
//! со временем могут устареть — тогда сервис покажется «не понять».

use std::time::Duration;

use serde::Serialize;

const UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36";
const READ_MAX: usize = 1 << 20;

/// Сервис: ключ, название, его сайты (для правила «через этот сервер»).
pub const SERVICES: &[(&str, &str, &[&str])] = &[
    ("chatgpt", "ChatGPT", &["openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com", "sora.com"]),
    (
        "gemini",
        "Gemini",
        &[
            "gemini.google.com",
            "bard.google.com",
            "aistudio.google.com",
            "generativelanguage.googleapis.com",
            "full:gemini.app.google",
            "full:gemini.gstatic.com",
            "full:geminiweb-pa.clients6.google.com",
            "full:accounts.google.com",
            "full:ogs.google.com",
            "full:www.gstatic.com",
            "full:ssl.gstatic.com",
        ],
    ),
    (
        "youtube",
        "YouTube Premium",
        &["youtube.com", "youtu.be", "ytimg.com", "googlevideo.com", "ggpht.com", "youtubei.googleapis.com"],
    ),
    ("netflix", "Netflix", &["netflix.com", "netflix.net", "nflxvideo.net", "nflximg.net", "nflxext.com", "nflxso.net"]),
];

/// Сайты сервиса по ключу.
pub fn service_sites(key: &str) -> Option<&'static [&'static str]> {
    SERVICES.iter().find(|s| s.0 == key).map(|s| s.2)
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ServiceResult {
    pub key: &'static str,
    pub name: &'static str,
    /// true — работает, false — нет, None — не понять (сеть, признаки устарели).
    pub ok: Option<bool>,
    pub detail: String,
    /// Время всей проверки сервиса, включая TLS и получение страницы. Это не ping.
    pub elapsed_ms: u64,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct Report {
    /// IP и страна (код, название, флаг), которые видят сайты.
    pub ip: String,
    pub country: String,
    pub country_name: String,
    pub flag: String,
    pub services: Vec<ServiceResult>,
}

fn client(proxy: &str) -> Option<reqwest::Client> {
    reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(proxy).ok()?)
        .timeout(Duration::from_secs(15))
        .connect_timeout(Duration::from_secs(8))
        .redirect(reqwest::redirect::Policy::custom(|a| {
            // Только https и только к самим сервисам: запросы выходят с сервера
            // человека, и чужая переадресация не должна гонять его по любым адресам.
            let ok = a.previous().len() < 5 && a.url().scheme() == "https" && a.url().host_str().is_some_and(allowed_host);
            if ok {
                a.follow()
            } else {
                a.stop()
            }
        }))
        .user_agent(UA)
        .build()
        .ok()
}

/// Куда можно переходить по переадресации.
const REDIRECT_OK: &[&str] = &["openai.com", "chatgpt.com", "google.com", "youtube.com", "netflix.com", "cloudflare.com"];

fn allowed_host(h: &str) -> bool {
    let h = h.trim_end_matches('.').to_ascii_lowercase();
    REDIRECT_OK.iter().any(|d| h == *d || h.ends_with(&format!(".{d}")))
}

/// Ответ страницы: (код, итоговый адрес, текст до 1 МБ).
async fn get(c: &reqwest::Client, url: &str, headers: &[(&str, &str)]) -> Option<(u16, String, String)> {
    let mut rq = c.get(url).header("accept-language", "en-US,en;q=0.9");
    for (k, v) in headers {
        rq = rq.header(*k, *v);
    }
    let r = rq.send().await.ok()?;
    let (status, final_url) = (r.status().as_u16(), r.url().to_string());
    let body = crate::net::read_capped(r, READ_MAX).await.ok()?;
    Some((status, final_url, String::from_utf8_lossy(&body).into_owned()))
}

/// «ip=…» и «loc=…» из https://www.cloudflare.com/cdn-cgi/trace. Что не похоже
/// на IP и код страны — пусто.
pub fn parse_trace(text: &str) -> (String, String) {
    let field = |k: &str| text.lines().find_map(|l| l.strip_prefix(k)).unwrap_or("").trim().to_string();
    let ip = field("ip=").parse::<std::net::IpAddr>().map(|ip| ip.to_string()).unwrap_or_default();
    let loc = field("loc=");
    let loc = if loc.len() == 2 && loc.bytes().all(|b| b.is_ascii_uppercase()) { loc } else { String::new() };
    (ip, loc)
}

/// Решения по ответам — отдельно от сети, чтобы проверять тестами.
pub fn judge_chatgpt(api: Option<&str>, ios: Option<&str>) -> (Option<bool>, String) {
    let (Some(api), Some(ios)) = (api, ios) else { return (None, trs!("не ответил").into()) };
    let blocked_api = api.to_ascii_lowercase().contains("unsupported_country");
    let blocked_app = ios.contains("VPN");
    match (blocked_api, blocked_app) {
        (false, false) if !ios.trim().is_empty()
            && serde_json::from_str::<serde_json::Value>(api).is_ok_and(|v| v.get("cookie_requirements").is_some()) =>
            (Some(true), trs!("работает").into()),
        (false, false) => (None, trs!("не понять по странице").into()),
        (true, true) => (Some(false), trs!("недоступен в этой стране").into()),
        (false, true) => (Some(false), trs!("только в браузере, приложение — нет").into()),
        (true, false) => (Some(false), trs!("только в приложении на телефоне").into()),
    }
}

fn judge_gemini(page: Option<(u16, &str, &str)>, sign_in: Option<(u16, &str, &str)>) -> (Option<bool>, String) {
    let Some((status, url, body)) = page else { return (None, trs!("не ответил").into()) };
    if !reqwest::Url::parse(url).is_ok_and(|url| url.host_str() == Some("gemini.google.com")) {
        return (None, trs!("не понять по странице").into());
    }
    if matches!(status, 403 | 429) {
        return (Some(false), tr!("Gemini отклонил запрос (HTTP {status})"));
    }
    if status != 200 {
        return (None, tr!("ответ {}", status));
    }
    let lower = body.to_ascii_lowercase();
    if lower.contains("gemini is not available in your country") || lower.contains("gemini isn't available in your country") {
        return (Some(false), trs!("недоступен в этой стране").into());
    }
    if !body.contains("45631641,null,true") {
        return (None, trs!("не понять по странице").into());
    }

    let Some((status, url, body)) = sign_in else { return (None, trs!("страница входа Google не ответила").into()) };
    if reqwest::Url::parse(url).is_ok_and(|url| url.host_str() == Some("accounts.google.com")) {
        if matches!(status, 403 | 429) {
            return (Some(false), tr!("Google отклонил запрос к странице входа (HTTP {status})"));
        }
        if status == 200 && (body.contains("identifierId") || body.contains("gaia_loginform")) {
            return (Some(true), trs!("Gemini и страница входа доступны").into());
        }
    }
    (None, trs!("доступ к странице входа Google не подтверждён").into())
}

pub fn judge_youtube(page: Option<&str>) -> (Option<bool>, String) {
    let Some(p) = page else { return (None, trs!("не ответил").into()) };
    let region = p
        .split("\"INNERTUBE_CONTEXT_GL\":\"")
        .nth(1)
        .and_then(|r| r.split('"').next())
        .filter(|r| r.len() == 2)
        .map(|r| tr!(" (регион {r})"))
        .unwrap_or_default();
    if p.contains("www.google.cn") || p.to_ascii_lowercase().contains("premium is not available in your country") {
        (Some(false), tr!("Premium недоступен{region}"))
    } else if p.to_ascii_lowercase().contains("ad-free") {
        (Some(true), tr!("работает{region}"))
    } else {
        (None, trs!("не понять по странице").into())
    }
}

pub fn judge_netflix(a: Option<(u16, &str)>, b: Option<(u16, &str)>) -> (Option<bool>, String) {
    let (Some(a), Some(b)) = (a, b) else { return (None, trs!("не ответил").into()) };
    let oh = |x: &str| x.contains("Oh no!");
    if a.0 == 403 && b.0 == 403 {
        return (Some(false), trs!("Netflix не пускает этот IP").into());
    }
    if oh(a.1) && oh(b.1) {
        return (Some(false), trs!("только собственные сериалы Netflix").into());
    }
    let region = a
        .1
        .split("\"countryName\":\"")
        .nth(1)
        .and_then(|r| r.split('"').next())
        .filter(|r| !r.is_empty() && r.len() < 40)
        .map(|r| format!(" ({r})"))
        .unwrap_or_default();
    if [a, b].iter().any(|(code, body)| *code == 200 && body.contains("countryName") && !oh(body)) {
        (Some(true), tr!("работает{region}"))
    } else {
        (None, tr!("ответ {}", a.0))
    }
}

async fn probe_service(c: &reqwest::Client, key: &'static str, name: &'static str) -> ServiceResult {
    let start = std::time::Instant::now();
    let (ok, detail) = match key {
        "chatgpt" => {
            let api = get(
                c,
                "https://api.openai.com/compliance/cookie_requirements",
                &[("authorization", "Bearer null"), ("origin", "https://platform.openai.com"), ("referer", "https://platform.openai.com/")],
            );
            let ios = get(c, "https://ios.chat.openai.com/", &[]);
            let (api, ios) = tokio::join!(api, ios);
            judge_chatgpt(
                api.as_ref().filter(|x| x.0 == 200 || x.2.contains("unsupported_country")).map(|x| x.2.as_str()),
                ios.as_ref().filter(|x| x.0 == 200 || x.2.contains("VPN")).map(|x| x.2.as_str()),
            )
        }
        "gemini" => {
            let (page, sign_in) = tokio::join!(
                get(c, "https://gemini.google.com/", &[]),
                get(c, "https://accounts.google.com/ServiceLogin?continue=https%3A%2F%2Fgemini.google.com%2F", &[]),
            );
            judge_gemini(
                page.as_ref().map(|(code, url, body)| (*code, url.as_str(), body.as_str())),
                sign_in.as_ref().map(|(code, url, body)| (*code, url.as_str(), body.as_str())),
            )
        }
        "youtube" => judge_youtube(get(c, "https://www.youtube.com/premium", &[]).await.as_ref().filter(|x| x.0 == 200).map(|x| x.2.as_str())),
        "netflix" => {
            let (a, b) = tokio::join!(get(c, "https://www.netflix.com/title/81280792", &[]), get(c, "https://www.netflix.com/title/70143836", &[]));
            judge_netflix(a.as_ref().map(|x| (x.0, x.2.as_str())), b.as_ref().map(|x| (x.0, x.2.as_str())))
        }
        _ => (None, trs!("не ответил").into()),
    };
    ServiceResult { key, name, ok, detail, elapsed_ms: start.elapsed().as_millis() as u64 }
}

async fn probe_services(c: &reqwest::Client, keys: &[&str]) -> Vec<ServiceResult> {
    futures_util::future::join_all(
        SERVICES.iter()
            .filter(|(key, _, _)| keys.contains(key))
            .map(|&(key, name, _)| probe_service(c, key, name)),
    ).await
}

/// Проверить только выбранные сервисы через временный Xray.
pub(crate) async fn probe_selected(proxy: &str, keys: &[&str]) -> Vec<ServiceResult> {
    let Some(c) = client(proxy) else { return Vec::new() };
    probe_services(&c, keys).await
}

/// Проверить всё и узнать страну через прокси в окне одного сервера.
pub async fn probe(proxy: &str) -> Report {
    let Some(c) = client(proxy) else { return Report::default() };
    let keys: Vec<&str> = SERVICES.iter().map(|x| x.0).collect();
    let (trace, services) = tokio::join!(
        get(&c, "https://www.cloudflare.com/cdn-cgi/trace", &[]),
        probe_services(&c, &keys),
    );
    let (ip, country) = trace.map(|t| parse_trace(&t.2)).unwrap_or_default();
    let country_name = crate::checks::country_ru(&country).map(str::to_string).unwrap_or_else(|| country.clone());
    let flag = crate::checks::flag(&country);
    Report { ip, country, country_name, flag, services }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn judges() {
        assert_eq!(parse_trace("fl=1\nip=203.0.113.5\nts=1\nloc=NL\n"), ("203.0.113.5".into(), "NL".into()));
        assert_eq!(parse_trace("ip=<b>x</b>\nloc=T1\n"), (String::new(), String::new()));
        assert_eq!(judge_chatgpt(Some("{\"cookie_requirements\":1}"), Some("<html>ok</html>")).0, Some(true));
        assert_eq!(judge_chatgpt(Some("{\"error\":\"unsupported_country\"}"), Some("Please disable VPN")).0, Some(false));
        assert_eq!(judge_chatgpt(None, Some("x")).0, None);
        assert_eq!(judge_chatgpt(Some(""), Some("")).0, None);
        assert_eq!(judge_chatgpt(Some("<html>error</html>"), Some("ok")).0, None);
        assert_eq!(judge_netflix(Some((200, "")), Some((200, ""))).0, None);
        let (ok, d) = judge_youtube(Some("\"INNERTUBE_CONTEXT_GL\":\"NL\" ... Ad-free videos"));
        assert_eq!((ok, d.as_str()), (Some(true), "работает (регион NL)"));
        assert_eq!(judge_youtube(Some("Premium is not available in your country")).0, Some(false));
        assert_eq!(judge_netflix(Some((200, "\"countryName\":\"Netherlands\"")), Some((200, ""))).1, "работает (Netherlands)");
        assert_eq!(judge_netflix(Some((200, "Oh no!")), Some((200, "Oh no!"))).0, Some(false));
        assert_eq!(service_sites("chatgpt").unwrap()[0], "openai.com");
        assert!(service_sites("nope").is_none());
        assert!(allowed_host("www.netflix.com") && allowed_host("chatgpt.com.") && allowed_host("CONSENT.GOOGLE.COM"));
        assert!(!allowed_host("evilnetflix.com") && !allowed_host("127.0.0.1") && !allowed_host("netflix.com.evil.io"));
    }

    #[test]
    fn gemini_probe_checks_service_and_google_sign_in() {
        let gemini = "https://gemini.google.com/";
        let accounts = "https://accounts.google.com/v3/signin/identifier";
        let page = Some((200, gemini, "...45631641,null,true..."));
        let sign_in = Some((200, accounts, r#"<input id="identifierId">"#));

        assert_eq!(judge_gemini(page, sign_in).0, Some(true));
        assert_eq!(judge_gemini(page, None).0, None);
        assert_eq!(judge_gemini(page, Some((200, accounts, "<html>"))).0, None);
        assert_eq!(judge_gemini(page, Some((200, gemini, "identifierId"))).0, None);
        assert_eq!(judge_gemini(page, Some((429, accounts, ""))).0, Some(false));
        assert_eq!(judge_gemini(Some((403, gemini, "")), sign_in).0, Some(false));
        assert_eq!(judge_gemini(Some((503, gemini, "")), sign_in).0, None);
        assert_eq!(judge_gemini(Some((200, gemini, "<html>")), sign_in).0, None);
        assert_eq!(judge_gemini(Some((200, gemini, "Gemini isn't available in your country")), sign_in).0, Some(false));
    }
}
