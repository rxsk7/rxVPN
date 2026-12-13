//! SOCKS5 protocol helpers. Embedded Arti is disabled.

use std::future::Future;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;

/// Куда просят подключиться через Tor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dest {
    pub host: String,
    pub port: u16,
}

/// Ключ изоляции: «сайт» — последние два уровня домена (`mail.google.com` →
/// `google.com`), .onion — сам адрес, IP — сам IP.
pub fn isolation_key(host: &str) -> String {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    if h.parse::<std::net::IpAddr>().is_ok() {
        return h;
    }
    let parts: Vec<&str> = h.rsplit('.').take(2).collect();
    parts.into_iter().rev().collect::<Vec<_>>().join(".")
}

/// Разобрать запрос SOCKS5 (без пароля, только CONNECT) и ответить клиенту.
/// Возвращает цель; клиенту уже отправлен ответ «ок» — после подключения
/// (`reply_ok`) или ошибка.
async fn handshake<S: AsyncRead + AsyncWrite + Unpin>(s: &mut S) -> std::io::Result<Dest> {
    let bad = |m: &str| std::io::Error::new(std::io::ErrorKind::InvalidData, m.to_string());
    let mut h = [0u8; 2];
    s.read_exact(&mut h).await?;
    if h[0] != 5 || h[1] == 0 {
        return Err(bad(trs!("не SOCKS5")));
    }
    let mut methods = vec![0u8; h[1] as usize];
    s.read_exact(&mut methods).await?;
    if !methods.contains(&0) {
        s.write_all(&[5, 0xff]).await?;
        return Err(bad(trs!("нужен вход без пароля")));
    }
    s.write_all(&[5, 0]).await?;
    let mut r = [0u8; 4];
    s.read_exact(&mut r).await?;
    if r[0] != 5 {
        return Err(bad(trs!("не SOCKS5")));
    }
    let host = match r[3] {
        1 => {
            let mut a = [0u8; 4];
            s.read_exact(&mut a).await?;
            Ipv4Addr::from(a).to_string()
        }
        4 => {
            let mut a = [0u8; 16];
            s.read_exact(&mut a).await?;
            Ipv6Addr::from(a).to_string()
        }
        3 => {
            let mut n = [0u8; 1];
            s.read_exact(&mut n).await?;
            let mut d = vec![0u8; n[0] as usize];
            s.read_exact(&mut d).await?;
            String::from_utf8(d).map_err(|_| bad(trs!("кривое имя")))?
        }
        _ => {
            reply(s, 8).await?;
            return Err(bad(trs!("непонятный адрес")));
        }
    };
    let mut p = [0u8; 2];
    s.read_exact(&mut p).await?;
    if r[1] != 1 {
        // Только CONNECT: UDP через Tor не ходит.
        reply(s, 7).await?;
        return Err(bad(trs!("только TCP")));
    }
    let ok = !host.is_empty() && host.len() <= 255 && host.bytes().all(|b| b.is_ascii_alphanumeric() || b".-_:".contains(&b));
    if !ok {
        reply(s, 4).await?;
        return Err(bad(trs!("кривое имя")));
    }
    Ok(Dest { host, port: u16::from_be_bytes(p) })
}

async fn reply<S: AsyncWrite + Unpin>(s: &mut S, code: u8) -> std::io::Result<()> {
    s.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await
}

/// SOCKS5-сервер: каждое подключение — `connect(цель)`, потом байты туда-сюда.
pub async fn serve<C, F, T>(listener: TcpListener, connect: C)
where
    C: Fn(Dest) -> F + Clone + Send + Sync + 'static,
    F: Future<Output = Result<T, String>> + Send + 'static,
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // Не больше 512 соединений разом: чужая программа на компе не съест память.
    let limit = Arc::new(tokio::sync::Semaphore::new(512));
    loop {
        let (mut c, peer) = match listener.accept().await {
            Ok(x) => x,
            Err(_) => {
                // Кончились дескрипторы и т.п. — не крутимся впустую.
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        if !peer.ip().is_loopback() {
            continue;
        }
        let Ok(permit) = limit.clone().try_acquire_owned() else { continue };
        let connect = connect.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let Ok(Ok(dest)) = tokio::time::timeout(Duration::from_secs(10), handshake(&mut c)).await else { return };
            match connect(dest).await {
                Ok(mut up) => {
                    if reply(&mut c, 0).await.is_ok() {
                        let _ = tokio::io::copy_bidirectional(&mut c, &mut up).await;
                    }
                }
                Err(_) => {
                    let _ = reply(&mut c, 5).await;
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use tokio::net::TcpStream;

    #[test]
    fn isolation_keys() {
        assert_eq!(isolation_key("mail.google.com"), "google.com");
        assert_eq!(isolation_key("google.com."), "google.com");
        assert_eq!(isolation_key("abc.def.xyz.onion"), "xyz.onion");
        assert_eq!(isolation_key("1.2.3.4"), "1.2.3.4");
        assert_eq!(isolation_key("::1"), "::1");
        assert_eq!(isolation_key("localhost"), "localhost");
    }

    /// SOCKS5: домен и IP доходят до «Tor», UDP и мусор — отказ, ответ — после подключения.
    #[tokio::test]
    async fn socks_server() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let seen: Arc<Mutex<Vec<Dest>>> = Arc::default();
        let s2 = seen.clone();
        tokio::spawn(serve(l, move |d: Dest| {
            let s2 = s2.clone();
            async move {
                s2.lock().unwrap().push(d.clone());
                if d.host == "fail.onion" {
                    return Err("нет".to_string());
                }
                let (a, mut b) = tokio::io::duplex(1024);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4];
                    let _ = b.read_exact(&mut buf).await;
                    let _ = b.write_all(b"pong").await;
                });
                Ok(a)
            }
        }));
        let go = |req: Vec<u8>| async move {
            let mut c = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            c.write_all(&[5, 1, 0]).await.unwrap();
            let mut m = [0u8; 2];
            c.read_exact(&mut m).await.unwrap();
            assert_eq!(m, [5, 0]);
            c.write_all(&req).await.unwrap();
            let mut r = [0u8; 10];
            let n = c.read_exact(&mut r).await.map(|_| r[1]).unwrap_or(255);
            (n, c)
        };
        let mut dom = vec![5, 1, 0, 3, 10];
        dom.extend(b"abcd.onion");
        dom.extend(80u16.to_be_bytes());
        let (code, mut c) = go(dom).await;
        assert_eq!(code, 0);
        c.write_all(b"ping").await.unwrap();
        let mut p = [0u8; 4];
        c.read_exact(&mut p).await.unwrap();
        assert_eq!(&p, b"pong");
        let (code, _) = go(vec![5, 1, 0, 1, 93, 184, 216, 34, 1, 187]).await;
        assert_eq!(code, 0);
        let mut f = vec![5, 1, 0, 3, 10];
        f.extend(b"fail.onion");
        f.extend(443u16.to_be_bytes());
        assert_eq!(go(f).await.0, 5, "не подключилось — ошибка, а не «ок»");
        assert_eq!(go(vec![5, 3, 0, 1, 1, 2, 3, 4, 0, 53]).await.0, 7, "UDP ASSOCIATE — нет");
        let mut evil = vec![5, 1, 0, 3, 5];
        evil.extend(b"a b\0c");
        evil.extend(80u16.to_be_bytes());
        assert_eq!(go(evil).await.0, 4);
        let s = seen.lock().unwrap();
        assert_eq!(s[0], Dest { host: "abcd.onion".into(), port: 80 });
        assert_eq!(s[1], Dest { host: "93.184.216.34".into(), port: 443 });
        assert_eq!(s.len(), 3, "UDP и кривое имя до «Tor» не дошли");
    }
}
