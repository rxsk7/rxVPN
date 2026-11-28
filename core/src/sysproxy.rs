//! Системный прокси Windows: реестр Internet Settings + уведомление WinINet,
//! чтобы браузеры подхватили изменения сразу.
//! На других ОС — заглушки (там будет TUN).

/// Адреса, которые идут мимо прокси: localhost и домашние сети.
pub const BYPASS: &str = "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;<local>";

#[cfg(windows)]
mod imp {
    use super::BYPASS;
    use std::io;
    use winreg::enums::{HKEY_CURRENT_USER, KEY_READ, KEY_WRITE};
    use winreg::RegKey;

    const PATH: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    const GUARD: &str = "RxvpnProxyGuardV2";

    fn key(write: bool) -> io::Result<RegKey> {
        let flags = if write { KEY_READ | KEY_WRITE } else { KEY_READ };
        RegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags(PATH, flags)
    }

    pub fn enable(http_addr: &str) -> io::Result<()> {
        let k = key(true)?;
        set_proxy(&k, http_addr)
    }

    fn set_proxy(k: &RegKey, http_addr: &str) -> io::Result<()> {
        k.set_value("ProxyServer", &http_addr.to_string())?;
        k.set_value("ProxyOverride", &BYPASS.to_string())?;
        k.set_value("ProxyEnable", &1u32)?;
        refresh();
        Ok(())
    }

    pub fn enable_guarded(http_addr: &str) -> io::Result<()> {
        let k = key(true)?;
        // Write the marker first so a crash between registry writes can still be
        // recovered if Windows has already adopted this proxy.
        k.set_value(GUARD, &http_addr.to_string())?;
        set_proxy(&k, http_addr)
    }

    pub fn recover_guard() -> Option<String> {
        let k = key(false).ok()?;
        let address: String = k.get_value(GUARD).ok()?;
        let parsed: std::net::SocketAddrV4 = address.parse().ok()?;
        if parsed.ip().is_loopback() && parsed.port() != 0 && current().as_ref() == Some(&address) {
            Some(address)
        } else {
            None
        }
    }

    pub fn release_guard(address: &str) -> io::Result<()> {
        let k = key(true)?;
        if k.get_value::<String, _>(GUARD).ok().as_deref() == Some(address) {
            super::disable_if_current(address)?;
            match k.delete_value(GUARD) {
                Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
                _ => {}
            }
        }
        Ok(())
    }

    pub fn disable() -> io::Result<()> {
        let k = key(true)?;
        k.set_value("ProxyEnable", &0u32)?;
        refresh();
        Ok(())
    }

    /// Текущий прокси, если включён.
    pub fn current() -> Option<String> {
        let k = key(false).ok()?;
        let on: u32 = k.get_value("ProxyEnable").ok()?;
        if on == 0 {
            return None;
        }
        k.get_value::<String, _>("ProxyServer").ok()
    }

    #[cfg(test)]
    fn refresh() {} // Настройки тестового реестра не должны попасть в текущий сеанс Windows.

    #[cfg(not(test))]
    fn refresh() {
        use windows_sys::Win32::Networking::WinInet::{
            InternetSetOptionW, INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED,
        };
        unsafe {
            InternetSetOptionW(std::ptr::null(), INTERNET_OPTION_SETTINGS_CHANGED, std::ptr::null(), 0);
            InternetSetOptionW(std::ptr::null(), INTERNET_OPTION_REFRESH, std::ptr::null(), 0);
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use std::io;
    pub fn enable(_http_addr: &str) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            trs!("системный прокси пока только для Windows"),
        ))
    }
    pub fn disable() -> io::Result<()> {
        Ok(())
    }
    pub fn current() -> Option<String> {
        None
    }
    pub fn enable_guarded(http_addr: &str) -> io::Result<()> {
        enable(http_addr)
    }
    pub fn recover_guard() -> Option<String> {
        None
    }
    pub fn release_guard(_address: &str) -> io::Result<()> {
        Ok(())
    }
}

pub use imp::{current, disable, enable, enable_guarded, recover_guard, release_guard};

/// Release the proxy only while Windows still points to the address we set.
pub fn disable_if_current(address: &str) -> std::io::Result<bool> {
    if current().as_deref() != Some(address) {
        return Ok(false);
    }
    disable()?;
    Ok(true)
}

/// Если прошлый запуск упал и оставил прокси на наш порт — интернет у человека
/// не работает. При старте убираем такой "хвост".
pub fn cleanup_stale(our_addr: &str) {
    let _ = disable_if_current(our_addr);
}
