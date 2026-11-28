//! Проверка записи прокси и автозапуска в отдельной ветке реестра.

use std::process::Command;
use windows_sys::Win32::System::Registry::{RegOverridePredefKey, HKEY_CURRENT_USER};
use winreg::enums::{KEY_READ, KEY_WRITE};
use winreg::RegKey;

#[test]
fn windows_settings_roundtrip() {
    const CHILD: &str = "RXVPN_TEST_REGISTRY_CHILD";
    if std::env::var_os(CHILD).is_some() && std::env::args().any(|arg| arg == "--exact") {
        // В дочернем процессе выполняется только этот тест. HKCU подменяем до
        // вызова публичных функций, WinINet в unit-тестах не оповещает систему.
        check_registry();
        return;
    }
    let status = Command::new(std::env::current_exe().unwrap())
        .args(["registry_tests::windows_settings_roundtrip", "--exact"])
        .env(CHILD, "1")
        .status()
        .unwrap();
    assert!(status.success());
}

fn check_registry() {
    let parent = RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey_with_flags("Software", KEY_READ | KEY_WRITE)
        .unwrap();
    let name = format!("rxvpn-test-{}", crate::vps::plan::uuid_v4());
    let (root, _) = parent.create_subkey(&name).unwrap();
    for key in [
        r"Software\Microsoft\Windows\CurrentVersion\Run",
        r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
    ] {
        root.create_subkey(key).unwrap();
    }
    assert_eq!(
        unsafe { RegOverridePredefKey(HKEY_CURRENT_USER, root.raw_handle()) },
        0
    );
    let result = std::panic::catch_unwind(|| {
        autostart_roundtrip();
        system_proxy_roundtrip();
    });
    assert_eq!(
        unsafe { RegOverridePredefKey(HKEY_CURRENT_USER, std::ptr::null_mut()) },
        0
    );
    drop(root);
    parent.delete_subkey_all(&name).unwrap();
    if let Err(e) = result {
        std::panic::resume_unwind(e);
    }
}

fn autostart_roundtrip() {
    let line = r#""C:\rxvpn test\rxvpn.exe" --autostart"#;
    crate::winsys::set_autostart(true, line).unwrap();
    assert_eq!(crate::winsys::autostart_command().as_deref(), Some(line));
    crate::winsys::set_autostart(false, line).unwrap();
    assert_eq!(crate::winsys::autostart_command(), None);
    // повторное выключение — не ошибка
    crate::winsys::set_autostart(false, line).unwrap();
}

fn system_proxy_roundtrip() {
    use crate::sysproxy;
    sysproxy::enable("127.0.0.1:10901").unwrap();
    assert_eq!(sysproxy::current().as_deref(), Some("127.0.0.1:10901"));
    assert!(!sysproxy::disable_if_current("127.0.0.1:10902").unwrap());
    assert_eq!(sysproxy::current().as_deref(), Some("127.0.0.1:10901"));
    assert!(sysproxy::disable_if_current("127.0.0.1:10901").unwrap());
    assert_eq!(sysproxy::current(), None);
    sysproxy::enable("127.0.0.1:10901").unwrap();
    sysproxy::cleanup_stale("127.0.0.1:10901");
    assert_eq!(sysproxy::current(), None);

    sysproxy::enable("127.0.0.1:10901").unwrap();
    assert_eq!(sysproxy::recover_guard(), None);
    sysproxy::enable_guarded("127.0.0.1:10902").unwrap();
    assert_eq!(sysproxy::recover_guard().as_deref(), Some("127.0.0.1:10902"));
    sysproxy::enable("127.0.0.1:10903").unwrap();
    assert_eq!(sysproxy::recover_guard(), None);
    sysproxy::release_guard("127.0.0.1:10902").unwrap();
    assert_eq!(sysproxy::current().as_deref(), Some("127.0.0.1:10903"));
    sysproxy::enable_guarded("127.0.0.1:10902").unwrap();
    sysproxy::release_guard("127.0.0.1:10902").unwrap();
    assert_eq!(sysproxy::recover_guard(), None);
    assert_eq!(sysproxy::current(), None);
}
