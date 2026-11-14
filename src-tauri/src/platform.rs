use std::path::Path;
#[cfg(windows)]
pub fn autostart(enabled: bool) -> Result<(), String> {
    use winreg::{enums::*, RegKey};
    let (key, _) = RegKey::predef(HKEY_CURRENT_USER).create_subkey(r"Software\Microsoft\Windows\CurrentVersion\Run").map_err(|_| "Недоступен автозапуск Windows")?;
    if enabled {
        let exe = std::env::current_exe().map_err(|_| "Не найден путь приложения")?;
        key.set_value("Relay", &format!("\"{}\"", exe.display())).map_err(|_| "Не удалось включить автозапуск")?;
    } else if let Err(e) = key.delete_value("Relay") { if e.kind() != std::io::ErrorKind::NotFound { return Err("Не удалось отключить автозапуск".into()); } }
    Ok(())
}
#[cfg(not(windows))]
pub fn autostart(_: bool) -> Result<(), String> { Err("Автозапуск доступен в Windows".into()) }
#[cfg(windows)]
pub fn install_service(exe: &Path) -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::process::CommandExt;
    use windows_sys::Win32::UI::{Shell::ShellExecuteW, WindowsAndMessaging::SW_HIDE};
    let output = std::process::Command::new("whoami.exe").creation_flags(0x08000000).args(["/user", "/fo", "csv", "/nh"]).output().map_err(|_| "Не удалось определить пользователя Windows")?;
    let text = String::from_utf8_lossy(&output.stdout);
    let sid = text.split(',').last().unwrap_or("").trim().trim_matches('"');
    if !sid.starts_with("S-1-5-") || !sid.bytes().all(|c| c.is_ascii_digit() || c == b'S' || c == b'-') { return Err("Не удалось определить SID пользователя".into()); }
    let wide = |s: &std::ffi::OsStr| s.encode_wide().chain(Some(0)).collect::<Vec<_>>();
    let verb = wide(std::ffi::OsStr::new("runas")); let file = wide(exe.as_os_str());
    let args = wide(std::ffi::OsStr::new(&format!("--install {sid}")));
    let result = unsafe { ShellExecuteW(std::ptr::null_mut(), verb.as_ptr(), file.as_ptr(), args.as_ptr(), std::ptr::null(), SW_HIDE) };
    if result as isize <= 32 { return Err("Установка службы отменена или недоступна".into()); }
    Ok(())
}
#[cfg(not(windows))]
pub fn install_service(_: &Path) -> Result<(), String> { Err("Установка службы доступна в Windows".into()) }
