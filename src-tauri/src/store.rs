use crate::model::Data;
use std::path::Path;

#[cfg(windows)]
fn protect(input: &[u8], decrypt: bool) -> Result<Vec<u8>, String> {
    use windows_sys::Win32::{Foundation::LocalFree, Security::Cryptography::*};
    let source = CRYPT_INTEGER_BLOB { cbData: input.len() as u32, pbData: input.as_ptr() as *mut u8 };
    let mut output = CRYPT_INTEGER_BLOB { cbData: 0, pbData: std::ptr::null_mut() };
    let ok = unsafe {
        if decrypt { CryptUnprotectData(&source, std::ptr::null_mut(), std::ptr::null(), std::ptr::null_mut(), std::ptr::null(), CRYPTPROTECT_UI_FORBIDDEN, &mut output) }
        else { CryptProtectData(&source, std::ptr::null(), std::ptr::null(), std::ptr::null_mut(), std::ptr::null(), CRYPTPROTECT_UI_FORBIDDEN, &mut output) }
    };
    if ok == 0 { return Err("Не удалось открыть защищённые настройки Windows".into()); }
    let data = unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec() };
    unsafe { LocalFree(output.pbData as *mut _); }
    Ok(data)
}
#[cfg(not(windows))]
fn protect(input: &[u8], _: bool) -> Result<Vec<u8>, String> { Ok(input.to_vec()) }
pub fn load(path: &Path) -> Result<Data, String> {
    if !path.exists() { return Ok(Data::default()); }
    let bytes = std::fs::read(path).map_err(|_| "Не удалось прочитать настройки")?;
    serde_json::from_slice(&protect(&bytes, true)?).map_err(|_| "Повреждены настройки. Файл сохранён без изменений".into())
}
pub fn save(path: &Path, data: &Data) -> Result<(), String> {
    let bytes = protect(&serde_json::to_vec(data).map_err(|_| "Ошибка настроек")?, false)?;
    let temporary = path.with_extension("pending");
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)] { use std::os::unix::fs::OpenOptionsExt; opts.mode(0o600); }
    use std::io::Write;
    let mut file = opts.open(&temporary).map_err(|_| "Не удалось сохранить настройки")?;
    file.write_all(&bytes).and_then(|_| file.sync_all()).map_err(|_| "Не удалось сохранить настройки")?;
    drop(file);
    std::fs::rename(temporary, path).map_err(|_| "Не удалось заменить настройки".into())
}
