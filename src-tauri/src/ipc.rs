use crate::model::*;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
pub const PIPE: &str = r"\\.\pipe\Relay.Control.v1";
pub async fn read<T: serde::de::DeserializeOwned, R: AsyncRead + Unpin>(stream: &mut R) -> Result<T, String> {
    let length = stream.read_u32_le().await.map_err(|_| "Служба закрыла соединение")? as usize;
    if length > 4 * 1024 * 1024 { return Err("Слишком большой запрос".into()); }
    let mut bytes = vec![0; length];
    stream.read_exact(&mut bytes).await.map_err(|_| "Неполный запрос")?;
    serde_json::from_slice(&bytes).map_err(|_| "Некорректный запрос".into())
}
pub async fn write<T: serde::Serialize, W: AsyncWrite + Unpin>(stream: &mut W, value: &T) -> Result<(), String> {
    let bytes = serde_json::to_vec(value).map_err(|_| "Ошибка запроса")?;
    stream.write_u32_le(bytes.len() as u32).await.map_err(|_| "Нет связи со службой")?;
    stream.write_all(&bytes).await.map_err(|_| "Нет связи со службой")?;
    stream.flush().await.map_err(|_| "Нет связи со службой".into())
}
pub async fn call(request: Request) -> Result<Status, String> {
    #[cfg(windows)] {
        use tokio::net::windows::named_pipe::ClientOptions;
        let operation = async {
            let mut stream = None;
            for _ in 0..20 {
                match ClientOptions::new().open(PIPE) {
                    Ok(pipe) => { stream = Some(pipe); break; },
                    Err(e) if e.raw_os_error() == Some(231) => tokio::time::sleep(std::time::Duration::from_millis(50)).await,
                    Err(_) => return Err("Служба Relay недоступна".into()),
                }
            }
            let mut pipe = stream.ok_or("Служба занята")?;
            write(&mut pipe, &request).await?;
            let reply: Reply = read(&mut pipe).await?;
            if let Some(error) = reply.error { return Err(error); }
            Ok(reply.status)
        };
        tokio::time::timeout(std::time::Duration::from_secs(60), operation).await.map_err(|_| "Истекло время ожидания службы".to_string())?
    }
    #[cfg(not(windows))] { let _ = request; Err("VPN-служба доступна только в Windows".into()) }
}
