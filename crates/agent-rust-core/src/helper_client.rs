use agent_rust_helper::{
    decode_frame, encode_request, Operation, Request, Response, MAX_RESPONSE_BYTES,
};
use std::{
    io,
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
};

#[derive(Debug, thiserror::Error)]
pub enum HelperClientError {
    #[error("helper I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("helper framing error: {0}")]
    Frame(#[from] agent_rust_helper::FrameError),
    #[error("helper returned an error: {0:?}")]
    Remote(agent_rust_helper::ErrorValue),
}

#[derive(Clone, Debug)]
pub struct HelperClient {
    socket: PathBuf,
    timeout: Duration,
}

impl HelperClient {
    pub fn new(socket: impl AsRef<Path>, timeout: Duration) -> Self {
        Self {
            socket: socket.as_ref().to_owned(),
            timeout,
        }
    }
    pub async fn call(&self, operation: Operation) -> Result<Response, HelperClientError> {
        self.call_with_timeout(operation, self.timeout).await
    }
    pub async fn call_with_timeout(
        &self,
        operation: Operation,
        timeout: Duration,
    ) -> Result<Response, HelperClientError> {
        let mut stream = tokio::time::timeout(timeout, UnixStream::connect(&self.socket))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "helper connect timed out"))??;
        let request = encode_request(&Request { operation })?;
        tokio::time::timeout(timeout, stream.write_all(&request))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "helper request timed out"))??;
        let mut prefix = [0; 4];
        tokio::time::timeout(timeout, stream.read_exact(&mut prefix))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "helper response timed out"))??;
        let length = u32::from_be_bytes(prefix) as usize;
        if length > MAX_RESPONSE_BYTES {
            return Err(agent_rust_helper::FrameError::DeclaredBodyTooLarge {
                length,
                limit: MAX_RESPONSE_BYTES,
            }
            .into());
        }
        let mut body = vec![0; length];
        tokio::time::timeout(timeout, stream.read_exact(&mut body))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "helper response timed out"))??;
        let response: Response = decode_frame(
            &[prefix.as_slice(), body.as_slice()].concat(),
            MAX_RESPONSE_BYTES,
        )?;
        if let Some(error) = response.error.clone() {
            return Err(HelperClientError::Remote(error));
        }
        Ok(response)
    }
}
