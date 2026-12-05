//! Bounded Unix transport for the vault-backed subset of RFC 9987.

use std::{future::Future, io, num::NonZeroUsize, sync::Arc, time::Duration};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    sync::Semaphore,
    task::JoinSet,
    time::timeout,
};
use zeroize::Zeroizing;

const FAILURE: u8 = 5;
const SUCCESS: u8 = 6;
const REQUEST_IDENTITIES: u8 = 11;
const IDENTITIES_ANSWER: u8 = 12;
const SIGN_REQUEST: u8 = 13;
const SIGN_RESPONSE: u8 = 14;
const REMOVE_ALL_IDENTITIES: u8 = 19;

pub(crate) const RSA_SHA2_256: u32 = 2;
pub(crate) const RSA_SHA2_512: u32 = 4;

/// An advertised identity. The blob uses the standard SSH public-key encoding.
pub struct Identity {
    pub key_blob: Vec<u8>,
    pub comment: String,
}

/// A request to sign data with a loaded public credential.
pub struct SignRequest<'a> {
    pub key_blob: &'a [u8],
    pub data: &'a [u8],
    pub flags: u32,
}

/// Application policy for keys and signatures. An error maps to agent failure.
/// Signing cancellation must leave the backend in a consistent state.
pub trait Backend: Send + Sync + 'static {
    fn identities(&self) -> impl Future<Output = io::Result<Vec<Identity>>> + Send;
    /// Return a standard SSH signature blob, without the agent's outer string.
    fn sign(&self, request: SignRequest<'_>) -> impl Future<Output = io::Result<Vec<u8>>> + Send;
    fn remove_all(&self) -> impl Future<Output = io::Result<()>> + Send {
        std::future::ready(Err(io::Error::from(io::ErrorKind::Unsupported)))
    }
}

/// Limits for the agent listener. A frame size excludes its length prefix.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_frame: NonZeroUsize,
    pub connections: NonZeroUsize,
    pub sign_requests: NonZeroUsize,
    /// Time a connection may wait between requests.
    pub idle_timeout: Duration,
    /// Time to finish reading a started frame or write a response.
    pub io_timeout: Duration,
    pub backend_timeout: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_frame: NonZeroUsize::new(256 * 1024).unwrap_or(NonZeroUsize::MIN),
            connections: NonZeroUsize::new(64).unwrap_or(NonZeroUsize::MIN),
            sign_requests: NonZeroUsize::new(8).unwrap_or(NonZeroUsize::MIN),
            idle_timeout: Duration::from_secs(5 * 60),
            io_timeout: Duration::from_secs(60),
            backend_timeout: Duration::from_secs(180),
        }
    }
}

/// Serve an already-bound Unix listener. Dropping this future ends all sessions.
/// The caller owns the socket path, permissions, and cleanup.
pub async fn serve(
    listener: UnixListener,
    backend: impl Backend,
    limits: Limits,
) -> io::Result<()> {
    if u32::try_from(limits.max_frame.get()).is_err()
        || limits.sign_requests.get() > Semaphore::MAX_PERMITS
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid SSH agent limits",
        ));
    }
    let backend = Arc::new(backend);
    let sign_slots = Arc::new(Semaphore::new(limits.sign_requests.get()));
    let mut sessions = JoinSet::new();
    loop {
        tokio::select! {
            Some(result) = sessions.join_next(), if !sessions.is_empty() => {
                if let Err(error) = result {
                    tracing::warn!(%error, "SSH agent session task failed");
                }
            }
            incoming = listener.accept(), if sessions.len() < limits.connections.get() => {
                let (stream, _) = incoming?;
                let backend = Arc::clone(&backend);
                let sign_slots = Arc::clone(&sign_slots);
                sessions.spawn(async move {
                    if let Err(error) = serve_connection(stream, &*backend, &sign_slots, limits).await {
                        tracing::debug!(kind = ?error.kind(), "SSH agent connection closed");
                    }
                });
            }
        }
    }
}

enum Request<'a> {
    List,
    Sign(SignRequest<'a>),
    RemoveAll,
    Unsupported,
}

fn decode(frame: &[u8]) -> io::Result<Request<'_>> {
    let (&kind, mut remaining) = frame.split_first().ok_or_else(invalid_frame)?;
    match kind {
        REQUEST_IDENTITIES if remaining.is_empty() => Ok(Request::List),
        REMOVE_ALL_IDENTITIES if remaining.is_empty() => Ok(Request::RemoveAll),
        SIGN_REQUEST => {
            let key_blob = take_string(&mut remaining)?;
            let data = take_string(&mut remaining)?;
            let flags = remaining.try_into().map_err(|_| invalid_frame())?;
            Ok(Request::Sign(SignRequest {
                key_blob,
                data,
                flags: u32::from_be_bytes(flags),
            }))
        }
        REQUEST_IDENTITIES | REMOVE_ALL_IDENTITIES => Err(invalid_frame()),
        _ => Ok(Request::Unsupported),
    }
}

fn take_string<'a>(bytes: &mut &'a [u8]) -> io::Result<&'a [u8]> {
    let (size, tail) = bytes.split_at_checked(4).ok_or_else(invalid_frame)?;
    let size = u32::from_be_bytes(size.try_into().map_err(|_| invalid_frame())?);
    let (field, tail) = tail
        .split_at_checked(size as usize)
        .ok_or_else(invalid_frame)?;
    *bytes = tail;
    Ok(field)
}

fn invalid_frame() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid SSH agent frame")
}

fn frame_length(header: [u8; 4], max_frame: usize) -> io::Result<usize> {
    let length = u32::from_be_bytes(header) as usize;
    if length == 0 || length > max_frame {
        return Err(invalid_frame());
    }
    Ok(length)
}

/// Exercise the incoming length check and request decoder without a socket.
#[doc(hidden)]
pub fn fuzz_request_frame(input: &[u8]) {
    if let Some((header, body)) = input.split_first_chunk::<4>()
        && let Ok(length) = frame_length(*header, Limits::default().max_frame.get())
        && let Some(frame) = body.get(..length)
    {
        std::hint::black_box(decode(frame)).ok();
    }
}

async fn serve_connection(
    mut stream: UnixStream,
    backend: &impl Backend,
    sign_slots: &Semaphore,
    limits: Limits,
) -> io::Result<()> {
    loop {
        let mut header = [0; 4];
        if timeout(limits.idle_timeout, stream.read(&mut header[..1])).await?? == 0 {
            return Ok(());
        }
        let frame = timeout(limits.io_timeout, async {
            stream.read_exact(&mut header[1..]).await?;
            let length = frame_length(header, limits.max_frame.get())?;
            let mut frame = Zeroizing::new(vec![0; length]);
            stream.read_exact(&mut frame).await?;
            Ok::<_, io::Error>(frame)
        })
        .await??;
        let request = decode(&frame)?;
        let response = timeout(
            limits.backend_timeout,
            dispatch(request, backend, sign_slots, limits.max_frame.get()),
        )
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or_else(|| vec![FAILURE]);
        drop(frame);
        let length = u32::try_from(response.len()).map_err(|_| invalid_frame())?;
        timeout(limits.io_timeout, async {
            stream.write_u32(length).await?;
            stream.write_all(&response).await
        })
        .await??;
    }
}

async fn dispatch(
    request: Request<'_>,
    backend: &impl Backend,
    sign_slots: &Semaphore,
    max_frame: usize,
) -> io::Result<Vec<u8>> {
    match request {
        Request::List => {
            let items = backend.identities().await?;
            let count = u32::try_from(items.len()).map_err(|_| invalid_frame())?;
            let mut response = vec![IDENTITIES_ANSWER];
            response.extend_from_slice(&count.to_be_bytes());
            if response.len() > max_frame {
                return Err(invalid_frame());
            }
            for item in items {
                put_string(&mut response, &item.key_blob, max_frame)?;
                put_string(&mut response, item.comment.as_bytes(), max_frame)?;
            }
            Ok(response)
        }
        Request::Sign(request) => {
            let _permit = sign_slots
                .try_acquire()
                .map_err(|_| io::Error::from(io::ErrorKind::WouldBlock))?;
            let signature = backend.sign(request).await?;
            let mut response = vec![SIGN_RESPONSE];
            put_string(&mut response, &signature, max_frame)?;
            Ok(response)
        }
        Request::RemoveAll => {
            backend.remove_all().await?;
            Ok(vec![SUCCESS])
        }
        Request::Unsupported => Ok(vec![FAILURE]),
    }
}

fn put_string(response: &mut Vec<u8>, field: &[u8], max_frame: usize) -> io::Result<()> {
    let length = u32::try_from(field.len()).map_err(|_| invalid_frame())?;
    if response.len().saturating_add(4).saturating_add(field.len()) > max_frame {
        return Err(invalid_frame());
    }
    response.extend_from_slice(&length.to_be_bytes());
    response.extend_from_slice(field);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn idle_connection_survives_but_partial_frame_times_out() {
        struct EmptyAgent;

        impl Backend for EmptyAgent {
            async fn identities(&self) -> io::Result<Vec<Identity>> {
                Ok(Vec::new())
            }

            async fn sign(&self, _: SignRequest<'_>) -> io::Result<Vec<u8>> {
                Err(invalid_frame())
            }
        }

        async fn list(stream: &mut UnixStream) {
            stream
                .write_all(&[0, 0, 0, 1, REQUEST_IDENTITIES])
                .await
                .unwrap();
            let mut reply = [0; 9];
            stream.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply, [0, 0, 0, 5, IDENTITIES_ANSWER, 0, 0, 0, 0]);
        }

        let (mut client, server) = UnixStream::pair().unwrap();
        let limits = Limits {
            io_timeout: Duration::from_secs(1),
            ..Limits::default()
        };
        let task = tokio::spawn(async move {
            serve_connection(server, &EmptyAgent, &Semaphore::new(1), limits).await
        });
        list(&mut client).await;
        tokio::time::advance(limits.io_timeout * 2).await;
        list(&mut client).await;

        client
            .write_all(&[0, 0, 0, 2, REQUEST_IDENTITIES])
            .await
            .unwrap();
        assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        assert_eq!(
            task.await.unwrap().unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
    }

    #[test]
    fn decodes_sign_fields_and_requires_complete_payload() {
        let mut payload = vec![SIGN_REQUEST];
        put_string(&mut payload, b"public key", 256).unwrap();
        put_string(&mut payload, b"message", 256).unwrap();
        payload.extend_from_slice(&RSA_SHA2_256.to_be_bytes());

        let Request::Sign(request) = decode(&payload).unwrap() else {
            panic!("expected sign request");
        };
        assert_eq!(request.key_blob, b"public key");
        assert_eq!(request.data, b"message");
        assert_eq!(request.flags, RSA_SHA2_256);
        for n in 0..payload.len() {
            assert!(
                decode(&payload[..n]).is_err(),
                "accepted prefix of length {n}"
            );
        }
        payload.push(0);
        assert!(decode(&payload).is_err());
    }

    #[test]
    fn response_field_respects_frame_limit() {
        let mut reply = vec![SIGN_RESPONSE];
        put_string(&mut reply, b"signature", 14).unwrap();
        assert_eq!(reply.len(), 14);
        assert!(put_string(&mut reply, b"", 14).is_err());
        assert_eq!(reply.len(), 14);
    }
}
