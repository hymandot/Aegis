use crate::db::Store;
use crate::model::{valid_id, Sample, TELEMETRY_BYTES};
use crate::transport::{open_peer, Security};
use std::sync::Arc;
use std::{
    io::{self, ErrorKind},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpListener,
    sync::Semaphore,
    time::timeout,
};

const PACKET_MAX: usize = TELEMETRY_BYTES + 96;

fn invalid() -> io::Error {
    io::Error::new(ErrorKind::InvalidData, "invalid MQTT packet")
}

async fn packet<Stream: AsyncRead + Unpin>(stream: &mut Stream) -> io::Result<(u8, Vec<u8>)> {
    let header = stream.read_u8().await?;
    let mut length = 0;
    for index in 0..4 {
        let byte = stream.read_u8().await?;
        length |= usize::from(byte & 0x7f) << (7 * index);
        if length > PACKET_MAX {
            return Err(invalid());
        }
        if byte & 0x80 == 0 {
            if index != 0 && byte == 0 {
                return Err(invalid());
            }
            let mut body = vec![0; length];
            stream.read_exact(&mut body).await?;
            return Ok((header, body));
        }
    }
    Err(invalid())
}

fn field<'a>(input: &mut &'a [u8]) -> io::Result<&'a str> {
    let (length, rest) = input.split_at_checked(2).ok_or_else(invalid)?;
    let (value, remainder) = rest
        .split_at_checked(usize::from(u16::from_be_bytes([length[0], length[1]])))
        .ok_or_else(invalid)?;
    *input = remainder;
    let value = std::str::from_utf8(value).map_err(|_| invalid())?;
    if value.contains('\0') {
        return Err(invalid());
    }
    Ok(value)
}

fn connect(mut input: &[u8]) -> io::Result<(&str, &str, u64)> {
    if field(&mut input)? != "MQTT" {
        return Err(invalid());
    }
    let (settings, mut input) = input.split_at_checked(4).ok_or_else(invalid)?;
    if settings[0] != 4 || settings[1] != 0xc2 {
        return Err(invalid());
    }
    let keepalive = u64::from(u16::from_be_bytes([settings[2], settings[3]])).clamp(5, 120);
    let id = field(&mut input)?;
    let username = field(&mut input)?;
    let password = field(&mut input)?;
    if !valid_id(id) || id != username || !input.is_empty() {
        return Err(invalid());
    }
    Ok((id, password, keepalive))
}

fn publish<'a>(mut input: &'a [u8], expected_topic: &str) -> io::Result<([u8; 2], &'a [u8])> {
    if field(&mut input)? != expected_topic {
        return Err(invalid());
    }
    let (nonce, payload) = input.split_at_checked(2).ok_or_else(invalid)?;
    if nonce == [0, 0] || payload.len() > TELEMETRY_BYTES {
        return Err(invalid());
    }
    Ok(([nonce[0], nonce[1]], payload))
}

pub async fn connection<Stream: AsyncRead + AsyncWrite + Unpin>(
    mut stream: Stream,
    store: Store,
    peer: Option<String>,
) -> io::Result<()> {
    let (header, bytes) = timeout(Duration::from_secs(8), packet(&mut stream)).await??;
    if header != 0x10 {
        return Err(invalid());
    }
    let (id, password, keepalive) = connect(&bytes)?;
    let session = match store
        .device_session(id.to_string(), password.to_string(), peer)
        .await
    {
        Ok(session) => session,
        Err(crate::model::Fault::Unauthorized) => {
            stream.write_all(&[0x20, 2, 0, 4]).await?;
            return Ok(());
        }
        Err(_) => {
            stream.write_all(&[0x20, 2, 0, 3]).await?;
            return Ok(());
        }
    };
    stream.write_all(&[0x20, 2, 0, 0]).await?;
    let topic = format!("aegis/{id}/telemetry");
    let wait = Duration::from_secs(keepalive + keepalive / 2);
    loop {
        let (header, body) = timeout(wait, packet(&mut stream)).await??;
        match (header, body.as_slice()) {
            (0xe0, []) => return Ok(()),
            (0xc0, []) => timeout(Duration::from_secs(5), stream.write_all(&[0xd0, 0])).await??,
            (0x32 | 0x3a, body) => {
                let ([first, second], payload) = publish(body, &topic)?;
                let sample: Sample = serde_json::from_slice(payload).map_err(|_| invalid())?;
                store
                    .ingest(session.clone(), sample)
                    .await
                    .map_err(io::Error::other)?;
                timeout(
                    Duration::from_secs(5),
                    stream.write_all(&[0x40, 2, first, second]),
                )
                .await??;
            }
            _ => return Err(invalid()),
        }
    }
}

pub async fn serve(listener: TcpListener, store: Store, security: Security) -> io::Result<()> {
    let slots = Arc::new(Semaphore::new(1024));
    loop {
        let (socket, _) = listener.accept().await?;
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            continue;
        };
        let store = store.clone();
        let security = security.clone();
        tokio::spawn(async move {
            let _slot = slot;
            if let Ok((stream, peer)) = open_peer(socket, &security).await {
                let _ = connection(stream, store, peer).await;
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn parsers_reject_or_parse_arbitrary_bounded_packets(packet in proptest::collection::vec(any::<u8>(), 0..4096)) {
            let _ = connect(&packet);
            let _ = publish(&packet, "aegis/device/telemetry");
        }
    }
}
