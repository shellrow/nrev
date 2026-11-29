//! Connection-oriented DCE/RPC Endpoint Mapper v3 bind negotiation.
use super::{
    Evidence, Probe, ProbeConnection, ProbeContext, ProbeObservation, Result, Transport,
    validated_binary_observation,
};
use async_trait::async_trait;
use std::io;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

// RPC syntax identifiers in little-endian wire order, including major and minor versions.
const EPM_V3: [u8; 20] = [
    0x08, 0x83, 0xaf, 0xe1, 0x1f, 0x5d, 0xc9, 0x11, 0x91, 0xa4, 0x08, 0x00, 0x2b, 0x14, 0xa0, 0xfa,
    3, 0, 0, 0,
];
const NDR_V2: [u8; 20] = [
    0x04, 0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11, 0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60,
    2, 0, 0, 0,
];

fn bind_request(call_id: u32) -> [u8; 72] {
    let mut pdu = [0; 72];
    pdu[..10].copy_from_slice(&[5, 0, 11, 3, 0x10, 0, 0, 0, 72, 0]);
    pdu[12..16].copy_from_slice(&call_id.to_le_bytes());
    pdu[16..20].copy_from_slice(&[0, 16, 0, 16]); // 4096-byte transmit and receive limits.
    pdu[24] = 1; // One presentation context.
    pdu[30] = 1; // One transfer syntax.
    pdu[32..52].copy_from_slice(&EPM_V3);
    pdu[52..].copy_from_slice(&NDR_V2);
    pdu
}

fn bind_accepted(pdu: &[u8], call_id: u32) -> bool {
    if pdu.len() < 26
        || pdu[..3] != [5, 0, 12]
        || pdu[3] & 3 != 3
        || pdu[4..8] != [0x10, 0, 0, 0]
        || usize::from(u16::from_le_bytes([pdu[8], pdu[9]])) != pdu.len()
        || pdu[10..12] != [0; 2]
        || pdu[12..16] != call_id.to_le_bytes()
    {
        return false;
    }
    let address_len = usize::from(u16::from_le_bytes([pdu[24], pdu[25]]));
    let end = 26 + address_len;
    let Some(address) = pdu.get(26..end) else {
        return false;
    };
    if !address.is_empty() && std::ffi::CStr::from_bytes_with_nul(address).is_err() {
        return false;
    }
    let Some(result) = pdu.get(end.next_multiple_of(4)..) else {
        return false;
    };
    result.len() == 28
        && result[0] == 1
        && result[4..8] == [0; 4] // Acceptance, no rejection reason.
        && result[8..] == NDR_V2
}

pub(super) struct RpcProbe;

#[async_trait]
impl Probe for RpcProbe {
    fn id(&self) -> &'static str {
        "rpc-epm"
    }
    fn summary(&self) -> &'static str {
        "Negotiate the DCE/RPC Endpoint Mapper presentation context"
    }
    fn transport(&self) -> Transport {
        Transport::Tcp
    }
    fn default_ports(&self) -> &'static [u16] {
        &[135]
    }

    async fn execute(
        &self,
        connection: ProbeConnection,
        context: ProbeContext<'_>,
    ) -> Result<ProbeObservation> {
        let ProbeConnection::Tcp(mut stream) = connection else {
            return Err(io::Error::other("DCE/RPC negotiation requires TCP").into());
        };
        let call_id = rand::random::<u32>();
        let pdu = timeout(context.timeout, async {
            stream.write_all(&bind_request(call_id)).await?;
            let mut header = [0; 16];
            stream.read_exact(&mut header).await?;
            let length = usize::from(u16::from_le_bytes([header[8], header[9]]));
            if !(16..=4096).contains(&length) || header[..2] != [5, 0] {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid RPC fragment",
                ));
            }
            let mut pdu = vec![0; length];
            pdu[..16].copy_from_slice(&header);
            stream.read_exact(&mut pdu[16..]).await?;
            Ok(pdu)
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "RPC bind timed out"))??;
        let valid = bind_accepted(&pdu, call_id);
        let evidence = if valid {
            vec![Evidence {
                key: "rpc_interface".into(),
                value: "epmapper/3.0".into(),
            }]
        } else {
            Vec::new()
        };
        Ok(validated_binary_observation(
            self.id(),
            "dcerpc",
            pdu,
            valid,
            evidence,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepted_bind_requires_a_complete_correlated_result() {
        let id = 42;
        let mut ack = vec![0; 60];
        ack[..16].copy_from_slice(&bind_request(id)[..16]);
        ack[2] = 12;
        ack[8] = 60;
        ack[24] = 4;
        ack[26..30].copy_from_slice(b"135\0");
        ack[32] = 1;
        ack[40..].copy_from_slice(&NDR_V2);
        assert!(bind_accepted(&ack, id));
        assert!(!bind_accepted(&ack, id + 1));
        for len in 0..ack.len() {
            assert!(!bind_accepted(&ack[..len], id));
        }
        for position in [2, 3, 4, 8, 10, 24, 29, 32, 36, 40, 59] {
            let mut invalid = ack.clone();
            invalid[position] ^= 1;
            assert!(!bind_accepted(&invalid, id), "{position}");
        }
    }
}
