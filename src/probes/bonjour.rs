//! Legacy-unicast DNS-SD metadata for an observed SSH service on the local link.
use crate::{
    config::ScanConfig,
    model::{EndpointResult, EndpointState, Evidence, Transport},
    transport::{Connector, ProbeConnection, resolve_interface},
};
use simple_dns::{CLASS, Name, Packet, PacketFlag, QCLASS, QTYPE, RCODE, TYPE, rdata::RData};
use std::{collections::BTreeMap, net::IpAddr, time::Duration};

const QUESTION: &[u8] = b"\x04_ssh\x04_tcp\x05local\x00\x00\x0c\x00\x01";

pub(crate) async fn collect<C: Connector>(
    endpoints: &mut BTreeMap<u16, EndpointResult>,
    address: IpAddr,
    config: &ScanConfig,
    connector: &C,
) {
    if !endpoints.values().any(|e| {
        e.state == EndpointState::Open && e.observations.iter().any(|o| o.probe_id == "ssh")
    }) {
        return;
    }
    let Ok(interface) = resolve_interface(config.interface.as_deref()) else {
        return;
    };
    let on_link = match address {
        IpAddr::V4(ip) => interface.ipv4.iter().any(|n| {
            n.prefix_len() > 0 && n.contains(&ip) && (n.prefix_len() >= 31 || ip != n.broadcast())
        }),
        IpAddr::V6(ip) => interface
            .ipv6
            .iter()
            .any(|n| n.prefix_len() > 0 && n.contains(&ip)),
    };
    if !on_link || address.is_multicast() {
        return;
    }
    let budget = config.probe_timeout.min(Duration::from_millis(350));
    let exchange = async {
        let connection = connector
            .connect(
                address,
                5353,
                Transport::Udp,
                budget,
                Some(&interface.name),
                None,
            )
            .await
            .ok()?;
        let ProbeConnection::Udp(socket) = connection.connection else {
            return None;
        };
        let id = rand::random::<u16>();
        let mut query = vec![0; 12];
        query[..2].copy_from_slice(&id.to_be_bytes());
        query[5] = 1;
        query.extend_from_slice(QUESTION);
        socket.send(&query).await.ok()?;
        let mut buf = [0u8; 4097];
        let len = socket.recv(&mut buf).await.ok()?;
        ssh_build_major(&buf[..len], id, address)
    };
    if let Ok(Some((port, major))) = tokio::time::timeout(budget, exchange).await
        && let Some(ep) = endpoints
            .get_mut(&port)
            .filter(|e| e.state == EndpointState::Open)
        && let Some(ssh) = ep.observations.iter_mut().find(|o| o.probe_id == "ssh")
    {
        ssh.evidence.push(Evidence {
            key: "bonjour_ssh_osxvers".into(),
            value: major.to_string(),
        });
    }
}

fn ssh_build_major(raw: &[u8], id: u16, address: IpAddr) -> Option<(u16, u8)> {
    if !(12..=4096).contains(&raw.len())
        || raw[4..6] != [0, 1]
        || raw[6..12]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&count| usize::from(u16::from_be_bytes(count)))
            .sum::<usize>()
            > 64
    {
        return None;
    }
    let packet = Packet::parse(raw).ok()?;
    let service = Name::new_unchecked("_ssh._tcp.local");
    let question = packet.questions.first()?;
    if packet.id() != id
        || !packet.has_flags(PacketFlag::RESPONSE | PacketFlag::AUTHORITATIVE_ANSWER)
        || packet.has_flags(PacketFlag::TRUNCATION)
        || packet.rcode() != RCODE::NoError
        || packet.opcode() != simple_dns::OPCODE::StandardQuery
        || question.qname != service
        || question.qtype != QTYPE::TYPE(TYPE::PTR)
        || question.qclass != QCLASS::CLASS(CLASS::IN)
    {
        return None;
    }
    let records = || {
        packet
            .answers
            .iter()
            .chain(&packet.additional_records)
            .filter(|r| r.class == CLASS::IN && r.ttl > 0)
    };
    let mut answers = packet.answers.iter().filter_map(|r| match &r.rdata {
        RData::PTR(ptr) if r.name == service && r.ttl > 0 && r.class == CLASS::IN => Some(&ptr.0),
        _ => None,
    });
    let instance = answers.next()?;
    if answers.any(|other| other != instance)
        || instance.get_labels().len() != 4
        || !instance.is_subdomain_of(&service)
    {
        return None;
    }
    let mut services = records().filter_map(|r| match &r.rdata {
        RData::SRV(s) if &r.name == instance => Some(s),
        _ => None,
    });
    let srv = services.next()?;
    if services.any(|other| other != srv)
        || !records().any(|r| {
            r.name == srv.target
                && match (&r.rdata, address) {
                    (RData::A(a), IpAddr::V4(ip)) => a.address == u32::from(ip),
                    (RData::AAAA(a), IpAddr::V6(ip)) => a.address == u128::from(ip),
                    _ => false,
                }
        })
    {
        return None;
    }
    let suffix = Name::new_unchecked("_device-info._tcp.local");
    let mut labels = instance.get_labels()[..1].to_vec();
    labels.extend_from_slice(suffix.get_labels());
    let device = Name::new_with_labels(&labels);
    let mut majors = records()
        .filter_map(|r| match &r.rdata {
            RData::TXT(txt) if r.name == device => Some(txt),
            _ => None,
        })
        .flat_map(|txt| txt.iter_raw())
        .filter(|(key, _)| key.eq_ignore_ascii_case(b"osxvers"));
    let value = majors.next()?.1?;
    let major = std::str::from_utf8(value).ok()?.parse::<u8>().ok()?;
    (majors.next().is_none() && major.to_string().as_bytes() == value).then_some((srv.port, major))
}

#[cfg(test)]
mod tests {
    use super::*;
    use simple_dns::{
        Question, ResourceRecord,
        rdata::{A, PTR, SRV, TXT},
    };

    fn reply() -> Packet<'static> {
        let name = Name::new_unchecked;
        let service = name("_ssh._tcp.local");
        let instance = name(r"Studio\.音._ssh._tcp.local");
        let target = name("studio.local");
        let mut packet = Packet::new_reply(19);
        packet.set_flags(PacketFlag::AUTHORITATIVE_ANSWER);
        packet.questions.push(Question::new(
            service.clone(),
            TYPE::PTR.into(),
            CLASS::IN.into(),
            false,
        ));
        let record = |owner, data| ResourceRecord::new(owner, CLASS::IN, 10, data);
        packet
            .answers
            .push(record(service, RData::PTR(PTR(instance.clone()))));
        let srv = SRV {
            priority: 0,
            weight: 0,
            port: 2222,
            target: target.clone(),
        };
        packet
            .additional_records
            .push(record(instance, RData::SRV(srv)));
        packet.additional_records.push(record(
            target,
            RData::A(A {
                address: 0xc0000201,
            }),
        ));
        let mut txt = TXT::new();
        txt.add_string("osxvers=25").unwrap();
        packet.additional_records.push(record(
            name(r"Studio\.音._device-info._tcp.local"),
            RData::TXT(txt),
        ));
        packet
    }

    #[test]
    fn build_is_bound_to_the_address_instance_and_transaction() {
        let ip = "192.0.2.1".parse().unwrap();
        let encode = |p: &Packet<'_>| p.build_bytes_vec_compressed().unwrap();
        let raw = encode(&reply());
        assert_eq!(ssh_build_major(&raw, 19, ip), Some((2222, 25)));
        assert_eq!(ssh_build_major(&raw, 20, ip), None);
        assert_eq!(
            ssh_build_major(&raw, 19, "192.0.2.2".parse().unwrap()),
            None
        );
        assert_eq!(ssh_build_major(&raw[..raw.len() - 1], 19, ip), None);
        for mode in 0..6 {
            let mut p = reply();
            match mode {
                0 => {
                    p.additional_records[2].name =
                        Name::new_unchecked("other._device-info._tcp.local")
                }
                1 => p.additional_records.push(p.additional_records[2].clone()),
                2 => p.additional_records[1].ttl = 0,
                3 => p.set_flags(PacketFlag::TRUNCATION),
                4 => p.questions[0].qtype = TYPE::AAAA.into(),
                _ => p.answers[0].class = CLASS::CH,
            }
            assert_eq!(ssh_build_major(&encode(&p), 19, ip), None);
        }
    }
}
