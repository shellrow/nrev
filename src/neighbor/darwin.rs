//! Read complete IPv4 link-layer entries for one macOS interface.
use netdev::MacAddr;
use std::{collections::HashMap, mem::size_of, net::Ipv4Addr, ptr};

pub(super) fn arp_cache(index: u32) -> HashMap<Ipv4Addr, MacAddr> {
    let mut mib = [
        libc::CTL_NET,
        libc::PF_ROUTE,
        0,
        libc::AF_INET,
        libc::NET_RT_FLAGS,
        libc::RTF_LLINFO,
    ];
    let mut length = 0;
    // SAFETY: the MIB selects a read-only routing snapshot. A null output queries its size.
    if unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            6,
            ptr::null_mut(),
            &mut length,
            ptr::null_mut(),
            0,
        )
    } != 0
        || !(1..=8 * 1024 * 1024).contains(&length)
    {
        return HashMap::new();
    }
    let mut buffer = vec![0u8; length];
    // SAFETY: the output is writable for the input value of length. No new value is supplied.
    if unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            6,
            buffer.as_mut_ptr().cast(),
            &mut length,
            ptr::null_mut(),
            0,
        )
    } != 0
    {
        return HashMap::new();
    }
    let mut entries = HashMap::new();
    let mut data = &buffer[..length];
    while data.len() >= size_of::<libc::rt_msghdr>() {
        // SAFETY: the byte slice contains a full integer-only header, possibly unaligned.
        let header = unsafe { data.as_ptr().cast::<libc::rt_msghdr>().read_unaligned() };
        let len = usize::from(header.rtm_msglen);
        if !(size_of::<libc::rt_msghdr>()..=data.len()).contains(&len) {
            break;
        }
        let addresses = libc::RTA_DST | libc::RTA_GATEWAY;
        if i32::from(header.rtm_version) == libc::RTM_VERSION
            && u32::from(header.rtm_index) == index
            && header.rtm_flags & (libc::RTF_LLINFO | libc::RTF_REJECT) == libc::RTF_LLINFO
            && header.rtm_addrs & addresses == addresses
            && let Some((ip, mac)) = link_address(&data[size_of::<libc::rt_msghdr>()..len], index)
        {
            entries.insert(ip, mac);
        }
        data = &data[len..];
    }
    entries
}

fn link_address(addresses: &[u8], index: u32) -> Option<(Ipv4Addr, MacAddr)> {
    let dst_len = usize::from(*addresses.first()?);
    let dst = addresses.get(..dst_len)?;
    if *dst.get(1)? != libc::AF_INET as u8 {
        return None;
    }
    let ip = Ipv4Addr::from(<[u8; 4]>::try_from(dst.get(4..8)?).ok()?);
    // Darwin aligns routing-message socket addresses to 32 bits.
    let link = addresses.get(dst_len.next_multiple_of(4)..)?;
    let link = link.get(..usize::from(*link.first()?))?;
    if *link.get(1)? != libc::AF_LINK as u8
        || u32::from(u16::from_ne_bytes(link.get(2..4)?.try_into().ok()?)) != index
        || *link.get(6)? != 6
    {
        return None;
    }
    let start = 8 + usize::from(*link.get(5)?);
    let mac: [u8; 6] = link.get(start..start + 6)?.try_into().ok()?;
    (mac[0] & 1 == 0 && mac != [0; 6]).then_some((ip, MacAddr::from_octets(mac)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_requires_a_complete_unicast_address_on_the_selected_interface() {
        let mut data = vec![0; 32];
        data[..2].copy_from_slice(&[16, libc::AF_INET as u8]);
        data[4..8].copy_from_slice(&[192, 0, 2, 1]);
        data[16..18].copy_from_slice(&[16, libc::AF_LINK as u8]);
        data[18..20].copy_from_slice(&5u16.to_ne_bytes());
        data[21..23].copy_from_slice(&[2, 6]);
        data[26..].copy_from_slice(&[2, 0, 0, 0, 0, 1]);
        assert_eq!(
            link_address(&data, 5),
            Some((Ipv4Addr::new(192, 0, 2, 1), MacAddr::new(2, 0, 0, 0, 0, 1)))
        );
        assert!(link_address(&data, 6).is_none());
        for len in 0..data.len() {
            assert!(link_address(&data[..len], 5).is_none());
        }
        data[26] = 1;
        assert!(link_address(&data, 5).is_none());
        data[22] = 0;
        assert!(link_address(&data, 5).is_none());
    }
}
