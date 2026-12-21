use crate::device::ETHER_TYPE_IPV4;
use crate::device::Nic;
use crate::icmp::{ICMP_TYPE_ECHO_REQUEST, deserialize_icmp, icmp_reply, serialize_icmp};
use crate::stack::Stack;

pub const IP_PROTOCOL_ICMP: u8 = 1;

struct IpHeader {
    ttl: u8,
    protocol: u8,
    checksum: u16,
    src: [u8; 4],
    dst: [u8; 4],
}

struct IpPacket<'a> {
    header: IpHeader,
    payload: &'a [u8],
}

impl<'a> IpPacket<'a> {
    //checksumが計算したくて呼び出す前提
    fn with_checksum(mut self) -> Self {
        let bytes = serialize_ip(&self.header, self.payload);
        self.header.checksum = crate::util::checksum(&bytes[..20]);
        self
    }
}

// protocoltypeにipが来たらどう処理するか
pub fn ip_input(
    stack: &mut Stack,
    devices: &mut [Box<dyn Nic>],
    _dev_idx: usize,
    payload: &[u8],
) -> std::io::Result<()> {
    if let Some(packet) = deserialize_ip(payload) {
        if stack.has_addr(packet.header.dst) && packet.header.protocol == IP_PROTOCOL_ICMP {
            if let Some(icmp) = deserialize_icmp(packet.payload) {
                if icmp.icmp_type != ICMP_TYPE_ECHO_REQUEST {
                    println!("icmp: type {} (not request) -> ignored", icmp.icmp_type); // for debug
                }
                if icmp.icmp_type == ICMP_TYPE_ECHO_REQUEST {
                    let reply = icmp_reply(&icmp).with_checksum();
                    let icmp_bytes = serialize_icmp(&reply);

                    // 返信: src=自分（受信dst）、dst=相手（受信src）。
                    // どのdevから出るかは ip_output が経路選択で決める（直結なら到着devと同じになる）
                    ip_output(
                        stack,
                        devices,
                        IP_PROTOCOL_ICMP,
                        &icmp_bytes,
                        packet.header.src,
                    )?;
                    println!("icmp: echo request -> reply sent"); // for debug: 1周が観測できる
                }
            }
        }
    }
    Ok(())
}

fn deserialize_ip(buf: &[u8]) -> Option<IpPacket<'_>> {
    if buf.len() < 20 {
        return None;
    }
    // ping想定して、versionはv4、IHLは不要なヘッダーはなく、fragmentはされていない想定
    // コメントしているフィールドもPingなので今は使わない想定。
    let version = buf[0] >> 4;
    let ihl = buf[0] & 0x0f;

    if version != 4 || ihl != 5 {
        return None;
    }

    //let _dscp = buf[1];
    let total_len = u16::from_be_bytes(buf[2..4].try_into().unwrap());
    //let _id = u16::from_be_bytes(buf[4..6].try_into().unwrap());
    let flags_fragment = u16::from_be_bytes(buf[6..8].try_into().unwrap());
    let ttl = buf[8];
    let protocol = buf[9];
    let checksum = u16::from_be_bytes(buf[10..12].try_into().unwrap());
    let src: [u8; 4] = buf[12..16].try_into().unwrap();
    let dst: [u8; 4] = buf[16..20].try_into().unwrap();

    if flags_fragment & 0x3fff != 0 {
        return None;
    }
    if total_len < 20 || total_len as usize > buf.len() {
        return None;
    }
    Some(IpPacket {
        header: IpHeader {
            ttl,
            protocol,
            checksum,
            src,
            dst,
        },
        payload: &buf[20..total_len as usize],
    })
}

fn serialize_ip(header: &IpHeader, payload: &[u8]) -> Vec<u8> {
    let mut res = Vec::with_capacity(20 + payload.len());
    res.push(0x45); // version=4, IHL=5
    res.push(0x00); // DSCP/ECN
    res.extend_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
    res.extend_from_slice(&0x0000u16.to_be_bytes());
    res.extend_from_slice(&0x0000u16.to_be_bytes());
    res.push(header.ttl);
    res.push(header.protocol);
    res.extend_from_slice(&header.checksum.to_be_bytes());
    res.extend_from_slice(&header.src);
    res.extend_from_slice(&header.dst);
    res.extend_from_slice(payload);
    res
}

/// L3送信の共通口:
/// 経路選択 → src選択 → IPヘッダ構築 → MAC解決 → L2で包んで送信
/// どのdevから出るかは dst だけ分かれば決まる。
pub fn ip_output(
    stack: &Stack,
    devices: &mut [Box<dyn Nic>],
    protocol: u8,
    payload: &[u8],
    dst_ip: [u8; 4],
) -> std::io::Result<()> {
    // 宛先から出力devとネクストホップを決める
    let (next_hop, dev_idx) = stack
        .route_lookup(dst_ip)
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::HostUnreachable, "no route"))?;

    // src選択: 出力IFのアドレスを自動選択
    let src = stack.find_addr_by_dev(dev_idx).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::AddrNotAvailable,
            "no addr on egress iface",
        )
    })?;

    // IPヘッダを構築してserialize
    let ipheader = IpHeader {
        ttl: 64, // いったん固定値
        protocol,
        checksum: 0,
        src,
        dst: dst_ip,
    };
    let pkt = IpPacket {
        header: ipheader,
        payload,
    }
    .with_checksum();
    let ip_bytes = serialize_ip(&pkt.header, pkt.payload);

    // Ethernet系だけMAC解決。NOARPデバイスはdst_macを無視するのでダミー
    let dev = &mut devices[dev_idx];
    let mac = if dev.needs_mac() {
        stack
            .find_mac(next_hop)
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "arp cache miss"))?
    } else {
        [0; 6]
    };

    // L2で包んで送信
    let frame = dev.build_l2(ETHER_TYPE_IPV4, &ip_bytes, mac)?;
    dev.tx(&frame)
}
