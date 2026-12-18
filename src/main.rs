use libc;
use std::fs::File;
use std::fs::OpenOptions;
use std::io::Read;
use std::io::Write;
use std::os::fd::AsRawFd;

const TUNTAP_FILENAME: &str = "/dev/net/tun";
const MYIPV4: [u8; 4] = [192, 0, 2, 2];
const MYMAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
const ETHER_TYPE_ARP: u16 = 0x0806;
const ETHER_TYPE_IP: u16 = 0x0800;
const IP_PROTOCOL_ICMP: u8 = 1;
const ICMP_TYPE_ECHO_REQUEST: u8 = 8;
const ICMP_TYPE_ECHO_REPLY: u8 = 0;

fn main() {
    println!("Hello, protocol stack development!");
    let mut tuntap_file = open_tap("tap0").expect("open_tap failed");

    let mut frame: [u8; 1514] = [0; 1514]; // MTU1500+ Ethernetヘッダの14Byte
    loop {
        let n = tuntap_file.read(&mut frame).expect("tuntap read failed");
        //_hexdump(&frame[..n]); //for debug
        if n < 14 {
            continue;
        }
        let ethertype = u16::from_be_bytes(frame[12..14].try_into().unwrap());
        let _dstmac: [u8; 6] = frame[0..6].try_into().unwrap();
        let srcmac: [u8; 6] = frame[6..12].try_into().unwrap();
        match ethertype {
            ETHER_TYPE_ARP => {
                if let Some(request) = deserialize_arp(&frame[14..n]) {
                    if request.operation == 1 && request.tpa == MYIPV4 {
                        let reply = build_arpreply(&request, MYMAC);
                        let bytes = serialize_arp(&reply);
                        tuntap_file.write_all(&bytes).expect("write failed");
                    }
                }
            }
            ETHER_TYPE_IP => {
                if let Some(packet) = deserialize_ip(&frame[14..n]) {
                    if packet.header.dst == MYIPV4 && packet.header.protocol == IP_PROTOCOL_ICMP {
                        if let Some(icmp) = deserialize_icmp(packet.payload) {
                            if icmp.icmp_type == ICMP_TYPE_ECHO_REQUEST {
                                //_hexdump(packet.payload); // for debug
                                let reply = icmp_reply(&icmp).with_checksum();
                                let icmp_bytes = serialize_icmp(&reply);

                                let reply_pkt = IpPacket {
                                    header: ip_header_for_reply(&packet),
                                    payload: &icmp_bytes,
                                }
                                .with_checksum();
                                let ip_bytes = serialize_ip(&reply_pkt.header, reply_pkt.payload);

                                let mut out = Vec::with_capacity(14 + ip_bytes.len());
                                out.extend_from_slice(&srcmac);
                                out.extend_from_slice(&MYMAC);
                                out.extend_from_slice(&ETHER_TYPE_IP.to_be_bytes());
                                out.extend_from_slice(&ip_bytes);
                                tuntap_file.write_all(&out).expect("write failed");
                            }
                        }
                    }
                }
            }
            _ => continue,
        }
    }
}

#[repr(C)]
struct Ifreq {
    ifreq_name: [u8; 16],
    flags: u16,
    _pad: [u8; 22], // man 7 netdeviceのifreqの定義が40Byteなので、パディンクして合わせる。あとalignが2になるが一旦気にしない。
}

impl Ifreq {
    fn new(name: &str, flags: u16) -> Self {
        let name_as_byte = name.as_bytes();
        assert!(
            name_as_byte.len() < 16,
            "interface name must be shorter than 16 bytes"
        );

        let mut ifr_name = [0; 16];
        ifr_name[0..name_as_byte.len()].copy_from_slice(name_as_byte);

        Ifreq {
            ifreq_name: ifr_name,
            flags: flags,
            _pad: [0; 22],
        }
    }
}

fn open_tap(name: &str) -> std::io::Result<File> {
    //tapデバイスを触る準備をする関数
    let tuntap_file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(TUNTAP_FILENAME)?; //?で伝播
    assert_eq!(40, std::mem::size_of::<Ifreq>());

    let mut ifreq = Ifreq::new(name, (libc::IFF_TAP | libc::IFF_NO_PI) as u16);

    let ret = unsafe { libc::ioctl(tuntap_file.as_raw_fd(), libc::TUNSETIFF, &mut ifreq) };
    if ret < 0 {
        return Err(std::io::Error::last_os_error()); //panicから変更
    }

    Ok(tuntap_file)
}

fn _hexdump(buf: &[u8]) {
    for b in buf {
        print!("{:02x} ", b);
    }
    println!();
}

struct ArpFrame {
    operation: u16,
    sha: [u8; 6],
    spa: [u8; 4],
    tha: [u8; 6],
    tpa: [u8; 4],
}

fn deserialize_arp(buf: &[u8]) -> Option<ArpFrame> {
    //ipv4前提だったり、hwType確認してなかったりの手抜き部分あり
    //let dstMAC = buf[0..6];
    //let srcMAC = buf[6..12];
    //let ethertype = u16::from_be_bytes(buf[12..14].try_into().unwrap());

    //14ずれる
    if buf.len() < 28 {
        return None;
    }
    //let hwType = buf[0..2];
    //let protocolType = buf[2..4];
    let hw_addr_len = buf[4];
    let protocol_addr_len = buf[5];
    let operationcode = u16::from_be_bytes(buf[6..8].try_into().unwrap());

    if hw_addr_len != 6 || protocol_addr_len != 4 {
        return None;
    }
    let srcmac = buf[8..14].try_into().unwrap();
    let srcip = buf[14..18].try_into().unwrap();
    let dstmac = buf[18..24].try_into().unwrap();
    let dstip = buf[24..28].try_into().unwrap();

    Some(ArpFrame {
        operation: operationcode,
        sha: srcmac,
        spa: srcip,
        tha: dstmac,
        tpa: dstip,
    })
}

fn serialize_arp(frame: &ArpFrame) -> [u8; 42] {
    let mut res = [0u8; 42];
    res[0..6].copy_from_slice(&frame.tha);
    res[6..12].copy_from_slice(&frame.sha);
    res[12..14].copy_from_slice(&ETHER_TYPE_ARP.to_be_bytes());
    res[14..16].copy_from_slice(&0x0001u16.to_be_bytes());
    res[16..18].copy_from_slice(&0x0800u16.to_be_bytes());
    res[18] = 6;
    res[19] = 4;
    res[20..22].copy_from_slice(&frame.operation.to_be_bytes());
    res[22..28].copy_from_slice(&frame.sha);
    res[28..32].copy_from_slice(&frame.spa);
    res[32..38].copy_from_slice(&frame.tha);
    res[38..42].copy_from_slice(&frame.tpa);

    res
}

fn build_arpreply(request: &ArpFrame, eth_src: [u8; 6]) -> ArpFrame {
    ArpFrame {
        operation: 0x2,
        sha: eth_src,
        spa: MYIPV4,
        tha: request.sha,
        tpa: request.spa,
    }
}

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
    //checksumのものが計算したくて呼び出す前提
    fn with_checksum(mut self) -> Self {
        let bytes = serialize_ip(&self.header, self.payload);
        self.header.checksum = checksum(&bytes[..20]);
        self
    }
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

// checksum は未設定で、それ以外の情報は埋める
fn ip_header_for_reply(request: &IpPacket) -> IpHeader {
    IpHeader {
        ttl: 64, // いったん固定値
        protocol: IP_PROTOCOL_ICMP,
        checksum: 0,
        src: request.header.dst,
        dst: request.header.src,
    }
}

struct IcmpMessage<'a> {
    icmp_type: u8,
    code: u8,
    checksum: u16,
    id: u16,
    seq: u16,
    data: &'a [u8],
}
impl<'a> IcmpMessage<'a> {
    //checksumのものが計算したくて呼び出す前提
    fn with_checksum(mut self) -> Self {
        self.checksum = checksum(&serialize_icmp(&self));
        self
    }
}

fn deserialize_icmp(buf: &[u8]) -> Option<IcmpMessage<'_>> {
    if buf.len() < 8 {
        return None;
    }
    let icmp_type = buf[0];
    let code = buf[1];
    let checksum = u16::from_be_bytes(buf[2..4].try_into().unwrap());
    let id = u16::from_be_bytes(buf[4..6].try_into().unwrap());
    let seq = u16::from_be_bytes(buf[6..8].try_into().unwrap());

    Some(IcmpMessage {
        icmp_type,
        code,
        checksum,
        id,
        seq,
        data: &buf[8..],
    })
}

fn serialize_icmp(msg: &IcmpMessage) -> Vec<u8> {
    let mut res = Vec::with_capacity(8 + msg.data.len());
    res.push(msg.icmp_type);
    res.push(msg.code);
    res.extend_from_slice(&msg.checksum.to_be_bytes());
    res.extend_from_slice(&msg.id.to_be_bytes());
    res.extend_from_slice(&msg.seq.to_be_bytes());
    res.extend_from_slice(msg.data);
    res
}

//　checksum は未設定で、それ以外の情報は埋める
fn icmp_reply<'a>(request: &IcmpMessage<'a>) -> IcmpMessage<'a> {
    IcmpMessage {
        icmp_type: ICMP_TYPE_ECHO_REPLY,
        code: request.code,
        checksum: 0,
        id: request.id,
        seq: request.seq,
        data: request.data,
    }
}

/// RFC 1071
fn checksum(buf: &[u8]) -> u16 {
    let mut sum: u32 = 0;

    let mut i = 0;
    while i + 1 < buf.len() {
        sum += u16::from_be_bytes([buf[i], buf[i + 1]]) as u32;
        i += 2;
    }
    // 奇数バイトのときの処理
    if i < buf.len() {
        sum += (buf[i] as u32) << 8;
    }

    // 16ビットを超えた桁上がりを下位に折り返す（1の補数和）
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }

    !(sum as u16)
}
