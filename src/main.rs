use libc;
use std::fs::File;
use std::fs::OpenOptions;
use std::io::Read;
use std::io::Write;
use std::os::fd::AsRawFd;

const TUNTAP_FILENAME: &str = "/dev/net/tun";
const MYIPV4: [u8; 4] = [192, 0, 2, 2];
const ETHER_TYPE_ARP: u16 = 0x0806;
const ETHER_TYPE_IPV4: u16 = 0x0800;
const IP_PROTOCOL_ICMP: u8 = 1;
const ICMP_TYPE_ECHO_REQUEST: u8 = 8;
const ICMP_TYPE_ECHO_REPLY: u8 = 0;

fn main() {
    //println!("Hello, protocol stack development!");
    //assert_eq!(40, std::mem::size_of::<Ifreq>());
    let mut stack = Stack::new();
    stack.register(ETHER_TYPE_ARP, arp_input);
    stack.register(ETHER_TYPE_IPV4, ip_input);

    let mut tap0nic = TapDevice::open("tap0").expect("open_tap failed");
    loop {
        tap0nic.poll(&mut stack).expect("poll failed"); //今はブロッキング。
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

fn arp_input(_stack: &mut Stack, dev: &mut TapDevice, payload: &[u8]) {
    if let Some(request) = deserialize_arp(&payload) {
        dev.note_mac(request.spa, request.sha);

        if request.operation == 1 && request.tpa == MYIPV4 {
            let payload = serialize_arp_payload(&arp_reply(&request, dev.my_mac));
            let out = dev
                .build_l2(ETHER_TYPE_ARP, &payload, request.spa)
                .expect("build_l2 failed (arp cache miss?)");
            dev.tx(&out).expect("write failed");
        }
    }
}

// protocoltypeにipが来たらどうするか
fn ip_input(_stack: &mut Stack, dev: &mut TapDevice, payload: &[u8]) {
    if let Some(packet) = deserialize_ip(payload) {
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
                    let out = dev
                        .build_l2(ETHER_TYPE_IPV4, &ip_bytes, packet.header.src)
                        .expect("build_l2 failed (arp cache miss?)");
                    dev.tx(&out).expect("write failed");
                }
            }
        }
    }
}

type Handler = fn(&mut Stack, &mut TapDevice, payload: &[u8]);

struct Stack {
    handlers: Vec<(u16, Handler)>, //条件とその時呼び出されるhandler
}

impl Stack {
    fn new() -> Self {
        Stack {
            handlers: Vec::new(),
        }
    }
    fn register(&mut self, condition: u16, handler: Handler) {
        self.handlers.push((condition, handler));
    }
}

fn dispatcher(stack: &mut Stack, dev: &mut TapDevice, protocol_type: u16, payload: &[u8]) {
    // どのdeviceから来たのかとprotocol typeごとに、呼び出すhandlerを振り分ける
    let mut found: Option<Handler> = None;
    for (t, h) in &stack.handlers {
        // ループの間は借用が続くが…
        if *t == protocol_type {
            found = Some(*h); // ← 値だけコピーして保持
            break;
        }
    } // ← ループを抜けて借用終了
    if let Some(h) = found {
        h(stack, dev, payload); // ← もう stack の借用が無いので &mut を渡せる
    }
}

trait Nic {
    fn tx(&mut self, frame_bytes: &[u8]) -> std::io::Result<()>;
    fn build_l2(
        &self,
        protocol_type: u16,
        ip_bytes: &[u8],
        next_hop_ip: [u8; 4],
    ) -> std::io::Result<Vec<u8>>;
}

struct TapDevice {
    tuntap_file: File, //fd自体よりも、std::fs::File型で持っておく
    my_mac: [u8; 6],
    arp_cache: Vec<([u8; 4], [u8; 6])>,
}

impl TapDevice {
    fn open(name: &str) -> std::io::Result<TapDevice> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(TUNTAP_FILENAME)?;

        let mut ifreq = Ifreq::new(name, (libc::IFF_TAP | libc::IFF_NO_PI) as u16);

        let ret = unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF, &mut ifreq) };
        if ret < 0 {
            return Err(std::io::Error::last_os_error()); //panicから変更
        }

        Ok(TapDevice {
            tuntap_file: file,
            my_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
            arp_cache: Vec::new(),
        })
    }

    fn find_mac(&self, ip: [u8; 4]) -> Option<[u8; 6]> {
        for (cached_ip, mac) in &self.arp_cache {
            if *cached_ip == ip {
                return Some(*mac);
            }
        }
        None
    }

    fn note_mac(&mut self, ip: [u8; 4], mac: [u8; 6]) {
        for entry in &mut self.arp_cache {
            if entry.0 == ip {
                entry.1 = mac;
                return;
            }
        }
        self.arp_cache.push((ip, mac)); // 無ければ追加
    }

    fn _rx(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.tuntap_file.read(buf)
    }

    fn poll(&mut self, stack: &mut Stack) -> std::io::Result<()> {
        let mut buf = [0u8; 1514];

        let n = self.tuntap_file.read(&mut buf)?;

        if n < 14 {
            return Ok(()); // 短いフレームは読み飛ばすので、Errではない
        }
        let ethertype = u16::from_be_bytes(buf[12..14].try_into().unwrap());
        let _dstmac: [u8; 6] = buf[0..6].try_into().unwrap();
        let _srcmac: [u8; 6] = buf[6..12].try_into().unwrap();

        dispatcher(stack, self, ethertype, &buf[14..n]);
        Ok(())
    }
}

impl Nic for TapDevice {
    fn tx(&mut self, frame_bytes: &[u8]) -> std::io::Result<()> {
        self.tuntap_file.write_all(frame_bytes)
    }

    fn build_l2(
        &self,
        protocol_type: u16,
        payload: &[u8],
        next_hop_ip: [u8; 4],
    ) -> std::io::Result<Vec<u8>> {
        let mut ret = Vec::with_capacity(14 + payload.len());

        let dst_mac = self
            .find_mac(next_hop_ip)
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "arp cache miss"))?; //見つかんなければ、Errする

        ret.extend_from_slice(&dst_mac);
        ret.extend_from_slice(&self.my_mac);
        ret.extend_from_slice(&protocol_type.to_be_bytes());
        ret.extend_from_slice(payload);
        Ok(ret)
    }
}

fn _hexdump(buf: &[u8]) {
    for b in buf {
        print!("{:02x} ", b);
    }
    println!();
}

struct ArpMessage {
    operation: u16,
    sha: [u8; 6],
    spa: [u8; 4],
    tha: [u8; 6],
    tpa: [u8; 4],
}

fn deserialize_arp(buf: &[u8]) -> Option<ArpMessage> {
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

    Some(ArpMessage {
        operation: operationcode,
        sha: srcmac,
        spa: srcip,
        tha: dstmac,
        tpa: dstip,
    })
}

fn serialize_arp_payload(frame: &ArpMessage) -> [u8; 28] {
    let mut res = [0u8; 28];
    res[0..2].copy_from_slice(&0x0001u16.to_be_bytes());
    res[2..4].copy_from_slice(&0x0800u16.to_be_bytes());
    res[4] = 6;
    res[5] = 4;
    res[6..8].copy_from_slice(&frame.operation.to_be_bytes());
    res[8..14].copy_from_slice(&frame.sha);
    res[14..18].copy_from_slice(&frame.spa);
    res[18..24].copy_from_slice(&frame.tha);
    res[24..28].copy_from_slice(&frame.tpa);

    res
}

fn arp_reply(request: &ArpMessage, mysrc: [u8; 6]) -> ArpMessage {
    ArpMessage {
        operation: 0x2,
        sha: mysrc,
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
    //checksumが計算したくて呼び出す前提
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
    //checksumが計算したくて呼び出す前提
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
