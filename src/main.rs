use libc;
use std::collections::VecDeque;
use std::fs::File;
use std::fs::OpenOptions;
use std::io::Read;
use std::io::Write;
use std::os::fd::AsRawFd;

const TUNTAP_FILENAME: &str = "/dev/net/tun";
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

    //tap0nic = TapDevice::open("tap0").expect("open tap0");
    let mut devices = vec![Box::new(TapDevice::open("tap0").expect("open tap0")) as Box<dyn Nic>];
    stack.add_iface(0, [192, 0, 2, 2], [255, 255, 255, 0]); // devices[0] = tap0 のアドレス
    stack.add_route([192, 0, 2, 0], [255, 255, 255, 0], None, 0); // 直結網

    //let mut devices = vec![Box::new(LoopbackDevice::new()) as Box<dyn Nic>];
    devices.push(Box::new(LoopbackDevice::new()));
    stack.add_iface(1, [127, 0, 0, 1], [255, 0, 0, 0]); // devices[1] = lo のアドレス
    stack.add_route([127, 0, 0, 0], [255, 0, 0, 0], None, 1); // 直結網

    send_echo_request(&stack, &mut devices, [127, 0, 0, 1]).expect("send_echo_request failed");
    loop {
        let mut did_something = false;
        for i in 0..devices.len() {
            // 失敗したパケット1個でスタックは死なない。記録して継続する（本物のスタックの挙動）
            match devices[i].try_recv() {
                Ok(Some(frame)) => {
                    did_something = true;
                    // 失敗したパケット1個でスタックは死なない。記録して継続する（本物のスタックの挙動）
                    if let Err(e) =
                        dispatcher(&mut stack, &mut devices, i, frame.metadata, &frame.bytes)
                    {
                        println!("dispatch error: {e}");
                    }
                }
                Ok(None) => {}
                Err(e) => println!("poll error: {e}"),
            };
        }

        if !did_something{
            let mut fds = [libc::pollfd{
                fd: devices[0].get_fd().unwrap(),
                events: libc::POLLIN,
                revents: 0
            }];
            unsafe{libc::poll(fds.as_mut_ptr(), 1, -1);};
            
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

// protocoltypeにarpが来たらどう処理するか
fn arp_input(
    stack: &mut Stack,
    devices: &mut [Box<dyn Nic>],
    dev_idx: usize,
    payload: &[u8],
) -> std::io::Result<()> {
    if let Some(request) = deserialize_arp(&payload) {
        stack.note_mac(request.spa, request.sha);

        if request.operation == 1 && stack.has_addr(request.tpa) {
            let dev = &mut devices[dev_idx];
            let Some(my_mac) = dev.mac() else {
                return Ok(());
            }; // MACを持たないデバイスには応えられない（正常系の早期リターン）
            // 名乗るアドレス = 尋ねられたアドレス（tpa が自分の物であることは上で確認済み）
            let payload = serialize_arp_payload(&arp_reply(&request, my_mac, request.tpa));
            let out = dev.build_l2(ETHER_TYPE_ARP, &payload, request.sha)?;
            dev.tx(&out)?;
        }
    }
    Ok(())
}

// protocoltypeにipが来たらどう処理するか
fn ip_input(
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

type Handler = fn(&mut Stack, &mut [Box<dyn Nic>], usize, payload: &[u8]) -> std::io::Result<()>;
//      ↑stack     ↑devices集合        ↑受信したdevのindex

struct Stack {
    handlers: Vec<(u16, Handler)>, //条件とその時呼び出されるhandler
    arp_cache: Vec<([u8; 4], [u8; 6])>,
    ifaces: Vec<(usize, [u8; 4], [u8; 4])>,
    routes: Vec<([u8; 4], [u8; 4], Option<[u8; 4]>, usize)>,
}

impl Stack {
    fn new() -> Self {
        Stack {
            handlers: Vec::new(),
            arp_cache: Vec::new(),
            ifaces: Vec::new(),
            routes: Vec::new(),
        }
    }
    fn register(&mut self, condition: u16, handler: Handler) {
        self.handlers.push((condition, handler));
    }

    //arp cacheを使う処理はStack側へ移動させる
    fn note_mac(&mut self, ip: [u8; 4], mac: [u8; 6]) {
        for entry in &mut self.arp_cache {
            if entry.0 == ip {
                entry.1 = mac;
                return;
            }
        }
        self.arp_cache.push((ip, mac)); // 無ければ追加
    }

    fn find_mac(&self, ip: [u8; 4]) -> Option<[u8; 6]> {
        for (cached_ip, mac) in &self.arp_cache {
            if *cached_ip == ip {
                return Some(*mac);
            }
        }
        None
    }

    fn add_iface(&mut self, dev_idx: usize, addr: [u8; 4], netmask: [u8; 4]) {
        // (dev_idx, addr, netmask)
        self.ifaces.push((dev_idx, addr, netmask));
    }

    fn add_route(
        &mut self,
        network: [u8; 4],
        netmask: [u8; 4],
        next_hop: Option<[u8; 4]>,
        dev_idx: usize,
    ) {
        // (network, netmask, next_hop, dev_idx)
        self.routes.push((network, netmask, next_hop, dev_idx));
    }

    /// 「このアドレスを自分は持っているか？」= 自分宛て判定
    fn has_addr(&self, addr: [u8; 4]) -> bool {
        self.ifaces.iter().any(|(_, a, _)| *a == addr)
    }

    /// dev_idxからそのIFのアドレスを引く（ip_outputのsrc自動選択で使う）
    fn find_addr_by_dev(&self, dev_idx: usize) -> Option<[u8; 4]> {
        self.ifaces
            .iter()
            .find(|(d, _, _)| *d == dev_idx)
            .map(|(_, a, _)| *a)
    }

    /// 宛先から経路を引く。戻り値: (ネクストホップIP, 出力dev_idx)
    /// next_hop が None なら宛先は自分自身
    fn route_lookup(&self, dst: [u8; 4]) -> Option<([u8; 4], usize)> {
        for (network, netmask, next_hop, dev_idx) in &self.routes {
            if mask_addr(dst, *netmask) == *network {
                return Some((next_hop.unwrap_or(dst), *dev_idx));
            }
        }
        None
    }
}

/// アドレスにネットマスクを適用（ビットごとのAND。 [u8;4] には & 演算子が無いので手で書く）
fn mask_addr(addr: [u8; 4], netmask: [u8; 4]) -> [u8; 4] {
    [
        addr[0] & netmask[0],
        addr[1] & netmask[1],
        addr[2] & netmask[2],
        addr[3] & netmask[3],
    ]
}

// どのdeviceから来たのかとprotocol typeごとに、呼び出すhandlerを振り分ける
fn dispatcher(
    stack: &mut Stack,
    devices: &mut [Box<dyn Nic>],
    dev_idx: usize,
    protocol_type: u16,
    payload: &[u8],
) -> std::io::Result<()> {
    // protocol typeごとに、呼び出すhandlerを振り分ける
    let mut found: Option<Handler> = None;
    for (t, h) in &stack.handlers {
        // ループの間は借用が続くが…
        if *t == protocol_type {
            found = Some(*h); // ← 値だけコピーして保持
            break;
        }
    } // ← ループを抜けて借用終了

    if let Some(h) = found {
        h(stack, devices, dev_idx, payload)?; // ← もう stack の借用が無いので &mut を渡せる
    }
    Ok(())
}

#[derive(Clone)]
struct Frame {
    metadata: u16,
    bytes: Vec<u8>,
}

trait Nic {
    fn tx(&mut self, pkt: &Frame) -> std::io::Result<()>;
    fn build_l2(
        &self,
        protocol_type: u16,
        payload: &[u8],
        dst_mac: [u8; 6],
    ) -> std::io::Result<Frame>;
    fn mac(&self) -> Option<[u8; 6]>;
    fn needs_mac(&self) -> bool; // 宛先MACの解決（ARP）が要るデバイスか。Ethernet系のみ true。loopback等のNOARPは false
    fn try_recv(&mut self) -> std::io::Result<Option<Frame>>;
    fn get_fd(&self) -> Option<std::os::fd::RawFd>;
}

struct TapDevice {
    tuntap_file: File, //fd自体よりも、std::fs::File型で持っておく
    my_mac: [u8; 6],
}

impl TapDevice {
    fn open(name: &str) -> std::io::Result<TapDevice> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(TUNTAP_FILENAME)?;

        let mut ifreq = Ifreq::new(name, (libc::IFF_TAP | libc::IFF_NO_PI) as u16);

        let ret = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) };
        if ret < 0 {
            return Err(std::io::Error::last_os_error());
        }

        let ret = unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF, &mut ifreq) };
        if ret < 0 {
            return Err(std::io::Error::last_os_error()); //panicから変更
        }

        Ok(TapDevice {
            tuntap_file: file,
            my_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
        })
    }

    fn _rx(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.tuntap_file.read(buf)
    }
}

impl Nic for TapDevice {
    fn tx(&mut self, pkt: &Frame) -> std::io::Result<()> {
        self.tuntap_file.write_all(&pkt.bytes)
    }

    fn build_l2(
        &self,
        protocol_type: u16,
        payload: &[u8],
        dst_mac: [u8; 6],
    ) -> std::io::Result<Frame> {
        let mut ret = Vec::with_capacity(14 + payload.len());

        ret.extend_from_slice(&dst_mac);
        ret.extend_from_slice(&self.my_mac);
        ret.extend_from_slice(&protocol_type.to_be_bytes());
        ret.extend_from_slice(payload);
        Ok(Frame {
            metadata: protocol_type,
            bytes: ret,
        })
    }

    fn mac(&self) -> Option<[u8; 6]> {
        Some(self.my_mac)
    }

    fn needs_mac(&self) -> bool {
        true // Ethernet: 宛先MACをARPで解決する必要がある
    }

    fn try_recv(&mut self) -> std::io::Result<Option<Frame>> {
        let mut buf = [0u8; 1514];

        let n = match self.tuntap_file.read(&mut buf) {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return Ok(None),
            Err(e) => return Err(e),
        };

        if n < 14 {
            return Ok(None); // 短いフレームは読み飛ばす
        }
        let ethertype = u16::from_be_bytes(buf[12..14].try_into().unwrap());
        let _dstmac: [u8; 6] = buf[0..6].try_into().unwrap();
        let _srcmac: [u8; 6] = buf[6..12].try_into().unwrap();

        Ok(Some(Frame {
            metadata: ethertype, // ethertypeを復号してFrameのメタデータへ（skb->protocol 相当）
            bytes: buf[14..n].to_vec(), // Ethernetヘッダを剥がした中身
        }))
    }

    fn get_fd(&self) -> Option<std::os::fd::RawFd>{
        Some(self.tuntap_file.as_raw_fd())
    }
}

struct LoopbackDevice {
    queue: VecDeque<Frame>,
}

impl LoopbackDevice {
    fn new() -> Self {
        LoopbackDevice {
            queue: VecDeque::new(),
        }
    }
}

impl Nic for LoopbackDevice {
    fn tx(&mut self, pkt: &Frame) -> std::io::Result<()> {
        // キューに積む。永遠に失敗しない（宛先は常に自分）
        self.queue.push_back(pkt.clone());
        Ok(())
    }
    fn build_l2(
        &self,
        protocol_type: u16,
        ip_bytes: &[u8],
        _dst_mac: [u8; 6],
    ) -> std::io::Result<Frame> {
        Ok(Frame {
            metadata: protocol_type,
            bytes: ip_bytes.to_vec(),
        })
    }
    fn mac(&self) -> Option<[u8; 6]> {
        None
    }

    fn needs_mac(&self) -> bool {
        false // NOARP: 宛先は常に自分なので解決という概念自体が無い
    }

    fn try_recv(&mut self) -> std::io::Result<Option<Frame>> {
        Ok(self.queue.pop_front()) // キューから出すだけ。絶対ブロックしない
    }

    fn get_fd(&self) -> Option<std::os::fd::RawFd>{
        None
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

fn arp_reply(request: &ArpMessage, my_mac: [u8; 6], my_addr: [u8; 4]) -> ArpMessage {
    ArpMessage {
        operation: 0x2,
        sha: my_mac,
        spa: my_addr,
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

fn icmp_request() -> Vec<u8> {
    let req = IcmpMessage {
        icmp_type: ICMP_TYPE_ECHO_REQUEST,
        code: 0,
        checksum: 0,
        id: 0,            // 適当
        seq: 0,           // 適当
        data: &[0u8; 30], // 適当
    };
    let payload = req.with_checksum();

    serialize_icmp(&payload)
}

/// テスト用: ICMP Echo Requestを作って dst に送る。
/// どのdevから出るか・どのsrcを名乗るかは ip_output が経路選択の結果から決める
fn send_echo_request(
    stack: &Stack,
    devices: &mut [Box<dyn Nic>],
    dst: [u8; 4],
) -> std::io::Result<()> {
    let icmp_bytes = icmp_request();
    ip_output(stack, devices, IP_PROTOCOL_ICMP, &icmp_bytes, dst)
}

/// L3送信の共通口:
/// 経路選択 → src選択 → IPヘッダ構築 → MAC解決 → L2で包んで送信
/// どのdevから出るかは dst だけ分かれば決まる。
fn ip_output(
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
