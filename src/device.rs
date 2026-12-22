use std::collections::VecDeque;
use std::fs::File;
use std::fs::OpenOptions;
use std::io::Read;
use std::io::Write;
use std::os::fd::AsRawFd;
use std::sync::{Arc, Condvar, Mutex};


pub const ETHER_TYPE_ARP: u16 = 0x0806;
pub const ETHER_TYPE_IPV4: u16 = 0x0800;
const TUNTAP_FILENAME: &str = "/dev/net/tun";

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

#[derive(Clone)]
pub struct Frame {
    pub metadata: u16,
    pub bytes: Vec<u8>,
}

pub trait Nic: Send {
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

pub struct TapDevice {
    tuntap_file: File, //fd自体よりも、std::fs::File型で持っておく
    my_mac: [u8; 6],
}

impl TapDevice {
    pub fn open(name: &str) -> std::io::Result<TapDevice> {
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
        }; // 送信しきったら寝る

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

    fn get_fd(&self) -> Option<std::os::fd::RawFd> {
        Some(self.tuntap_file.as_raw_fd())
    }
}

pub struct LoopbackDevice {
    //queue: VecDeque<Frame>,
    queue: Arc<(Mutex<VecDeque<(usize, Frame)>>, Condvar)>, //pollはtapdeviceのみのため、txしたら再度処理側が走るようにする
    dev_idx: usize,
}

impl LoopbackDevice {
    pub fn new(queue: Arc<(Mutex<VecDeque<(usize, Frame)>>, Condvar)>, dev_idx: usize) -> Self {
        LoopbackDevice { queue, dev_idx }
    }
}

impl Nic for LoopbackDevice {
    fn tx(&mut self, pkt: &Frame) -> std::io::Result<()> {
        // キューに積む。永遠に失敗しない（宛先は常に自分）
        //self.queue.push_back(pkt.clone());
        let (queue, condv) = &*self.queue;
        queue.lock().unwrap().push_back((self.dev_idx, pkt.clone()));
        condv.notify_one();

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
        Ok(None) // キューから出すだけ。絶対ブロックしない
    }

    fn get_fd(&self) -> Option<std::os::fd::RawFd> {
        None
    }
}
