use libc;
use std::fs::File;
use std::fs::OpenOptions;
use std::io::Read;
use std::os::fd::AsRawFd;

const TUNTAP_FILENAME: &str = "/dev/net/tun";
const MYIPV4: [u8; 4] = [192, 0, 2, 2];

fn main() {
    println!("Hello, protocol stack development!");
    let mut tuntap_file = open_tap("tap0").expect("open_tap failed");

    //step2
    // readのたびに受け取れるのは、1つのethernetフレームのようなので、それの準備
    let mut frame: [u8; 1514] = [0; 1514]; // MTU1500+ Ethernetヘッダの14Byte
    loop {
        let n = tuntap_file.read(&mut frame).expect("tuntap read failed");
        //_hexdump(&frame[..n]); //for debug
        if n < 42 {
            continue;
        }

        if is_arp_frame_for_me(&frame[..n]) {
            _hexdump(&frame[..n]);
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

fn is_arp_frame_for_me(buf: &[u8])->bool {
    //let dstMAC = buf[0..6];
    //let srcMAC = buf[6..12];
    let ethertype = u16::from_be_bytes(buf[12..14].try_into().unwrap());
    //let hwType = buf[14..16];
    //let protocolType = buf[16..18];
    let hw_addr_len = buf[18];
    let protocol_addr_len = buf[19];
    let operationcode = u16::from_be_bytes(buf[20..22].try_into().unwrap());

    if hw_addr_len != 6 || protocol_addr_len != 4{
        return false;
    }
    //let srcMac = buf[22..28];
    //let srcIp = buf[28..32];
    //let dstMac = buf[32..38];
    let dstip = &buf[38..42];


    ethertype == 0x0806 && operationcode == 0x1 && dstip == MYIPV4
}