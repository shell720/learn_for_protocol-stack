use libc;
use std::fs::File;
use std::fs::OpenOptions;
use std::io::Read;
use std::os::fd::AsRawFd;

const TUNTAP_FILENAME: &str = "/dev/net/tun";

fn main() {
    println!("Hello, protocol stack development!");
    let mut tuntap_file = open_tap("tap0").expect("open_tap failed");

    //step2
    // readのたびに受け取れるのは、1つのethernetフレームのようなので、それの準備
    let mut frame: [u8; 1514] = [0; 1514]; // MTU1500+ Ethernetヘッダの14Byte
    loop {
        let _n = tuntap_file.read(&mut frame).expect("tuntap read failed");
        //_hexdump(&frame[..n]); //for debug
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
