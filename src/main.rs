use std::fs::OpenOptions;
use std::os::fd::AsRawFd;
use std::io::Read;
use libc;

const TUNTAP_FILENAME: &str = "/dev/net/tun";

fn main() {
    println!("Hello, protocol stack development!");

    let mut tuntap_file = OpenOptions::new().read(true).write(true).open(TUNTAP_FILENAME).expect("failed to open /dev/net/tun");
    assert_eq!(40, std::mem::size_of::<Ifreq>());

    let mut ifreq = Ifreq::new("tap0" ,(libc::IFF_TAP | libc::IFF_NO_PI) as u16);

    let ret = unsafe{
        libc::ioctl(tuntap_file.as_raw_fd(), libc::TUNSETIFF, &mut ifreq)
    };
    if ret <0{
        panic!("TUNSETIFF failed: {}", std::io::Error::last_os_error());
    } //ここまでで、tapデバイスを触る準備が出来た
    
    //step2
    // readのたびに受け取れるのは、1つのethernetフレームのようなので、それの準備
    let mut frame: [u8; 1514] = [0; 1514]; // MTU1500+ Ethernetヘッダの14Byte
    loop {
        let n = tuntap_file.read(&mut frame).expect("tuntap read failed");
        hexdump(&frame[..n])
    }
}

#[repr(C)]
struct Ifreq{
    ifreq_name: [u8; 16],
    flags: u16,
    _pad: [u8; 22], // man 7 netdeviceのifreqの定義が40Byteなので、パディンクして合わせる。あとalignが2になるが一旦気にしない。
}

impl Ifreq{
    fn new(name: &str, flags: u16) -> Self{ 
        let name_as_byte = name.as_bytes();
        assert!(name_as_byte.len()<16, "interface name must be shorter than 16 bytes");

        let mut ifr_name = [0; 16]; 
        ifr_name[0..name_as_byte.len()].copy_from_slice(name_as_byte);
        
        Ifreq{
            ifreq_name: ifr_name,
            flags: flags,
            _pad: [0; 22],
        }
    }
}

fn hexdump(buf: &[u8]){
    for b in &frame[..n]{
            print!("{:02x} ", b);
        }
    println!();
}