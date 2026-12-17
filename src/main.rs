use std::fs::OpenOptions;
use std::os::fd::AsRawFd;
use libc;

const TAP_FILENAME: &str = "/dev/net/tun";

fn main() {
    println!("Hello, protocol stack development!");

    let fd = OpenOptions::new().read(true).write(true).open(TAP_FILENAME).unwrap();
    assert_eq!(40, std::mem::size_of::<Ifreq>());

    let mut ifreq = Ifreq::new((libc::IFF_TAP | libc::IFF_NO_PI) as u16);

    let ret = unsafe{
        libc::ioctl(fd.as_raw_fd(), libc::TUNSETIFF, &mut ifreq)
    };
    if ret <0{
        panic!("TUNSETIFF failed: {}", std::io::Error::last_os_error());
    }
    // 検証用
    println!("IF name is {:?}", ifreq.ifreq_name);
}

#[repr(C)]
struct Ifreq{
    ifreq_name: [u8; 16],
    flags: u16,
    _pad: [u8; 22], // man 7 netdeviceのifreqの定義が40Byteなので、パディンクして合わせる。あとalignが2になるが一旦気にしない。
}

impl Ifreq{

    fn new(flags: u16) -> Self{
        let mut ifr_name = [0; 16];
        ifr_name[0..4].copy_from_slice(b"tap0"); 
        
        Ifreq{
            ifreq_name: ifr_name,
            flags: flags,
            _pad: [0; 22],
        }
    }
}