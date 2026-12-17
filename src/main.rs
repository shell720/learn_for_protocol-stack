use std::fs::OpenOptions;
use libc;

const TAP_FILENAME: &str = "/dev/net/tun";

fn main() {
    println!("Hello, protocol stack development!");

    let fd = OpenOptions::new().read(true).write(true).open(TAP_FILENAME).unwrap();
    assert_eq!(40, std::mem::size_of::<Ifreq>());
}

#[repr(C)]
struct Ifreq{
    ifreq_name: [u8; 16],
    flags: u16,
    _pad: [u8; 22], // man 7 netdeviceのifreqの定義が40Byteなので、パディンクして合わせる。あとalignが2になるが一旦気にしない。
}