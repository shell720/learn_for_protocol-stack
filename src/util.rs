fn _hexdump(buf: &[u8]) {
    for b in buf {
        print!("{:02x} ", b);
    }
    println!();
}

/// RFC 1071
pub fn checksum(buf: &[u8]) -> u16 {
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
