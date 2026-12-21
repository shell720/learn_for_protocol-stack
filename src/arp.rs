
use crate::device::{ETHER_TYPE_ARP, Nic};
use crate::stack::Stack;

struct ArpMessage {
    operation: u16,
    sha: [u8; 6],
    spa: [u8; 4],
    tha: [u8; 6],
    tpa: [u8; 4],
}

// protocoltypeにarpが来たらどう処理するか
pub fn arp_input(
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

fn arp_reply(request: &ArpMessage, my_mac: [u8; 6], my_addr: [u8; 4]) -> ArpMessage {
    ArpMessage {
        operation: 0x2,
        sha: my_mac,
        spa: my_addr,
        tha: request.sha,
        tpa: request.spa,
    }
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

fn deserialize_arp(buf: &[u8]) -> Option<ArpMessage> {
    //ipv4前提だったり、hwType確認してなかったりの手抜き部分あり

    //14ずれる
    if buf.len() < 28 {
        return None;
    }
    //let _dstMAC = buf[0..6];
    //let _srcMAC = buf[6..12];
    //let _ethertype = u16::from_be_bytes(buf[12..14].try_into().unwrap());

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
