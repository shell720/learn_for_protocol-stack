pub const ICMP_TYPE_ECHO_REQUEST: u8 = 8;
pub const ICMP_TYPE_ECHO_REPLY: u8 = 0;

// checksum は未設定で、それ以外の情報は埋める
pub struct IcmpMessage<'a> {
    pub icmp_type: u8,
    code: u8,
    checksum: u16,
    id: u16,
    seq: u16,
    data: &'a [u8],
}

impl<'a> IcmpMessage<'a> {
    //checksumが計算したくて呼び出す前提
    pub fn with_checksum(mut self) -> Self {
        self.checksum = crate::util::checksum(&serialize_icmp(&self));
        self
    }
}

pub fn deserialize_icmp(buf: &[u8]) -> Option<IcmpMessage<'_>> {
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

pub fn serialize_icmp(msg: &IcmpMessage) -> Vec<u8> {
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
pub fn icmp_reply<'a>(request: &IcmpMessage<'a>) -> IcmpMessage<'a> {
    IcmpMessage {
        icmp_type: ICMP_TYPE_ECHO_REPLY,
        code: request.code,
        checksum: 0,
        id: request.id,
        seq: request.seq,
        data: request.data,
    }
}

pub fn icmp_request() -> Vec<u8> {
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
