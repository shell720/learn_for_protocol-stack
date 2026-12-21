use crate::device::{Frame, Nic};
use std::collections::VecDeque;

type Handler = fn(&mut Stack, &mut [Box<dyn Nic>], usize, payload: &[u8]) -> std::io::Result<()>;

pub struct Stack {
    handlers: Vec<(u16, Handler)>, //条件とその時呼び出されるhandler
    arp_cache: Vec<([u8; 4], [u8; 6])>,
    ifaces: Vec<(usize, [u8; 4], [u8; 4])>,
    routes: Vec<([u8; 4], [u8; 4], Option<[u8; 4]>, usize)>,
    pub rx_queue: VecDeque<(usize, Frame)>,
}

impl Stack {
    pub fn new() -> Self {
        Stack {
            handlers: Vec::new(),
            arp_cache: Vec::new(),
            ifaces: Vec::new(),
            routes: Vec::new(),
            rx_queue: VecDeque::new(),
        }
    }

    pub fn register(&mut self, condition: u16, handler: Handler) {
        self.handlers.push((condition, handler));
    }

    //arp cacheを使う処理はStack側へ移動させる
    pub fn note_mac(&mut self, ip: [u8; 4], mac: [u8; 6]) {
        for entry in &mut self.arp_cache {
            if entry.0 == ip {
                entry.1 = mac;
                return;
            }
        }
        self.arp_cache.push((ip, mac)); // 無ければ追加
    }

    pub fn find_mac(&self, ip: [u8; 4]) -> Option<[u8; 6]> {
        for (cached_ip, mac) in &self.arp_cache {
            if *cached_ip == ip {
                return Some(*mac);
            }
        }
        None
    }

    pub fn add_iface(&mut self, dev_idx: usize, addr: [u8; 4], netmask: [u8; 4]) {
        // (dev_idx, addr, netmask)
        self.ifaces.push((dev_idx, addr, netmask));
    }

    pub fn add_route(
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
    pub fn has_addr(&self, addr: [u8; 4]) -> bool {
        self.ifaces.iter().any(|(_, a, _)| *a == addr)
    }

    /// dev_idxからそのIFのアドレスを引く（ip_outputのsrc自動選択で使う）
    pub fn find_addr_by_dev(&self, dev_idx: usize) -> Option<[u8; 4]> {
        self.ifaces
            .iter()
            .find(|(d, _, _)| *d == dev_idx)
            .map(|(_, a, _)| *a)
    }

    /// 宛先から経路を引く。戻り値: (ネクストホップIP, 出力dev_idx)
    /// next_hop が None なら宛先は自分自身
    pub fn route_lookup(&self, dst: [u8; 4]) -> Option<([u8; 4], usize)> {
        for (network, netmask, next_hop, dev_idx) in &self.routes {
            if mask_addr(dst, *netmask) == *network {
                return Some((next_hop.unwrap_or(dst), *dev_idx));
            }
        }
        None
    }
}

// どのdeviceから来たのかとprotocol typeごとに、呼び出すhandlerを振り分ける
pub fn dispatcher(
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

/// アドレスにネットマスクを適用（ビットごとのAND。 [u8;4] には & 演算子が無いので作成）
fn mask_addr(addr: [u8; 4], netmask: [u8; 4]) -> [u8; 4] {
    [
        addr[0] & netmask[0],
        addr[1] & netmask[1],
        addr[2] & netmask[2],
        addr[3] & netmask[3],
    ]
}
