use crate::device::{Frame, LoopbackDevice, Nic, TapDevice};
use crate::icmp::icmp_request;
use crate::ip::{IP_PROTOCOL_ICMP, ip_input, ip_output};
use crate::stack::{Stack, dispatcher};
use libc;
use std::collections::VecDeque;
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex};
use std::thread;

mod arp;
mod device;
mod icmp;
mod ip;
mod stack;
mod util;

fn main() {
    let rx_q = Arc::new((
        Mutex::new(VecDeque::<(usize, Frame)>::new()),
        Condvar::new(),
    ));

    let devices = Arc::new(Mutex::new(vec![
        Box::new(TapDevice::open("tap0").expect("open tap0")) as Box<dyn Nic>,
    ]));
    devices
        .lock()
        .unwrap()
        .push(Box::new(LoopbackDevice::new(Arc::clone(&rx_q), 1)));
    let tap_fd = devices.lock().unwrap()[0].get_fd().unwrap();

    let mut stack = Stack::new();
    stack.register(crate::device::ETHER_TYPE_ARP, crate::arp::arp_input);
    stack.register(crate::device::ETHER_TYPE_IPV4, ip_input);
    //tap0nic = TapDevice::open("tap0").expect("open tap0");
    //let mut devices = vec![Box::new(TapDevice::open("tap0").expect("open tap0")) as Box<dyn Nic>];
    stack.add_iface(0, [192, 0, 2, 2], [255, 255, 255, 0]); // devices[0] = tap0 のアドレス
    stack.add_route([192, 0, 2, 0], [255, 255, 255, 0], None, 0); // 直結網
    stack.add_iface(1, [127, 0, 0, 1], [255, 0, 0, 0]); // devices[1] = lo のアドレス
    stack.add_route([127, 0, 0, 0], [255, 0, 0, 0], None, 1); // 直結網

    send_echo_request(&stack, &mut devices.lock().unwrap(), [127, 0, 0, 1])
        .expect("send_echo_request failed");

    let devices_a = Arc::clone(&devices);
    let rx_q_a = Arc::clone(&rx_q);

    // 受信側
    thread::spawn(move || {
        let mut fds = [libc::pollfd {
            fd: tap_fd,
            events: libc::POLLIN,
            revents: 0,
        }];
        let (queue, condv) = &*rx_q_a;

        loop {
            let mut did_push = false;

            unsafe {
                libc::poll(fds.as_mut_ptr(), 1, -1);
            };

            let mut devices = devices_a.lock().unwrap();
            for i in 0..devices.len() {
                match devices[i].try_recv() {
                    Ok(Some(frame)) => {
                        queue.lock().unwrap().push_back((i, frame));
                        did_push = true;
                    }
                    Ok(None) => {}
                    Err(e) => println!("poll error: {e}"),
                };
            }
            drop(devices); //不要なLockは早めに外す

            if did_push {
                // device一周してqueueが空じゃなさそうならnotifyで知らせてあげる
                condv.notify_one();
            }
        }
    });

    // 処理スレッド
    loop {
        // queueになんかあるなら、振り分けする
        // 送信しきったら寝る（condvar使う
        let (dev_idx, frame) = {
            let (queue, condv) = &*rx_q;
            let mut q = queue.lock().unwrap();
            while q.is_empty() {
                q = condv.wait(q).unwrap();
            }
            q.pop_front().unwrap()
        }; // ここで、queueのlockは終わらせておく。

        if let Err(e) = dispatcher(
            &mut stack,
            &mut devices.lock().unwrap(),
            dev_idx,
            frame.metadata,
            &frame.bytes,
        ) {
            println!("dispatch error: {e}");
        }
    }
}

/// テスト用: ICMP Echo Requestを作って dst に送る。
/// どのdevから出るか・どのsrcを名乗るかは ip_output が経路選択の結果から決める
fn send_echo_request(
    stack: &Stack,
    devices: &mut [Box<dyn Nic>],
    dst: [u8; 4],
) -> std::io::Result<()> {
    let icmp_bytes = icmp_request();
    ip_output(stack, devices, IP_PROTOCOL_ICMP, &icmp_bytes, dst)
}

fn _main_mpsc() {
    let (tx, rx) = mpsc::channel::<(usize, Frame)>();
    let devices = Arc::new(Mutex::new(vec![
        Box::new(TapDevice::open("tap0").expect("open tap0")) as Box<dyn Nic>,
        //Box::new(LoopbackDevice::new()),
    ]));
    let tap_fd = devices.lock().unwrap()[0].get_fd().unwrap(); //poll中に、fdをlockしないようにCopyしておく

    let mut stack = Stack::new();
    stack.register(crate::device::ETHER_TYPE_ARP, crate::arp::arp_input);
    stack.register(crate::device::ETHER_TYPE_IPV4, ip_input);
    stack.add_iface(0, [192, 0, 2, 2], [255, 255, 255, 0]); // devices[0] = tap0 のアドレス
    stack.add_route([192, 0, 2, 0], [255, 255, 255, 0], None, 0); // 直結網
    stack.add_iface(1, [127, 0, 0, 1], [255, 0, 0, 0]); // devices[1] = lo のアドレス
    stack.add_route([127, 0, 0, 0], [255, 0, 0, 0], None, 1); // 直結網

    send_echo_request(&stack, &mut devices.lock().unwrap(), [127, 0, 0, 1])
        .expect("send_echo_request failed");

    let devices_a = Arc::clone(&devices);
    thread::spawn(move || {
        loop {
            let mut fds = [libc::pollfd {
                fd: tap_fd,
                events: libc::POLLIN,
                revents: 0,
            }];
            unsafe {
                libc::poll(fds.as_mut_ptr(), 1, -1);
            };

            let mut devices = devices_a.lock().unwrap();

            for i in 0..devices.len() {
                // 失敗したパケット1個でスタックは死なない。記録して継続する（本物のスタックの挙動）
                match devices[i].try_recv() {
                    Ok(Some(frame)) => {
                        if let Err(e) = tx.send((i, frame)) {
                            println!("send failed: {e}"); // B が死んでいたらここに来る
                        }
                    }
                    Ok(None) => {}
                    Err(e) => println!("poll error: {e}"),
                };
            }
        }
    });

    while let Ok((dev_idx, frame)) = rx.recv() {
        // 失敗したパケット1個でスタックは死なない。記録して継続する（本物のスタックの挙動）
        if let Err(e) = dispatcher(
            &mut stack,
            &mut devices.lock().unwrap(),
            dev_idx,
            frame.metadata,
            &frame.bytes,
        ) {
            println!("dispatch error: {e}");
        }
    }
}
