use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

const SEG: usize = 1024;
const BURST: usize = 128;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 4 {
        println!("usage: transport_bench <tcp-recv|tcp-send|udp-recv|udp-send> <ip:port> <MiB>");
        return;
    }
    let mode = args[1].as_str();
    let addr = args[2].clone();
    let mibs: usize = args[3].parse().expect("mibs");
    match mode {
        "tcp-recv" => tcp_recv(&addr, mibs),
        "tcp-send" => tcp_send(&addr, mibs),
        "udp-recv" => udp_recv(&addr, mibs),
        "udp-send" => udp_send(&addr, mibs),
        _ => panic!("unknown mode {mode}"),
    }
}

fn tcp_recv(addr: &str, mibs: usize) {
    let listener = TcpListener::bind(addr).expect("bind");
    let (mut sock, peer) = listener.accept().expect("accept");
    let target = mibs * 1024 * 1024;
    let mut got = 0usize;
    let mut buf = vec![0u8; 256 * 1024];
    while got < target {
        let n = match sock.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(_) => break,
        };
        got += n;
    }
    let _ = sock.write_all(b"K");
    eprintln!("tcp-recv from {peer}: got {got}/{target} bytes");
}

fn tcp_send(addr: &str, mibs: usize) {
    let mut sock = None;
    for _ in 0..25 {
        if let Ok(stream) = TcpStream::connect(addr) {
            sock = Some(stream);
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    let mut sock = sock.expect("connect");
    let chunk = vec![7u8; 256 * 1024];
    let target = mibs * 1024 * 1024;
    let started = Instant::now();
    let mut sent = 0usize;
    while sent < target {
        let end = (target - sent).min(chunk.len());
        sock.write_all(&chunk[..end]).expect("tcp write");
        sent += end;
    }
    let mut ack = [0u8; 1];
    sock.read_exact(&mut ack).expect("tcp ack");
    let secs = started.elapsed().as_secs_f64();
    println!(
        "tcp confirmed: {mibs} MiB in {secs:.3}s = {:.1} Mbps",
        (target * 8) as f64 / secs / 1_000_000.0
    );
}

fn udp_recv(addr: &str, mibs: usize) {
    let sock = UdpSocket::bind(addr).expect("bind");
    sock.set_read_timeout(Some(Duration::from_millis(500))).ok();
    let total = mibs * 1024 * 1024 / SEG;
    let mut got = 0usize;
    let mut buf = vec![0u8; 2048];
    while sock.recv(&mut buf).is_ok() {
        got += 1;
        if got >= total {
            break;
        }
    }
    let lost = total.saturating_sub(got);
    eprintln!(
        "udp-recv: {got}/{total} datagrams, {} bytes, lost {lost} ({:.2}%)",
        got * SEG,
        lost as f64 * 100.0 / total as f64
    );
}

fn udp_send(addr: &str, mibs: usize) {
    let sock = UdpSocket::bind("127.0.0.1:0").expect("bind");
    let pkt = vec![7u8; SEG];
    let total = mibs * 1024 * 1024 / SEG;
    let started = Instant::now();
    let mut pace = 0usize;
    for _ in 0..total {
        sock.send_to(&pkt, addr).expect("udp send");
        pace += 1;
        if pace % BURST == 0 {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    let secs = started.elapsed().as_secs_f64();
    println!(
        "udp paced push: {mibs} MiB in {secs:.3}s = {:.1} Mbps",
        (total * SEG * 8) as f64 / secs / 1_000_000.0
    );
    std::thread::sleep(Duration::from_millis(700));
}
