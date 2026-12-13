//! In-memory network operations. See the README for workloads and units.
mod traffic;
use std::time::Instant;

fn main() {
    println!("{:<36} {:>12} {:>12}", "operation", "ns/op", "MiB/s");
    traffic::run();
}

fn bench(name: &str, n: usize, bytes: usize, mut f: impl FnMut()) {
    for _ in 0..(n / 10).clamp(2, 500) {
        f();
    }
    let start = Instant::now();
    for _ in 0..n {
        f();
    }
    let elapsed = start.elapsed().as_secs_f64();
    let ns = elapsed * 1e9 / n as f64;
    if bytes == 0 {
        println!("{name:<36} {ns:12.2}");
    } else {
        let rate = bytes as f64 * n as f64 / elapsed / 1048576.;
        println!("{name:<36} {ns:12.2} {rate:12.2}");
    }
}
