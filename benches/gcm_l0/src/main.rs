//! RustCrypto alone (L0): AES-256-GCM seal with a fresh nonce from the OS, and open; the
//! key schedule done once. Same method as benches/c/bench.c `measure`: each call timed on its
//! own, a 10 % warm-up, then `secs` seconds (at least 50 calls), p50 printed.
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::Aes256Gcm;
use std::hint::black_box;
use std::time::Instant;

fn measure(name: &str, secs: f64, mut f: impl FnMut()) {
    let t = Instant::now();
    while t.elapsed().as_secs_f64() < secs / 10.0 {
        f();
    }
    let mut v: Vec<u64> = Vec::new();
    let t = Instant::now();
    while v.len() < 50 || t.elapsed().as_secs_f64() < secs {
        let s = Instant::now();
        f();
        v.push(s.elapsed().as_nanos() as u64);
    }
    v.sort_unstable();
    println!("{name} {:.2}", v[v.len() / 2] as f64 / 1000.0);
}

fn main() {
    let secs: f64 = std::env::args().nth(1).and_then(|a| a.parse().ok()).unwrap_or(0.25);
    let mut key = [0u8; 32];
    getrandom::fill(&mut key).unwrap();
    let c = Aes256Gcm::new_from_slice(&key).unwrap();
    for n in [32usize, 1024, 16384, 1048576] {
        let pt = vec![0x5au8; n];
        measure(&format!("enc/aes-256-gcm-128-96/{n}/L0"), secs, || {
            let mut nonce = [0u8; 12];
            getrandom::fill(&mut nonce).unwrap();
            black_box(c.encrypt((&nonce).into(), Payload { msg: black_box(&pt), aad: b"ad" }).unwrap());
        });
        let mut nonce = [0u8; 12];
        getrandom::fill(&mut nonce).unwrap();
        let ct = c.encrypt((&nonce).into(), Payload { msg: &pt, aad: b"ad" }).unwrap();
        measure(&format!("dec/aes-256-gcm-128-96/{n}/L0"), secs, || {
            black_box(c.decrypt((&nonce).into(), Payload { msg: black_box(&ct), aad: b"ad" }).unwrap());
        });
    }
}
