fn main() {
    let compressed = zstd::bulk::compress(b"hello", 3).unwrap();
    println!("{} bytes", compressed.len());
}
