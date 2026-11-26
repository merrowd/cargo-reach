fn main() {
    let data = [0u8; 100];
    let sizes = [100usize];
    let dict = zstd::dict::from_continuous(&data, &sizes, 4096).unwrap();
    println!("{} bytes", dict.len());
}
