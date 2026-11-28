// A workspace type named `Vec` shadows std::vec::Vec, so `Vec::new()`
// here is not the standard library constructor: it stays an unresolved
// call that could reach itoa::Buffer::new, and the advisory stays Unknown.
struct Vec;

fn main() {
    let _v = Vec::new();
    println!("done");
}
