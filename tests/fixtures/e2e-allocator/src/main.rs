use std::alloc::{GlobalAlloc, Layout};
use std::fs;
use std::ptr::null_mut;
use std::sync::Arc;

struct Bump;

unsafe impl GlobalAlloc for Bump {
    unsafe fn alloc(&self, _layout: Layout) -> *mut u8 {
        null_mut()
    }
    unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {}
}

#[global_allocator]
static ALLOC: Bump = Bump;

fn main() {
    // Arc::new allocates through the custom global allocator, which is
    // user code, so it stays an unresolved call that could reach
    // itoa::Buffer::new and the advisory stays Unknown.
    let _a = Arc::new(1u32);
    // Vec::new never allocates, so it is still a known-pure call and
    // does not taint the verdict on its own.
    let _v = Vec::<u8>::new();
    // fs::read allocates its buffer through the custom allocator, so it
    // stays an unresolved call that could reach itoa::Buffer::read.
    let _r = fs::read("x");
    println!("done");
}
