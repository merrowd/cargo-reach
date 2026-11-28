use std::fs;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::{Arc, Mutex};

fn check_hook(hook: &[String]) -> bool {
    hook.is_empty()
}

fn push_home(mut home: PathBuf) -> PathBuf {
    home.push("rsspls");
    home
}

fn main() {
    // Every call below is a standard library constructor or helper
    // that cannot call into itoa: the RUSTSEC-2026-9999 advisory for
    // itoa::Buffer::new is Unreachable, not Unknown.
    let v = Vec::<u8>::new();
    let s = String::new();
    let p = Path::new("x");
    let b = PathBuf::new();
    let a = Arc::new(1u32);
    let m = Mutex::new(1u32);
    let r = Rc::new(1u32);
    let _empty = v.is_empty() || s.is_empty();
    let _hook_empty = check_hook(&[]);
    let mut items = Vec::<u8>::new();
    items.push(1);
    let _items_empty = items.is_empty();
    let mut text = String::new();
    text.push('a');
    text.push_str("b");
    let home = push_home(PathBuf::from("/home"));
    // Standard library module functions and helpers: none of these can
    // call itoa::Buffer::read or itoa::Buffer::write, so the
    // RUSTSEC-2026-9998 advisory is Unreachable, not Unknown.
    let _r = fs::read("x");
    let _w = fs::write("y", b"z");
    let title: &str = " x ";
    let _t = title.trim();
    println!("{v:?} {s:?} {p:?} {b:?} {a:?} {m:?} {r:?} {items:?} {text:?} {home:?}");
}
