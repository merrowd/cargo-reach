use smallvec::SmallVec;

fn main() {
    // Reachable: RUSTSEC-2021-0003, smallvec::SmallVec::insert_many.
    let mut v: SmallVec<[u8; 4]> = SmallVec::new();
    v.insert_many(0, [1, 2, 3]);
    // Unknown: RUSTSEC-2021-0145 names no functions and no fix can be
    // derived, so a call into atty cannot be decided either way. The
    // call has to sit outside the println! macro: syn does not see
    // calls inside a macro body, so a call there would look uncalled.
    let tty = atty::is(atty::Stream::Stdout);
    println!("tty: {tty}");
    // Unreachable: RUSTSEC-2026-0393, zstd is a dependency but is
    // never called.
    println!("{v:?}");
}
