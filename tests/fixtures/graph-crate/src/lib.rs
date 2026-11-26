trait Speak {
    fn speak(&self);
}

struct Cat;
struct Dog;

impl Speak for Cat {
    fn speak(&self) {}
}

impl Speak for Dog {
    fn speak(&self) {}
}

fn via_dyn(s: &dyn Speak) {
    s.speak();
}

fn helper() {
    reachable_target();
}

fn reachable_target() {}

fn dead() {}

pub fn entry() {
    helper();
    via_dyn(&Cat);
    via_dyn(&Dog);
}
