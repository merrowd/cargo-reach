pub mod dict;

pub fn unchanged(x: u32) -> u32 {
    x + 1
}

pub struct Guard {
    limit: usize,
}

impl Guard {
    pub fn check(&self, n: usize) -> bool {
        n < self.limit
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn changed_test() {
        assert_eq!(super::unchanged(1), 2);
        assert_eq!(super::unchanged(2), 3);
    }
}
