#![cfg_attr(not(test), deny(clippy::disallowed_macros))]

fn main() {
    syq::cli_main();
}

#[cfg(test)]
mod tests {
    #[test]
    fn cli_entry_point_is_linked() {
        let entry: fn() = syq::cli_main;
        let _ = entry;
    }
}
