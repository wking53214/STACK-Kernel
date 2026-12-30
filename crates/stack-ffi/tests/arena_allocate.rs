//! `stack_arena_allocate` hands out one 8-byte block, so it must refuse any
//! larger request instead of returning a block the caller would overrun.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[test]
fn a_request_that_fits_the_block_is_served() {
    for size in [1, 4, 8] {
        // SAFETY: the function takes a plain size and returns a pointer or null.
        let block = unsafe { stack_ffi::stack_arena_allocate(size) };
        assert!(!block.is_null(), "a {size} byte request was refused");
    }
}

#[test]
fn a_request_larger_than_the_block_is_refused() {
    for size in [0, 9, 16, 4096, usize::MAX] {
        // SAFETY: as above.
        let block = unsafe { stack_ffi::stack_arena_allocate(size) };
        assert!(block.is_null(), "a {size} byte request got an 8 byte block");
    }
}
