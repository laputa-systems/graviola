#![cfg(target_arch = "aarch64")]

use core::mem::size_of;
use core::ptr;
use std::alloc::{Layout, alloc, dealloc};

use graviola::Error;
use graviola::aead::HiAe;

#[test]
fn public_api_round_trip() {
    let hiae = HiAe::new([0x42; 32]);
    let nonce = [7u8; 16];
    let mut buf = *b"a message of an awkward length";
    let mut tag = [0u8; 16];
    hiae.encrypt(&nonce, b"header", &mut buf, &mut tag);
    assert_ne!(&buf, b"a message of an awkward length");

    let mut tampered = buf;
    tampered[0] ^= 1;
    assert_eq!(
        hiae.decrypt(&nonce, b"header", &mut tampered, &tag),
        Err(Error::DecryptFailed)
    );
    assert_eq!(tampered, [0u8; 30]);

    hiae.decrypt(&nonce, b"header", &mut buf, &tag).unwrap();
    assert_eq!(&buf, b"a message of an awkward length");
}

#[test]
fn key_is_zeroed_on_drop() {
    let layout = Layout::new::<HiAe>();
    assert_eq!(layout.size(), size_of::<[u8; 32]>());

    // SAFETY: `layout` has non-zero size.
    let addr = unsafe { alloc(layout) }.cast::<HiAe>();
    assert!(!addr.is_null());

    // SAFETY: `addr` is a valid, aligned, uninitialised allocation for a `HiAe`.
    unsafe { ptr::write(addr, HiAe::new([0xff; 32])) };
    let before = read_bytes(addr.cast());
    assert!(before.iter().all(|b| *b == 0xff));

    // SAFETY: `addr` holds an initialised `HiAe`, which is not used again.
    unsafe { ptr::drop_in_place(addr) };
    let after = read_bytes(addr.cast());

    // SAFETY: `addr` was allocated above with `layout`.
    unsafe { dealloc(addr.cast(), layout) };
    assert!(after.iter().all(|b| *b == 0), "key not cleared: {after:02x?}");
}

fn read_bytes(ptr: *const u8) -> Vec<u8> {
    (0..size_of::<HiAe>())
        // SAFETY: the caller passes an allocation of `size_of::<HiAe>()` bytes.
        .map(|i| unsafe { ptr::read_volatile(ptr.add(i)) })
        .collect()
}
