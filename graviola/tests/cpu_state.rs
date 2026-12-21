#![cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]

use graviola::aead::ChaCha20Poly1305;
use graviola::hashing::Sha384;
use graviola::key_agreement::p384::{PrivateKey, PublicKey, StaticPrivateKey};
use graviola::signing::ecdsa::{P384, SigningKey, VerifyingKey};

#[cfg(target_arch = "x86_64")]
mod arch {
    use core::arch::asm;

    #[derive(Clone, Copy, Debug, PartialEq)]
    pub struct State {
        pub mxcsr: u32,
    }

    pub const DEFAULT: State = State { mxcsr: 0x1f80 };

    const FTZ: u32 = 0x8000;
    const DAZ: u32 = 0x0040;
    const ROUND_DOWN: u32 = 0x2000;
    const ROUND_UP: u32 = 0x4000;
    const ROUND_TO_ZERO: u32 = 0x6000;
    const INVALID: u32 = 0x0001;
    const PRECISION: u32 = 0x0020;
    const ALL_FLAGS: u32 = 0x003f;

    pub fn modes() -> Vec<State> {
        [
            0,
            FTZ | DAZ,
            ROUND_DOWN,
            ROUND_UP,
            ROUND_TO_ZERO | FTZ | DAZ,
            INVALID | PRECISION,
            ROUND_TO_ZERO | FTZ | DAZ | ALL_FLAGS,
        ]
        .into_iter()
        .map(|bits| State {
            mxcsr: DEFAULT.mxcsr | bits,
        })
        .collect()
    }

    pub fn state() -> State {
        let mut mxcsr = 0u32;
        // SAFETY: `stmxcsr` writes MXCSR to the four bytes at `mxcsr`.
        unsafe { asm!("stmxcsr [{}]", in(reg) &mut mxcsr, options(nostack, preserves_flags)) };
        State { mxcsr }
    }

    pub fn set_state(state: State) {
        // SAFETY: `ldmxcsr` reads the four bytes at `state.mxcsr`, which set no reserved bit.
        unsafe {
            asm!("ldmxcsr [{}]", in(reg) &state.mxcsr, options(nostack, readonly, preserves_flags))
        };
    }
}

#[cfg(target_arch = "aarch64")]
mod arch {
    use core::arch::asm;

    #[derive(Clone, Copy, Debug, PartialEq)]
    pub struct State {
        pub fpcr: u64,
        pub fpsr: u64,
        pub dit: bool,
    }

    pub const DEFAULT: State = State {
        fpcr: 0,
        fpsr: 0,
        dit: false,
    };

    const FZ: u64 = 1 << 24;
    const DN: u64 = 1 << 25;
    const ROUND_UP: u64 = 1 << 22;
    const ROUND_DOWN: u64 = 2 << 22;
    const ROUND_TO_ZERO: u64 = 3 << 22;
    const IXC: u64 = 1 << 4;
    const QC: u64 = 1 << 27;

    pub fn modes() -> Vec<State> {
        let dit = std::arch::is_aarch64_feature_detected!("dit");
        [
            (0, 0, false),
            (FZ | DN, 0, false),
            (ROUND_DOWN, 0, false),
            (ROUND_UP | FZ, 0, false),
            (0, IXC | QC, false),
            (0, 0, true),
            (ROUND_TO_ZERO | FZ | DN, IXC | QC, true),
        ]
        .into_iter()
        .filter(|&(_, _, on)| dit || !on)
        .map(|(fpcr, fpsr, dit)| State { fpcr, fpsr, dit })
        .collect()
    }

    pub fn state() -> State {
        let fpcr: u64;
        let fpsr: u64;
        // SAFETY: reads FPCR and FPSR, which every AArch64 CPU with FP has.
        unsafe {
            asm!(
                "mrs {}, fpcr",
                "mrs {}, fpsr",
                out(reg) fpcr,
                out(reg) fpsr,
                options(nomem, nostack, preserves_flags)
            )
        };
        let dit = std::arch::is_aarch64_feature_detected!("dit") && {
            let pstate: u64;
            // SAFETY: `mrs x0, DIT`, encoded so that no assembler feature is
            // needed, reads PSTATE.DIT, which the CPU has.
            unsafe {
                asm!(".inst 0xd53b42a0", out("x0") pstate, options(nomem, nostack, preserves_flags))
            };
            pstate & (1 << 24) != 0
        };
        State { fpcr, fpsr, dit }
    }

    pub fn set_state(state: State) {
        // SAFETY: writes FPCR and FPSR with values that set no reserved bit.
        unsafe {
            asm!(
                "msr fpcr, {}",
                "msr fpsr, {}",
                in(reg) state.fpcr,
                in(reg) state.fpsr,
                options(nomem, nostack, preserves_flags)
            )
        };
        if std::arch::is_aarch64_feature_detected!("dit") {
            // SAFETY: `msr DIT, #1` and `msr DIT, #0`, encoded so that no
            // assembler feature is needed, write PSTATE.DIT, which the CPU has.
            unsafe {
                match state.dit {
                    true => asm!(".inst 0xd503415f", options(nomem, nostack, preserves_flags)),
                    false => asm!(".inst 0xd503405f", options(nomem, nostack, preserves_flags)),
                }
            }
        }
    }
}

use arch::{DEFAULT, State, modes, set_state, state};

fn under<R>(mode: State, f: impl FnOnce() -> R) -> (R, State) {
    set_state(mode);
    let result = f();
    let after = state();
    set_state(DEFAULT);
    (result, after)
}

fn agree(private: &StaticPrivateKey, peer: &[u8; 97]) -> [u8; 48] {
    let peer = PublicKey::from_x962_uncompressed(peer).unwrap();
    private.diffie_hellman(&peer).unwrap().0
}

#[test]
fn p384_key_agreement_keeps_caller_fp_state() {
    let alice = StaticPrivateKey::new_random().unwrap();
    let bob = StaticPrivateKey::new_random().unwrap();
    let alice_public = alice.public_key_uncompressed();
    let bob_public = bob.public_key_uncompressed();
    let shared = agree(&alice, &bob_public);
    assert_eq!(shared, agree(&bob, &alice_public));

    for mode in modes() {
        let (result, after) = under(mode, || {
            let client = PrivateKey::new_random().unwrap();
            let server = PrivateKey::new_random().unwrap();
            let client_public = client.public_key_uncompressed();
            let server_public = server.public_key_uncompressed();
            let client_shared = client
                .diffie_hellman(&PublicKey::from_x962_uncompressed(&server_public).unwrap())
                .unwrap()
                .0;
            let server_shared = server
                .diffie_hellman(&PublicKey::from_x962_uncompressed(&client_public).unwrap())
                .unwrap()
                .0;
            (
                alice.public_key_uncompressed(),
                bob.public_key_uncompressed(),
                agree(&alice, &bob_public),
                agree(&bob, &alice_public),
                client_shared,
                server_shared,
            )
        });
        assert_eq!(after, mode, "{mode:x?} not kept by P-384 key agreement");
        let (alice_again, bob_again, alice_shared, bob_shared, client_shared, server_shared) =
            result;
        assert_eq!(alice_again, alice_public, "public key under {mode:x?}");
        assert_eq!(bob_again, bob_public, "public key under {mode:x?}");
        assert_eq!(alice_shared, shared, "shared secret under {mode:x?}");
        assert_eq!(bob_shared, shared, "shared secret under {mode:x?}");
        assert_eq!(client_shared, server_shared, "ephemeral agreement under {mode:x?}");
    }
}

#[test]
fn p384_ecdsa_keeps_caller_fp_state() {
    let message: &[&[u8]] = &[b"graviola", b" cpu state"];
    let key = SigningKey::<P384>::generate().unwrap();
    let public_key = key.private_key.public_key_uncompressed();
    let verifier = VerifyingKey::<P384>::from_x962_uncompressed(&public_key).unwrap();
    let mut reference = [0u8; 96];
    key.sign::<Sha384>(message, &mut reference).unwrap();

    for mode in modes() {
        let ((signature, own, reference_ok, tampered), after) = under(mode, || {
            let mut signature = [0u8; 96];
            key.sign::<Sha384>(message, &mut signature).unwrap();
            let own = verifier.verify::<Sha384>(message, &signature);
            let reference_ok = verifier.verify::<Sha384>(message, &reference);
            let mut bad = reference;
            bad[95] ^= 1;
            let tampered = verifier.verify::<Sha384>(message, &bad);
            (signature, own, reference_ok, tampered)
        });
        assert_eq!(after, mode, "{mode:x?} not kept by P-384 ECDSA");
        assert!(own.is_ok(), "own signature under {mode:x?}: {own:?}");
        assert!(reference_ok.is_ok(), "reference signature under {mode:x?}: {reference_ok:?}");
        assert!(tampered.is_err(), "tampered signature accepted under {mode:x?}");
        assert!(verifier.verify::<Sha384>(message, &signature).is_ok());
    }
}

#[test]
fn chacha20poly1305_keeps_caller_fp_state() {
    let aead = ChaCha20Poly1305::new([7u8; 32]);
    let nonce = [3u8; 12];
    let aad = [0x11u8; 600];
    let plain = [0x5au8; 2048];
    let mut sealed = plain;
    let mut tag = [0u8; 16];
    aead.encrypt(&nonce, &aad, &mut sealed, &mut tag);

    for mode in modes() {
        let ((ciphertext, mode_tag, opened, rejected), after) = under(mode, || {
            let mut ciphertext = plain;
            let mut mode_tag = [0u8; 16];
            aead.encrypt(&nonce, &aad, &mut ciphertext, &mut mode_tag);
            let mut opened = sealed;
            let open = aead.decrypt(&nonce, &aad, &mut opened, &tag).map(|()| opened);
            let mut bad_tag = tag;
            bad_tag[0] ^= 1;
            let mut rejected = sealed;
            let reject = aead.decrypt(&nonce, &aad, &mut rejected, &bad_tag).map(|()| rejected);
            (ciphertext, mode_tag, open, reject)
        });
        assert_eq!(after, mode, "{mode:x?} not kept by ChaCha20-Poly1305");
        assert_eq!(ciphertext, sealed, "ciphertext under {mode:x?}");
        assert_eq!(mode_tag, tag, "tag under {mode:x?}");
        assert_eq!(opened.unwrap(), plain, "opened under {mode:x?}");
        assert!(rejected.is_err(), "bad tag accepted under {mode:x?}");
    }
}
