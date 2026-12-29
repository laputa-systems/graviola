// Written for Graviola by Joe Birr-Pixton, 2024.
// SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT-0

const SIGMA: [u8; 16] = *b"expand 32-byte k";

fn quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(12);
    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(7);
}

fn double_round(state: &mut [u32; 16]) {
    quarter_round(state, 0, 4, 8, 12);
    quarter_round(state, 1, 5, 9, 13);
    quarter_round(state, 2, 6, 10, 14);
    quarter_round(state, 3, 7, 11, 15);
    quarter_round(state, 0, 5, 10, 15);
    quarter_round(state, 1, 6, 11, 12);
    quarter_round(state, 2, 7, 8, 13);
    quarter_round(state, 3, 4, 9, 14);
}

fn load_words(bytes: &[u8]) -> [u32; 16] {
    let mut words = [0u32; 16];
    for (word, chunk) in words.iter_mut().zip(bytes.chunks_exact(4)) {
        *word = u32::from_le_bytes(chunk.try_into().unwrap());
    }
    words
}

fn hchacha20(key: &[u8; 32], nonce: &[u8; 16]) -> [u8; 32] {
    let mut state = [0u32; 16];
    state[0..4].copy_from_slice(&load_words(&SIGMA)[0..4]);
    state[4..12].copy_from_slice(&load_words(key)[0..8]);
    state[12..16].copy_from_slice(&load_words(nonce)[0..4]);
    for _ in 0..10 {
        double_round(&mut state);
    }
    let mut out = [0u8; 32];
    for (i, word) in [state[0], state[1], state[2], state[3], state[12], state[13], state[14], state[15]]
        .iter()
        .enumerate()
    {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    out
}

pub(crate) struct ChaCha20 {
    state: [u32; 16],
    block: [u8; 64],
    used: usize,
}

impl ChaCha20 {
    pub(crate) fn new(key: &[u8; 32], nonce: &[u8; 16]) -> Self {
        let mut state = [0u32; 16];
        state[0..4].copy_from_slice(&load_words(&SIGMA)[0..4]);
        state[4..12].copy_from_slice(&load_words(key)[0..8]);
        state[12..16].copy_from_slice(&load_words(nonce)[0..4]);
        Self {
            state,
            block: [0u8; 64],
            used: 64,
        }
    }

    fn next_block(&mut self) {
        let mut working = self.state;
        for _ in 0..10 {
            double_round(&mut working);
        }
        for (out, (w, s)) in self.block.chunks_exact_mut(4).zip(working.iter().zip(self.state.iter())) {
            out.copy_from_slice(&w.wrapping_add(*s).to_le_bytes());
        }
        self.state[12] = self.state[12].wrapping_add(1);
        self.used = 0;
    }

    pub(crate) fn cipher(&mut self, buffer: &mut [u8]) {
        if self.used != 64 {
            self.used = 64;
        }
        for chunk in buffer.chunks_mut(64) {
            self.next_block();
            for (byte, keystream) in chunk.iter_mut().zip(self.block.iter()) {
                *byte ^= *keystream;
            }
            self.used = chunk.len();
        }
    }
}

pub(crate) struct XChaCha20(ChaCha20);

impl XChaCha20 {
    pub(crate) fn new(key: &[u8; 32], nonce: &[u8; 24]) -> Self {
        let subkey = hchacha20(key, nonce[0..16].try_into().unwrap());
        let mut full_nonce = [0u8; 16];
        full_nonce[8..16].copy_from_slice(&nonce[16..24]);
        Self(ChaCha20::new(&subkey, &full_nonce))
    }

    pub(crate) fn cipher(&mut self, buffer: &mut [u8]) {
        self.0.cipher(buffer);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn rfc8439_block_function() {
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let mut nonce = [0u8; 16];
        nonce[0..4].copy_from_slice(&1u32.to_le_bytes());
        nonce[4..16].copy_from_slice(&[0x00, 0x00, 0x00, 0x09, 0x4a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
        let mut block = [0u8; 64];
        ChaCha20::new(&key, &nonce).cipher(&mut block);
        assert_eq!(
            hex(&block),
            "05cb6eaed97c906f40e2385def35394cbccc962da667837279614323756982dda87bd18b3673b07f7b1f9173f484f65859047fbd964ba5c9da711496a86ba129"
        );
    }

    #[test]
    fn rfc8439_encryption_and_stream_split() {
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let mut full_nonce = [0u8; 16];
        full_nonce[4..16].copy_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00]);
        full_nonce[0..4].copy_from_slice(&1u32.to_le_bytes());
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let mut whole = plaintext.to_vec();
        ChaCha20::new(&key, &full_nonce).cipher(&mut whole);
        assert_eq!(
            hex(&whole),
            "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0bf91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d807ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab77937365af90bbf74a35be6b40b8eedf2785e42874d"
        );
        let mut split = plaintext.to_vec();
        let mut chacha = ChaCha20::new(&key, &full_nonce);
        chacha.cipher(&mut split[..64]);
        chacha.cipher(&mut split[64..]);
        assert_eq!(split, whole);
        let mut polykey_then_payload = plaintext.to_vec();
        let mut chacha = ChaCha20::new(&key, &full_nonce);
        let mut polykey = [0u8; 32];
        chacha.cipher(&mut polykey);
        chacha.cipher(&mut polykey_then_payload);
        let mut counter_next = full_nonce;
        counter_next[0..4].copy_from_slice(&2u32.to_le_bytes());
        let mut fresh = plaintext.to_vec();
        ChaCha20::new(&key, &counter_next).cipher(&mut fresh);
        assert_eq!(polykey_then_payload, fresh);
    }

    #[test]
    fn xchacha20_matches_chacha20_with_hchacha_subkey() {
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let mut nonce = [0u8; 24];
        nonce[0] = 0x07;
        nonce[4] = 0x3f;
        nonce[16..24].copy_from_slice(&[0x4a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let mut via_xchacha = plaintext.to_vec();
        XChaCha20::new(&key, &nonce).cipher(&mut via_xchacha);
        let subkey = hchacha20(&key, nonce[0..16].try_into().unwrap());
        let mut full_nonce = [0u8; 16];
        full_nonce[8..16].copy_from_slice(&nonce[16..24]);
        let mut via_chacha = plaintext.to_vec();
        ChaCha20::new(&subkey, &full_nonce).cipher(&mut via_chacha);
        assert_eq!(via_xchacha, via_chacha);
        assert_ne!(via_xchacha, plaintext.to_vec());
    }
}
