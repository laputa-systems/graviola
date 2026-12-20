use std::fmt;
use std::fmt::{Debug, Formatter};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use graviola::aead::AesGcm;
use rustls::crypto::{GetRandomFailed, TicketProducer};
use rustls::error::Error;

use super::aead::TAG_LEN;

const NONCE_LEN: usize = 12;

/// A [`TicketProducer`] that encrypts tickets with AES-256-GCM.
///
/// It does not enforce any lifetime constraint.
pub(super) struct AeadTicketer {
    key: AesGcm,
    key_name: [u8; 16],

    /// Tracks the largest ciphertext produced by `encrypt`, and
    /// uses it to early-reject `decrypt` queries that are too long.
    ///
    /// Accepting excessively long ciphertexts means a "Partitioning
    /// Oracle Attack" (see <https://eprint.iacr.org/2020/1491.pdf>)
    /// can be more efficient, though also note that these are thought
    /// to be cryptographically hard if the key is full-entropy (as it
    /// is here).
    maximum_ciphertext_len: AtomicUsize,
}

impl AeadTicketer {
    pub(super) fn new() -> Result<Arc<dyn TicketProducer>, Error> {
        let mut key = [0u8; 32];
        graviola::random::fill(&mut key).map_err(|_| GetRandomFailed)?;

        let mut key_name = [0u8; 16];
        graviola::random::fill(&mut key_name).map_err(|_| GetRandomFailed)?;

        Ok(Arc::new(Self {
            key: AesGcm::new(&key),
            key_name,
            maximum_ciphertext_len: AtomicUsize::new(0),
        }))
    }
}

impl TicketProducer for AeadTicketer {
    /// Encrypt `message` and return the ciphertext.
    fn encrypt(&self, message: &[u8]) -> Option<Vec<u8>> {
        // Random nonce, because a counter is a privacy leak.
        let mut nonce = [0u8; NONCE_LEN];
        graviola::random::fill(&mut nonce).ok()?;

        // ciphertext structure is:
        // key_name: [u8; 16]
        // nonce: [u8; 12]
        // message: [u8, _]
        // tag: [u8; 16]

        let mut ciphertext =
            Vec::with_capacity(self.key_name.len() + nonce.len() + message.len() + TAG_LEN);
        ciphertext.extend(self.key_name);
        ciphertext.extend(nonce);
        ciphertext.extend(message);
        let mut tag = [0u8; TAG_LEN];
        self.key.encrypt(
            &nonce,
            &self.key_name,
            &mut ciphertext[self.key_name.len() + NONCE_LEN..],
            &mut tag,
        );
        ciphertext.extend(tag);

        self.maximum_ciphertext_len
            .fetch_max(ciphertext.len(), Ordering::SeqCst);
        Some(ciphertext)
    }

    /// Decrypt `ciphertext` and recover the original message.
    fn decrypt(&self, ciphertext: &[u8]) -> Option<Vec<u8>> {
        if ciphertext.len() > self.maximum_ciphertext_len.load(Ordering::SeqCst) {
            return None;
        }

        let (alleged_key_name, ciphertext) = ciphertext.split_at_checked(self.key_name.len())?;
        let (nonce, ciphertext) = ciphertext.split_at_checked(NONCE_LEN)?;
        let (ciphertext, tag) =
            ciphertext.split_at_checked(ciphertext.len().checked_sub(TAG_LEN)?)?;

        // checking the key_name is the expected one, *and* then putting it into the
        // additionally authenticated data is duplicative.  this check quickly rejects
        // tickets for a different ticketer (see `TicketRotator`), while including it
        // in the AAD ensures it is authenticated independent of that check and that
        // any attempted attack on the integrity such as [^1] must happen for each
        // `key_label`, not over a population of potential keys.  this approach
        // is overall similar to [^2].
        //
        // [^1]: https://eprint.iacr.org/2020/1491.pdf
        // [^2]: "Authenticated Encryption with Key Identification", fig 6
        //       <https://eprint.iacr.org/2022/1680.pdf>
        // The key name is not secret: every ticket carries it in the clear.
        if self.key_name[..] != *alleged_key_name {
            return None;
        }

        let nonce: &[u8; NONCE_LEN] = nonce.try_into().ok()?;
        let mut out = Vec::from(ciphertext);
        self.key
            .decrypt(nonce, alleged_key_name, &mut out, tag)
            .ok()?;
        Some(out)
    }

    fn lifetime(&self) -> Duration {
        // this is not used, as this ticketer is only used via a `TicketRotator`
        // that is responsible for defining and managing the lifetime of tickets.
        Duration::ZERO
    }
}

impl Debug for AeadTicketer {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        // Note: we deliberately omit the key from the debug output.
        f.debug_struct("AeadTicketer").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;
    use core::time::Duration;

    use super::AeadTicketer;

    /// A ticketer opens the tickets it made, but not one longer than any it
    /// made, nor one too short to hold a tag, nor one changed, nor another
    /// ticketer's. Its lifetime is its rotator's to set, and its debug form
    /// leaves out its key.
    #[test]
    fn tickets() {
        let ticketer = AeadTicketer::new().unwrap();
        let ticket = ticketer.encrypt(b"session").unwrap();
        assert_eq!(ticketer.decrypt(&ticket).unwrap(), b"session");
        assert!(
            ticketer
                .decrypt(&[ticket.as_slice(), &[0]].concat())
                .is_none()
        );
        assert!(ticketer.decrypt(&ticket[..16 + 12 + 15]).is_none());
        let mut changed = ticket.clone();
        *changed.last_mut().unwrap() ^= 1;
        assert!(ticketer.decrypt(&changed).is_none());
        let other = AeadTicketer::new().unwrap();
        other.encrypt(&[0; 64]).unwrap();
        assert!(other.decrypt(&ticket).is_none());
        assert_eq!(ticketer.lifetime(), Duration::ZERO);
        assert_eq!(format!("{ticketer:?}"), "AeadTicketer { .. }");
    }
}
