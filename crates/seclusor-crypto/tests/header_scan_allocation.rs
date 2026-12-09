//! The header check before age parsing reads a bounded amount of input, so a
//! long malformed armor line ahead of the header end does not cost memory in
//! proportion to the input.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

use seclusor_crypto::{CryptoError, Identity, RecipientKind};
use secrecy::SecretString;

struct PeakTracking;

static CURRENT: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

// SAFETY: forwards every call to the system allocator unchanged and only
// records sizes.
unsafe impl GlobalAlloc for PeakTracking {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            let now = CURRENT.fetch_add(layout.size(), Ordering::SeqCst) + layout.size();
            PEAK.fetch_max(now, Ordering::SeqCst);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) };
        CURRENT.fetch_sub(layout.size(), Ordering::SeqCst);
    }
}

#[global_allocator]
static ALLOCATOR: PeakTracking = PeakTracking;

/// Peak bytes allocated while `f` runs, above what was live before it.
fn peak_during<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let before = CURRENT.load(Ordering::SeqCst);
    PEAK.store(before, Ordering::SeqCst);
    let out = f();
    (out, PEAK.load(Ordering::SeqCst) - before)
}

const LONG_LINE_BYTES: usize = 16 * 1024 * 1024;
const BOUND: usize = 1024 * 1024;

// One test, so no other test allocates while a peak is measured.
#[test]
fn a_long_armor_line_before_the_header_end_is_refused_in_bounded_memory() {
    let identity = Identity::generate(RecipientKind::Classic);

    // Armor begin marker, then one long line that never ends.
    let mut armored = b"-----BEGIN AGE ENCRYPTED FILE-----\n".to_vec();
    armored.extend(std::iter::repeat_n(b'A', LONG_LINE_BYTES));

    let (result, peak) = peak_during(|| seclusor_crypto::decrypt(&armored, &[identity]));
    assert!(
        matches!(
            result,
            Err(CryptoError::HeaderTooLarge { limit: "bytes", .. })
        ),
        "{result:?}"
    );
    assert!(peak < BOUND, "decrypt peak {peak} bytes");

    let (result, peak) = peak_during(|| seclusor_crypto::is_scrypt_ciphertext(&armored));
    assert!(
        matches!(
            result,
            Err(CryptoError::HeaderTooLarge { limit: "bytes", .. })
        ),
        "{result:?}"
    );
    assert!(peak < BOUND, "is_scrypt_ciphertext peak {peak} bytes");

    let passphrase = SecretString::from("unused".to_owned());
    let (result, peak) = peak_during(|| {
        seclusor_crypto::decrypt_armored_with_passphrase_bounded(&armored, &passphrase, 64)
    });
    assert!(
        matches!(
            result,
            Err(CryptoError::HeaderTooLarge { limit: "bytes", .. })
        ),
        "{result:?}"
    );
    assert!(
        peak < BOUND,
        "decrypt_armored_with_passphrase_bounded peak {peak} bytes"
    );

    // The binary-only passphrase path does not decode armor.
    let (result, peak) = peak_during(|| seclusor_crypto::decrypt_with_passphrase(&armored, "x"));
    assert!(
        matches!(result, Err(CryptoError::InvalidCiphertext)),
        "{result:?}"
    );
    assert!(peak < BOUND, "decrypt_with_passphrase peak {peak} bytes");

    // Binary input with one long line and no header end.
    let mut binary = b"age-encryption.org/v1\n-> X25519 ".to_vec();
    binary.extend(std::iter::repeat_n(b'A', LONG_LINE_BYTES));
    let (result, peak) = peak_during(|| seclusor_crypto::decrypt_with_passphrase(&binary, "x"));
    assert!(
        matches!(
            result,
            Err(CryptoError::HeaderTooLarge { limit: "bytes", .. })
        ),
        "{result:?}"
    );
    assert!(
        peak < BOUND,
        "binary decrypt_with_passphrase peak {peak} bytes"
    );
}
