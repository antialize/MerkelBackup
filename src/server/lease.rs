//! Maintenance leases. Deleting and replacing data requires holding the lease of the bucket, so
//! a prune can never run at the same time as something else which changes what is in use.
//!
//! Leases are only kept in memory: after a server restart old tokens are rejected, which makes
//! the holder fail rather than delete anything.

use std::collections::HashMap;
use std::time::{Duration, Instant};

/// How long a lease lasts unless renewed
pub const LEASE_TTL: Duration = Duration::from_secs(2 * 60);

struct Lease {
    token: String,
    expires: Instant,
    /// The bucket is frozen until this time. A freeze expires on its own, as whoever started it
    /// may be gone while the lease is kept alive by `with-lease`.
    frozen_until: Instant,
}

#[derive(Default)]
pub struct Leases(HashMap<String, Lease>);

impl Leases {
    fn live(&mut self, bucket: &str, now: Instant) -> Option<&mut Lease> {
        self.0.get_mut(bucket).filter(|l| l.expires > now)
    }

    fn held(&mut self, bucket: &str, token: &str, now: Instant) -> Option<&mut Lease> {
        self.live(bucket, now).filter(|l| l.token == token)
    }

    /// Take the lease of a bucket, returns false if someone else holds it
    pub fn acquire(&mut self, bucket: &str, token: &str, now: Instant) -> bool {
        if self.live(bucket, now).is_some() {
            return false;
        }
        self.0.insert(
            bucket.to_string(),
            Lease {
                token: token.to_string(),
                expires: now + LEASE_TTL,
                frozen_until: now,
            },
        );
        true
    }

    pub fn holds(&mut self, bucket: &str, token: &str, now: Instant) -> bool {
        self.held(bucket, token, now).is_some()
    }

    /// Extend a lease. An expired lease cannot be revived, as the freeze may have been relied on.
    pub fn renew(&mut self, bucket: &str, token: &str, now: Instant) -> bool {
        match self.held(bucket, token, now) {
            Some(lease) => {
                lease.expires = now + LEASE_TTL;
                true
            }
            None => false,
        }
    }

    pub fn release(&mut self, bucket: &str, token: &str, now: Instant) -> bool {
        let held = self.holds(bucket, token, now);
        if held {
            self.0.remove(bucket);
        }
        held
    }

    /// While frozen no new roots are accepted and no roots are swapped, and only then can chunks
    /// be deleted. Returns false if the lease is not held or the bucket is already frozen.
    pub fn freeze(&mut self, bucket: &str, token: &str, now: Instant) -> bool {
        match self.held(bucket, token, now) {
            Some(lease) if lease.frozen_until <= now => {
                lease.frozen_until = now + LEASE_TTL;
                true
            }
            _ => false,
        }
    }

    /// Extend a freeze. An expired freeze cannot be revived, as roots may have been stored since.
    pub fn renew_freeze(&mut self, bucket: &str, token: &str, now: Instant) -> bool {
        if !self.holds_frozen(bucket, token, now) {
            return false;
        }
        if let Some(lease) = self.held(bucket, token, now) {
            lease.frozen_until = now + LEASE_TTL;
        }
        true
    }

    pub fn unfreeze(&mut self, bucket: &str, token: &str, now: Instant) -> bool {
        match self.held(bucket, token, now) {
            Some(lease) => {
                lease.frozen_until = now;
                true
            }
            None => false,
        }
    }

    pub fn holds_frozen(&mut self, bucket: &str, token: &str, now: Instant) -> bool {
        self.held(bucket, token, now)
            .is_some_and(|l| l.frozen_until > now)
    }

    pub fn is_frozen(&mut self, bucket: &str, now: Instant) -> bool {
        self.live(bucket, now).is_some_and(|l| l.frozen_until > now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lease_is_exclusive_until_it_expires() {
        let mut leases = Leases::default();
        let start = Instant::now();
        assert!(leases.acquire("b", "one", start));
        assert!(leases.freeze("b", "one", start));
        assert!(!leases.freeze("b", "one", start));
        assert!(leases.holds_frozen("b", "one", start));
        assert!(!leases.acquire("b", "two", start));
        assert!(leases.acquire("other", "two", start));
        assert!(!leases.holds("b", "two", start));
        assert!(!leases.release("b", "two", start));

        assert!(leases.renew("b", "one", start + LEASE_TTL / 2));
        assert!(leases.holds("b", "one", start + LEASE_TTL));
        // A freeze which is not renewed expires, even though the lease is kept alive
        assert!(!leases.is_frozen("b", start + LEASE_TTL));
        assert!(!leases.renew_freeze("b", "one", start + LEASE_TTL));
        assert!(leases.freeze("b", "one", start + LEASE_TTL));
        assert!(leases.renew_freeze("b", "one", start + LEASE_TTL));
        assert!(leases.unfreeze("b", "one", start + LEASE_TTL));
        assert!(!leases.holds_frozen("b", "one", start + LEASE_TTL));

        let later = start + LEASE_TTL * 2;
        assert!(!leases.is_frozen("b", later));
        assert!(!leases.renew("b", "one", later));
        assert!(leases.acquire("b", "two", later));
        assert!(!leases.is_frozen("b", later));
        assert!(!leases.holds("b", "one", later));
    }
}
