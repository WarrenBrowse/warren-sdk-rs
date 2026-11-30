//! A DNS resolver that never asks anyone.
//!
//! iroh's default resolver reads the host configuration and queries the
//! host's nameservers, outside the tunnel. A Warren endpoint has no use for
//! it: relay and probe traffic goes through the SDK's HTTP proxy, which takes
//! the host name in the `CONNECT` line and resolves it inside the tunnel, and
//! address lookup is the application's out-of-band exchange. So every query is
//! refused, and counted, which is what lets a test prove none was attempted.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use iroh::dns::{BoxIter, DnsError, Resolver, TxtRecordData};
use n0_future::boxed::BoxFuture;

/// Refuses every lookup and counts the attempts.
#[derive(Debug, Clone, Default)]
pub struct RefusingResolver {
    attempts: Arc<AtomicUsize>,
}

impl RefusingResolver {
    /// How many lookups anything has asked this resolver for.
    #[must_use]
    pub fn attempts(&self) -> usize {
        self.attempts.load(Ordering::Relaxed)
    }

    fn refuse<T: Send + 'static>(&self) -> BoxFuture<Result<BoxIter<T>, DnsError>> {
        self.attempts.fetch_add(1, Ordering::Relaxed);
        Box::pin(async { Err(n0_error::e!(DnsError::NoResponse)) })
    }
}

impl Resolver for RefusingResolver {
    fn lookup_ipv4(&self, _host: String) -> BoxFuture<Result<BoxIter<Ipv4Addr>, DnsError>> {
        self.refuse()
    }

    fn lookup_ipv6(&self, _host: String) -> BoxFuture<Result<BoxIter<Ipv6Addr>, DnsError>> {
        self.refuse()
    }

    fn lookup_txt(&self, _host: String) -> BoxFuture<Result<BoxIter<TxtRecordData>, DnsError>> {
        self.refuse()
    }

    fn clear_cache(&self) {}

    fn reset(&self) -> Box<dyn Resolver> {
        Box::new(self.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn every_lookup_fails_and_is_counted() {
        let resolver = RefusingResolver::default();

        assert!(resolver.lookup_ipv4("relay.example".into()).await.is_err());
        assert!(resolver.lookup_ipv6("relay.example".into()).await.is_err());
        assert!(resolver.lookup_txt("_iroh.example".into()).await.is_err());
        let after_reset = resolver.reset();
        assert!(after_reset.lookup_ipv4("x.example".into()).await.is_err());

        assert_eq!(resolver.attempts(), 4, "a reset resolver keeps the count");
    }
}
