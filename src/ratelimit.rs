use std::time::Instant;

use tokio::sync::Mutex;

struct Bucket {
    tokens: f64,
    last: Instant,
}

/// Global token-bucket limiter for the HTTP RPC surface.
pub struct RateLimiter {
    inner: Mutex<Bucket>,
    rate_per_sec: f64,
    burst: f64,
}

impl RateLimiter {
    pub fn new(rate_per_sec: f64, burst: f64) -> Self {
        Self {
            inner: Mutex::new(Bucket {
                tokens: burst,
                last: Instant::now(),
            }),
            rate_per_sec,
            burst,
        }
    }

    /// Returns true when a request may proceed.
    pub async fn allow(&self) -> bool {
        let mut bucket = self.inner.lock().await;
        let elapsed = bucket.last.elapsed().as_secs_f64();
        bucket.last = Instant::now();
        bucket.tokens = (bucket.tokens + elapsed * self.rate_per_sec).min(self.burst);
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn burst_then_refill() {
        let limiter = RateLimiter::new(10.0, 2.0);
        assert!(limiter.allow().await);
        assert!(limiter.allow().await);
        assert!(!limiter.allow().await);
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert!(limiter.allow().await);
    }
}
