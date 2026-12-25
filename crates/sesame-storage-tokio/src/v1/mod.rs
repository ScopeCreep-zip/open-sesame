//! Blocking helper operations under a caller's absolute deadline.

use tokio::time::Instant;

/// Preserve the transport's own failure vocabulary across worker hand-off.
#[cfg(feature = "helper")]
pub trait ExchangeErrors<E>: Copy + Send + 'static {
    fn retired(self) -> E;
    fn worker(self, error: tokio::task::JoinError) -> E;
}

#[cfg(feature = "helper")]
#[derive(Clone, Copy)]
pub struct TokioIo<F> {
    expires: Instant,
    errors: F,
}

#[cfg(feature = "helper")]
impl<F> TokioIo<F> {
    #[must_use]
    pub const fn new(expires: Instant, errors: F) -> Self {
        Self { expires, errors }
    }
}

/// Publication may follow admission within one timer tick.
pub async fn deadline(expires: Instant) {
    let mut timer = std::pin::pin!(tokio::time::sleep_until(expires));
    std::future::poll_fn(|cx| {
        if Instant::now() >= expires {
            std::task::Poll::Ready(())
        } else {
            timer.as_mut().poll(cx)
        }
    })
    .await;
}

#[cfg(feature = "helper")]
impl<E: Send + 'static, F: ExchangeErrors<E>> sesame_storage_protocol::v1::BlockingIo<E>
    for TokioIo<F>
{
    fn deadline(self) -> impl Future<Output = ()> {
        deadline(self.expires)
    }

    fn expired(self) -> bool {
        Instant::now() >= self.expires
    }

    fn retired(self) -> E {
        self.errors.retired()
    }

    async fn schedule<R: Send + 'static>(
        self,
        job: impl FnOnce() -> R + Send + 'static,
    ) -> Result<R, E> {
        tokio::task::spawn_blocking(job)
            .await
            .map_err(|error| self.errors.worker(error))
    }
}
