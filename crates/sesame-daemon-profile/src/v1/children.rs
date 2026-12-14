//! Joined ownership for context producers and delayed rotation completion.

use tokio::task::JoinSet;

pub(super) async fn finish(
    children: &mut JoinSet<()>,
    mut outcome: anyhow::Result<()>,
) -> anyhow::Result<()> {
    children.abort_all();
    while let Some(result) = children.join_next().await {
        if let Err(error) = result
            && !error.is_cancelled()
        {
            outcome = Err(match outcome {
                Ok(()) => anyhow::Error::new(error).context("profile child teardown failed"),
                Err(primary) => {
                    primary.context(format!("profile child teardown also failed: {error}"))
                }
            });
        }
    }
    outcome
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::sync::{mpsc, oneshot};
    use tokio::task::JoinSet;

    use super::finish;

    #[tokio::test]
    async fn shutdown_joins_blocked_rotation_sender_before_return() {
        let mut children = JoinSet::new();
        let (tx, mut rx) = mpsc::channel(1);
        tx.send(()).await.unwrap();
        let (owned, released) = oneshot::channel::<()>();
        let (entered, observed) = oneshot::channel();
        children.spawn(async move {
            let _owned = owned;
            entered.send(()).unwrap();
            tx.send(()).await.unwrap();
        });
        observed.await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), finish(&mut children, Ok(())))
            .await
            .unwrap()
            .unwrap();
        assert!(children.is_empty());
        assert!(released.await.is_err());
        assert_eq!(rx.recv().await, Some(()));
        assert_eq!(rx.recv().await, None);
    }

    #[tokio::test]
    async fn shutdown_preserves_child_panic_and_startup_failure() {
        let mut children = JoinSet::new();
        let task = children.spawn(async { panic!("monitor panic") });
        tokio::time::timeout(Duration::from_secs(5), async {
            while !task.is_finished() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let error = finish(
            &mut children,
            Err(anyhow::anyhow!("watcher startup failed")),
        )
        .await
        .unwrap_err();
        let details = format!("{error:#}");
        assert!(details.contains("monitor panic"));
        assert!(details.contains("watcher startup failed"));
        assert!(children.is_empty());
    }
}
