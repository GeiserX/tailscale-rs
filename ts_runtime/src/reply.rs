//! A caller that waits for a delegated reply, and whether it still waits.

use core::marker::PhantomData;

use kameo::{
    Reply,
    error::BoxSendError,
    message::BoxReply,
    reply::{BoxReplySender, ReplySender},
};

/// Like [`ReplySender`], which does not tell that its caller is gone. Dropping it unanswered gives
/// the caller an error.
pub(crate) struct Waiting<R> {
    tx: BoxReplySender,
    reply: PhantomData<fn(R)>,
}

impl<R: Reply> From<ReplySender<R>> for Waiting<R> {
    fn from(sender: ReplySender<R>) -> Self {
        Self {
            tx: sender.boxed(),
            reply: PhantomData,
        }
    }
}

#[cfg(test)]
impl<R> Waiting<R> {
    /// A caller without an actor, and the end it waits on.
    pub(crate) fn for_test() -> (
        Self,
        tokio::sync::oneshot::Receiver<Result<BoxReply, BoxSendError>>,
    ) {
        let (tx, caller) = tokio::sync::oneshot::channel();
        let reply = PhantomData;
        (Self { tx, reply }, caller)
    }
}

impl<R: Reply> Waiting<R> {
    /// Whether the caller has stopped waiting.
    pub(crate) fn is_gone(&self) -> bool {
        self.tx.is_closed()
    }

    /// Return when the caller has stopped waiting.
    pub(crate) async fn gone(&mut self) {
        self.tx.closed().await;
    }

    /// Answer, as [`ReplySender::send`] does.
    pub(crate) fn send(self, reply: R) {
        let reply = reply
            .to_result()
            .map(|value| Box::new(value) as BoxReply)
            .map_err(|error| BoxSendError::HandlerError(Box::new(error)));
        drop(self.tx.send(reply));
    }
}
