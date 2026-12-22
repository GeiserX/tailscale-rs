//! An awaitable that loses nothing when Python cancels it.
//!
//! A future of [`future_into_py`] can: when Python cancels it while its result is on the way, the
//! result is dropped. An [`Awaitable`] only waits with such a future. It takes the value itself on
//! the event loop, in the same step that hands it to the caller.

use std::{pin::Pin, sync::Arc};

use pyo3::{exceptions::PyStopIteration, prelude::*};
use pyo3_async_runtimes::tokio::future_into_py;

/// Where an [`Awaitable`] gets its value.
pub(crate) trait Source: Send + Sync + 'static {
    /// Take the value or the error, or `None` to wait for [`ready`](Self::ready) and try again.
    fn take(&self, py: Python<'_>) -> Option<PyResult<Py<PyAny>>>;

    /// Wait until [`take`](Self::take) has something to say. It can be dropped at any point, and
    /// must then leave the value where a later call finds it.
    fn ready(self: Arc<Self>) -> Pin<Box<dyn Future<Output = ()> + Send>>;
}

/// What a method that can be cancelled without loss returns, to be awaited.
#[pyclass(module = "_internal")]
pub struct Awaitable {
    source: Arc<dyn Source>,
    /// The iterator of the Python future that waits for [`Source::ready`].
    waiting: Option<Py<PyAny>>,
}

impl Awaitable {
    pub(crate) fn new(source: Arc<dyn Source>) -> Self {
        Self {
            source,
            waiting: None,
        }
    }
}

#[pymethods]
impl Awaitable {
    fn __await__(this: PyRef<'_, Self>) -> PyRef<'_, Self> {
        this
    }

    fn __iter__(this: PyRef<'_, Self>) -> PyRef<'_, Self> {
        this
    }

    /// One step of the await: the future to wait for, or `StopIteration` with the value.
    fn __next__(&mut self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        loop {
            if let Some(waiting) = &self.waiting {
                match waiting.call_method0(py, "__next__") {
                    Err(e) if e.is_instance_of::<PyStopIteration>(py) => self.waiting = None,
                    step => return step,
                }
            }
            if let Some(value) = self.source.take(py) {
                return Err(PyStopIteration::new_err((value?,)));
            }
            let ready = Arc::clone(&self.source).ready();
            let ready = future_into_py(py, async move {
                ready.await;
                Ok(())
            })?;
            self.waiting = Some(ready.call_method0("__await__")?.unbind());
        }
    }
}
