//! Traits shared across the crate.

use tokio::io;

/// A reader with a buffer for inspecting data before consuming it.
pub trait Prebufferable: Send + Unpin {
    /// Returns whether the buffer has reached its size limit.
    fn is_full(&self) -> bool;
    /// Returns the unconsumed buffered bytes.
    fn buffer(&self) -> &[u8];

    /// Discards up to `n` bytes from the front of the buffer.
    fn discard(&mut self, n: usize);

    /// Buffers more data from the inner reader.
    fn buffer_more(&mut self) -> impl Future<Output = io::Result<usize>> + Send;
}
