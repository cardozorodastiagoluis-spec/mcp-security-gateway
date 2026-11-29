pub mod stdio;

use std::future::Future;
use std::io;

/// Read side of a transport. Implemented by stdio today; SSE/HTTP later.
pub trait TransportReader {
    fn read_line(&mut self) -> impl Future<Output = io::Result<Option<String>>> + Send;
}

/// Write side of a transport.
pub trait TransportWriter {
    fn write_line(&mut self, line: &str) -> impl Future<Output = io::Result<()>> + Send;
    fn shutdown(&mut self) -> impl Future<Output = io::Result<()>> + Send;
}