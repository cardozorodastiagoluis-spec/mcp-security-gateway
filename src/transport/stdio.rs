use super::{TransportReader, TransportWriter};
use std::future::Future;
use std::io;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};

pub struct StdioReader<R> {
    reader: BufReader<R>,
}

pub struct StdioWriter<W> {
    writer: W,
}

impl<R: AsyncRead> StdioReader<R> {
    pub fn new(reader: R) -> Self {
        Self {
            reader: BufReader::new(reader),
        }
    }
}

impl<W> StdioWriter<W> {
    pub fn new(writer: W) -> Self {
        Self { writer }
    }
}

impl<R> TransportReader for StdioReader<R>
where
    R: AsyncRead + Unpin + Send,
{
    fn read_line(&mut self) -> impl Future<Output = io::Result<Option<String>>> + Send {
        async move {
            let mut line = String::new();

            loop {
                line.clear();
                let read = self.reader.read_line(&mut line).await?;
                if read == 0 {
                    return Ok(None);
                }

                let trimmed = line.trim_end_matches('\n').trim_end_matches('\r');
                if trimmed.is_empty() {
                    continue;
                }
                return Ok(Some(trimmed.to_string()));
            }
        }
    }
}

impl<W> TransportWriter for StdioWriter<W>
where
    W: AsyncWrite + Unpin + Send,
{
    fn write_line(&mut self, line: &str) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            self.writer.write_all(line.as_bytes()).await?;
            self.writer.write_all(b"\n").await?;
            self.writer.flush().await?;
            Ok(())
        }
    }

    fn shutdown(&mut self) -> impl Future<Output = io::Result<()>> + Send {
        async move { self.writer.shutdown().await }
    }
}