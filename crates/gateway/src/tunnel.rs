//! A virtax tunnel as a byte stream.
//!
//! The SDK gives a tunnel as two streams of chunks. HTTP wants one thing to read and write. Two tasks carry the bytes
//! between them through a pipe that holds little, so a side that does not read stops the other from sending: nothing
//! piles up here for a client that is slow.

use futures_util::Stream;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::mpsc;
use tokio_stream::StreamExt;
use tokio_stream::wrappers::ReceiverStream;

const PIPE: usize = 256 * 1024;
const CHUNK: usize = 64 * 1024;
const CHUNKS_WAITING: usize = 4;

/// What goes into a tunnel, and the end that writes it.
pub struct Sending {
    near: DuplexStream,
    far: tokio::io::ReadHalf<DuplexStream>,
    back: tokio::io::WriteHalf<DuplexStream>,
    chunks: mpsc::Sender<Vec<u8>>,
}

pub fn sending() -> (Sending, ReceiverStream<Vec<u8>>) {
    let (near, far) = tokio::io::duplex(PIPE);
    let (far, back) = tokio::io::split(far);
    let (chunks, sent) = mpsc::channel(CHUNKS_WAITING);
    (Sending { near, far, back, chunks }, ReceiverStream::new(sent))
}

impl Sending {
    /// Joins what comes back to what is sent, once the tunnel is open.
    pub fn answered<E: std::fmt::Display + Send + 'static>(
        self,
        mut answer: impl Stream<Item = Result<Vec<u8>, E>> + Send + Unpin + 'static,
    ) -> DuplexStream {
        let Self { near, mut far, mut back, chunks } = self;
        let sender = tokio::spawn(async move {
            loop {
                let mut chunk = Vec::with_capacity(CHUNK);
                match far.read_buf(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        if chunks.send(chunk).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });
        tokio::spawn(async move {
            while let Some(chunk) = answer.next().await {
                match chunk {
                    Ok(bytes) => {
                        if back.write_all(&bytes).await.is_err() {
                            break;
                        }
                    }
                    Err(error) => {
                        // The other end reads an early end of the stream, which HTTP tells from a whole answer.
                        tracing::debug!(%error, "a tunnel broke");
                        sender.abort();
                        break;
                    }
                }
            }
            let _ = back.shutdown().await;
        });
        near
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[tokio::test]
    async fn bytes_cross_both_ways_and_each_way_ends_by_itself() {
        let (sending, sent) = sending();
        // The machine's side: it sends back what it gets.
        let mut io = sending.answered(sent.map(Ok::<_, std::io::Error>));
        let text = vec![7u8; 3 * PIPE];
        let (mut read, mut write) = tokio::io::split(&mut io);
        let writing = async {
            write.write_all(&text).await.unwrap();
            write.shutdown().await.unwrap();
        };
        let reading = async {
            let mut back = Vec::new();
            read.read_to_end(&mut back).await.unwrap();
            back
        };
        let ((), back) = tokio::join!(writing, reading);
        assert_eq!(back, text);
    }

    #[tokio::test]
    async fn a_reader_that_stops_holds_the_machine_back() {
        let (sending, _sent) = sending();
        let (given, mut taken) = (std::sync::Arc::new(()), 0usize);
        let counting = given.clone();
        let endless = tokio_stream::iter(std::iter::repeat_with(move || {
            let _ = &counting;
            Ok::<_, std::io::Error>(vec![0u8; CHUNK])
        }));
        let mut io = sending.answered(endless);
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut buffer = vec![0u8; CHUNK];
        while let Ok(Ok(read)) = tokio::time::timeout(Duration::from_millis(1), io.read(&mut buffer)).await {
            taken += read;
            if taken > 4 * PIPE {
                break;
            }
        }
        assert!(taken > 4 * PIPE);
        // Once this end goes, the one that sends ends too, and lets go of what it held.
        drop(io);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(std::sync::Arc::strong_count(&given), 1);
    }

    #[tokio::test]
    async fn a_tunnel_that_breaks_ends_the_stream() {
        let (sending, _sent) = sending();
        let broken = tokio_stream::iter([Ok(b"half".to_vec()), Err("cut")]);
        let mut io = sending.answered(broken);
        let mut back = Vec::new();
        io.read_to_end(&mut back).await.unwrap();
        assert_eq!(back, b"half");
    }
}
