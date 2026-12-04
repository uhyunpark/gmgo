//! Streaming redaction of secret values.
//!
//! Some APIs echo (parts of) the key back in error messages, and a command
//! run with `gmgo run` may print what it was given. The proxy runs every
//! response body through [`scrub_stream`], and `gmgo run` runs captured
//! output through a [`Scrubber`], so a value that slips out verbatim is
//! replaced before an agent reads it. A value that is transformed first
//! (base64, split up) still gets through: this catches accidents, not intent.

use bytes::Bytes;
use futures_util::{Stream, StreamExt};
use zeroize::Zeroizing;

pub const REDACTED: &[u8] = b"[REDACTED-by-gmgo]";

/// Values shorter than this are not scrubbed (too many false positives).
pub const MIN_NEEDLE: usize = 8;

/// Replaces every occurrence of some values in a stream of chunks.
///
/// Only a tail that could still grow into a value is held back, so output
/// that has nothing to do with the values is passed on at once (a long
/// keypair would otherwise delay the last few hundred bytes of every
/// streamed response).
pub struct Scrubber {
    /// Longest first, so the longest match wins.
    needles: Vec<Zeroizing<Vec<u8>>>,
    carry: Zeroizing<Vec<u8>>,
}

impl Scrubber {
    pub fn new(needles: impl IntoIterator<Item = Zeroizing<Vec<u8>>>) -> Self {
        let mut needles: Vec<_> = needles
            .into_iter()
            .filter(|n| n.len() >= MIN_NEEDLE)
            .collect();
        needles.sort_by_key(|n| std::cmp::Reverse(n.len()));
        Self {
            needles,
            carry: Zeroizing::new(Vec::new()),
        }
    }

    /// No value is long enough to scrub, so output can pass through untouched.
    pub fn is_empty(&self) -> bool {
        self.needles.is_empty()
    }

    pub fn push(&mut self, chunk: &[u8]) -> Vec<u8> {
        self.carry.extend_from_slice(chunk);
        let buf = std::mem::take(&mut self.carry);
        let (out, held) = self.scan(&buf, false);
        self.carry.extend_from_slice(&buf[held..]);
        out
    }

    /// The end of the stream: whatever was held back cannot become a value now.
    pub fn finish(&mut self) -> Vec<u8> {
        let buf = std::mem::take(&mut self.carry);
        self.scan(&buf, true).0
    }

    /// The scrubbed output, and where the held-back tail starts.
    fn scan(&self, buf: &[u8], last: bool) -> (Vec<u8>, usize) {
        let mut out = Vec::with_capacity(buf.len());
        let mut i = 0;
        while i < buf.len() {
            let rest = &buf[i..];
            let partial = |n: &Zeroizing<Vec<u8>>| n.len() > rest.len() && n.starts_with(rest);
            if !last && self.needles.iter().any(partial) {
                return (out, i);
            }
            if let Some(n) = self.needles.iter().find(|n| rest.starts_with(n)) {
                out.extend_from_slice(REDACTED);
                i += n.len();
            } else {
                out.push(buf[i]);
                i += 1;
            }
        }
        (out, i)
    }
}

pub fn scrub_stream<S, E>(
    inner: S,
    needle: Zeroizing<Vec<u8>>,
) -> impl Stream<Item = Result<Bytes, E>> + Send + 'static
where
    S: Stream<Item = Result<Bytes, E>> + Send + Unpin + 'static,
    E: Send + 'static,
{
    struct St<S> {
        inner: S,
        scrubber: Scrubber,
        done: bool,
    }

    let state = St {
        inner,
        scrubber: Scrubber::new([needle]),
        done: false,
    };

    futures_util::stream::unfold(state, move |mut st| async move {
        if st.done {
            return None;
        }
        loop {
            match st.inner.next().await {
                Some(Ok(chunk)) => {
                    if st.scrubber.is_empty() {
                        return Some((Ok(chunk), st));
                    }
                    let out = st.scrubber.push(&chunk);
                    if !out.is_empty() {
                        return Some((Ok(Bytes::from(out)), st));
                    }
                }
                Some(Err(e)) => {
                    st.done = true;
                    return Some((Err(e), st));
                }
                None => {
                    st.done = true;
                    let rest = st.scrubber.finish();
                    if rest.is_empty() {
                        return None;
                    }
                    return Some((Ok(Bytes::from(rest)), st));
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn run(chunks: &[&str], needle: &str) -> String {
        let items: Vec<Result<Bytes, ()>> = chunks
            .iter()
            .map(|c| Ok(Bytes::copy_from_slice(c.as_bytes())))
            .collect();
        let s = scrub_stream(
            futures_util::stream::iter(items),
            Zeroizing::new(needle.as_bytes().to_vec()),
        );
        let out: Vec<Result<Bytes, ()>> = s.collect().await;
        out.into_iter()
            .map(|b| String::from_utf8(b.unwrap().to_vec()).unwrap())
            .collect()
    }

    #[tokio::test]
    async fn redacts_across_chunks() {
        let key = "sk-secret-123456";
        assert_eq!(
            run(&["bad key sk-secret-123456!"], key).await,
            "bad key [REDACTED-by-gmgo]!"
        );
        assert_eq!(
            run(&["bad key sk-sec", "ret-12", "3456 end"], key).await,
            "bad key [REDACTED-by-gmgo] end"
        );
        assert_eq!(run(&["a", "b", "c"], key).await, "abc");
        assert_eq!(
            run(&["sk-secret-123456sk-secret-123456"], key).await,
            "[REDACTED-by-gmgo][REDACTED-by-gmgo]"
        );
        assert_eq!(run(&[], key).await, "");
    }

    #[tokio::test]
    async fn short_values_pass_through() {
        assert_eq!(run(&["pw pw"], "pw").await, "pw pw");
    }

    fn scrubber(needles: &[&str]) -> Scrubber {
        Scrubber::new(
            needles
                .iter()
                .map(|n| Zeroizing::new(n.as_bytes().to_vec())),
        )
    }

    fn text(b: Vec<u8>) -> String {
        String::from_utf8(b).unwrap()
    }

    #[test]
    fn holds_back_only_a_possible_start() {
        let mut s = scrubber(&["sk-secret-123456"]);
        // Nothing here can start the value, so all of it goes out at once.
        assert_eq!(text(s.push(b"progress 40%\n")), "progress 40%\n");
        assert_eq!(text(s.push(b"key=sk-sec")), "key=");
        assert_eq!(text(s.push(b"ret-123456 ok")), "[REDACTED-by-gmgo] ok");
        assert_eq!(text(s.push(b"sk-")), "");
        assert_eq!(text(s.push(b"x")), "sk-x");
        assert_eq!(text(s.push(b" sk-sec")), " ");
        assert_eq!(text(s.finish()), "sk-sec");
    }

    #[test]
    fn several_values_longest_first() {
        let mut s = scrubber(&["password1", "password123", "[1,2,3,4,5]"]);
        let out = s.push(b"a password123 b password1 c [1,2,3,4,5]");
        assert_eq!(
            text(out) + &text(s.finish()),
            "a [REDACTED-by-gmgo] b [REDACTED-by-gmgo] c [REDACTED-by-gmgo]"
        );
        // A shorter value that is the start of a longer one waits until the longer one is ruled out.
        let mut s = scrubber(&["password1", "password123"]);
        assert_eq!(text(s.push(b"password12")), "");
        assert_eq!(text(s.push(b"3!")), "[REDACTED-by-gmgo]!");
    }

    #[test]
    fn nothing_to_scrub() {
        let mut s = scrubber(&["short"]);
        assert!(s.is_empty());
        assert_eq!(text(s.push(b"short")), "short");
    }
}
