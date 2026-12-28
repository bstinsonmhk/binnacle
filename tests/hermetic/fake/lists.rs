//! A web server on loopback that publishes blocklists, and can do it badly.
//!
//! Written against sockets, because an HTTP library would refuse to send most of
//! what is tested here. One thread per connection; every response ends it.

use std::{
    collections::BTreeMap,
    fmt::Write as _,
    io::{self, BufRead, BufReader, Write},
    net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
    },
    thread::{self, JoinHandle, sleep},
    time::{Duration, Instant},
};

/// What a path serves.
#[derive(Clone, Debug)]
pub enum Page {
    /// 200 with this body and validators. 304 to a client that has it already.
    Body(Arc<[u8]>),
    /// 304 whatever the client sent.
    NotModified,
    /// This status, with an HTML page.
    Status(u16),
    /// 302 to this address.
    Redirect(String),
    /// Reads the request and says nothing more.
    Silent,
    /// Something else, later.
    After(Duration, Box<Page>),
    /// Promises all of the body, sends this many bytes of it, and hangs up.
    CutShort(Arc<[u8]>, usize),
    /// The same, with a chunked body that never gets its last chunk.
    CutShortChunked(Arc<[u8]>, usize),
    /// A good start and then these bytes again and again, for ever.
    Endless(Arc<[u8]>),
    /// Response headers without end.
    EndlessHeaders,
    /// One byte of these at a time with a pause after each, for ever.
    Trickle(Arc<[u8]>, Duration),
}

impl Page {
    pub fn text(text: impl AsRef<[u8]>) -> Self {
        Self::Body(text.as_ref().into())
    }
}

/// One request that arrived.
#[derive(Clone, Debug)]
pub struct Hit {
    pub path: String,
    /// Names in lower case.
    pub headers: BTreeMap<String, String>,
    /// Status of the response, or 0 if none was sent.
    pub status: u16,
    sent: Arc<AtomicU64>,
    over: Arc<AtomicBool>,
}

impl Hit {
    /// Bytes handed to the kernel. The client may have read fewer.
    pub fn sent(&self) -> u64 {
        self.sent.load(Relaxed)
    }

    /// Whether the connection has ended.
    pub fn over(&self) -> bool {
        self.over.load(Relaxed)
    }

    /// Whether the client asked for the page only if it has changed.
    pub fn conditional(&self) -> bool {
        ["if-none-match", "if-modified-since"]
            .iter()
            .any(|name| self.headers.contains_key(*name))
    }
}

#[derive(Default)]
struct Shared {
    pages: Mutex<BTreeMap<String, Page>>,
    hits: Mutex<Vec<Hit>>,
    /// TCP connections, whatever came of them.
    connections: AtomicU64,
    stopping: AtomicBool,
}

/// Serves pages until dropped or [stopped](Self::stop).
pub struct ListServer {
    pub address: SocketAddr,
    shared: Arc<Shared>,
    thread: Option<JoinHandle<()>>,
}

impl ListServer {
    pub fn start() -> Self {
        let mut server = Self {
            address: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            shared: Arc::default(),
            thread: None,
        };
        server.resume();
        server
    }

    /// A server that already publishes one list.
    pub fn with(path: &str, page: Page) -> Self {
        let server = Self::start();
        server.publish(path, page);
        server
    }

    /// Stops listening: connections are refused, and those in progress end.
    pub fn stop(&mut self) {
        self.shared.stopping.store(true, Relaxed);
        if let Some(thread) = self.thread.take() {
            // Wakes the thread, which waits for a connection.
            let _ = TcpStream::connect(self.address);
            thread.join().unwrap();
        }
    }

    /// Listens again, at the same address.
    pub fn resume(&mut self) {
        let listener = TcpListener::bind(self.address).unwrap();
        self.address = listener.local_addr().unwrap();
        self.shared.stopping.store(false, Relaxed);
        let shared = self.shared.clone();
        self.thread = Some(thread::spawn(move || {
            for stream in listener.incoming() {
                if shared.stopping.load(Relaxed) {
                    return;
                }
                let Ok(stream) = stream else { continue };
                shared.connections.fetch_add(1, Relaxed);
                let shared = shared.clone();
                // A client that hangs up is doing nothing wrong.
                thread::spawn(move || serve(&shared, stream).unwrap_or_default());
            }
        }));
    }

    /// Sets what a path serves from now on. The path starts with a slash.
    pub fn publish(&self, path: &str, page: Page) {
        assert!(path.starts_with('/'));
        let mut pages = self.shared.pages.lock().unwrap();
        pages.insert(path.to_owned(), page);
    }

    pub fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.address)
    }

    /// What logs, metrics and the query log call the list at this path.
    pub fn label(&self, path: &str) -> String {
        let hash = ring::digest::digest(&ring::digest::SHA256, path.as_bytes());
        let hash = data_encoding::HEXLOWER.encode(hash.as_ref());
        format!("http://{}#{}", self.address, &hash[..8])
    }

    pub fn connections(&self) -> u64 {
        self.shared.connections.load(Relaxed)
    }

    /// The requests for one path, oldest first.
    pub fn hits(&self, path: &str) -> Vec<Hit> {
        let hits = self.shared.hits.lock().unwrap();
        hits.iter()
            .filter(|hit| hit.path == path)
            .cloned()
            .collect()
    }

    /// Waits until a path has been asked for this many more times, and the
    /// responses are over.
    #[track_caller]
    pub fn wait_for_more(&self, path: &str, more: usize, limit: Duration) {
        let before = self.hits(path).len();
        let start = Instant::now();
        loop {
            let hits = self.hits(path);
            let new = hits.get(before..before + more);
            if new.is_some_and(|hits| hits.iter().all(Hit::over)) {
                return;
            }
            assert!(
                start.elapsed() < limit,
                "{path} was fetched {} times instead of {more} in {limit:?}",
                hits.len() - before
            );
            sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for ListServer {
    fn drop(&mut self) {
        self.stop();
    }
}

fn serve(shared: &Shared, stream: TcpStream) -> io::Result<()> {
    // Short, so that threads notice when the server stops.
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(Duration::from_millis(200)))?;
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let Some(path) = line.split_whitespace().nth(1).map(str::to_owned) else {
        return Ok(());
    };
    let mut headers = BTreeMap::new();
    loop {
        line.clear();
        reader.read_line(&mut line)?;
        let Some((name, value)) = line.trim_end().split_once(':') else {
            break;
        };
        headers.insert(name.to_ascii_lowercase(), value.trim().to_owned());
    }
    let page = shared.pages.lock().unwrap().get(&path).cloned();
    let mut connection = Connection {
        shared,
        stream,
        sent: Arc::default(),
        over: Arc::default(),
        index: 0,
    };
    {
        let mut hits = shared.hits.lock().unwrap();
        connection.index = hits.len();
        hits.push(Hit {
            path,
            headers: headers.clone(),
            status: 0,
            sent: connection.sent.clone(),
            over: connection.over.clone(),
        });
    }
    connection.respond(&headers, page.unwrap_or(Page::Status(404)))
}

struct Connection<'a> {
    shared: &'a Shared,
    stream: TcpStream,
    sent: Arc<AtomicU64>,
    over: Arc<AtomicBool>,
    index: usize,
}

impl Drop for Connection<'_> {
    fn drop(&mut self) {
        let _ = self.stream.shutdown(Shutdown::Both);
        self.over.store(true, Relaxed);
    }
}

impl Connection<'_> {
    fn stopping(&self) -> bool {
        self.shared.stopping.load(Relaxed)
    }

    fn respond(&mut self, request: &BTreeMap<String, String>, page: Page) -> io::Result<()> {
        match page {
            Page::Body(body) => {
                let tag = etag(&body);
                if request.get("if-none-match") == Some(&tag) {
                    return self.head(304, &format!("ETag: {tag}\r\n"));
                }
                self.head(
                    200,
                    &format!("ETag: {tag}\r\nContent-Length: {}\r\n", body.len()),
                )?;
                self.write(&body)
            }
            Page::NotModified => self.head(304, ""),
            Page::Status(status) => {
                let body = "<html><body>0.0.0.0 not-a-list.plain.test</body></html>\n";
                self.head(status, &format!("Content-Length: {}\r\n", body.len()))?;
                self.write(body.as_bytes())
            }
            Page::Redirect(to) => {
                self.head(302, &format!("Location: {to}\r\nContent-Length: 0\r\n"))
            }
            Page::Silent => self.pause(Duration::MAX),
            Page::After(delay, page) => {
                self.pause(delay)?;
                self.respond(request, *page)
            }
            Page::CutShort(body, length) => {
                self.head(200, &format!("Content-Length: {}\r\n", body.len()))?;
                self.write(&body[..length])
            }
            Page::CutShortChunked(body, length) => {
                self.head(200, "Transfer-Encoding: chunked\r\n")?;
                self.chunk(&body[..length])
            }
            Page::Endless(bytes) => {
                self.head(200, "Transfer-Encoding: chunked\r\n")?;
                let chunk = bytes.repeat(1 + 65_536 / bytes.len());
                loop {
                    self.chunk(&chunk)?;
                }
            }
            Page::EndlessHeaders => {
                self.status(200);
                self.write(b"HTTP/1.1 200 OK\r\n")?;
                loop {
                    self.write(&b"X-Padding: more\r\n".repeat(1000))?;
                }
            }
            Page::Trickle(bytes, pause) => {
                self.head(200, "Transfer-Encoding: chunked\r\n")?;
                for byte in bytes.iter().cycle() {
                    self.chunk(&[*byte])?;
                    self.pause(pause)?;
                }
                Ok(())
            }
        }
    }

    fn status(&self, status: u16) {
        self.shared.hits.lock().unwrap()[self.index].status = status;
    }

    fn head(&mut self, status: u16, headers: &str) -> io::Result<()> {
        self.status(status);
        let head = format!(
            "HTTP/1.1 {status} Whatever\r\nContent-Type: text/plain\r\nConnection: close\r\n{headers}\r\n"
        );
        self.write(head.as_bytes())
    }

    fn chunk(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.write(format!("{:x}\r\n", bytes.len()).as_bytes())?;
        self.write(bytes)?;
        self.write(b"\r\n")
    }

    /// Writes everything, unless the client goes away or the server stops.
    fn write(&mut self, mut bytes: &[u8]) -> io::Result<()> {
        while !bytes.is_empty() {
            if self.stopping() {
                return Err(io::ErrorKind::Interrupted.into());
            }
            match self.stream.write(bytes) {
                Ok(length) => {
                    self.sent.fetch_add(length as u64, Relaxed);
                    bytes = &bytes[length..];
                }
                // The client reads slowly or not at all.
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    fn pause(&self, time: Duration) -> io::Result<()> {
        let start = Instant::now();
        while start.elapsed() < time {
            // End of file, which a client that has given up causes.
            let mut probe = [0; 1];
            self.stream.set_nonblocking(true)?;
            let gone = matches!(self.stream.peek(&mut probe), Ok(0));
            self.stream.set_nonblocking(false)?;
            if self.stopping() || gone {
                return Err(io::ErrorKind::Interrupted.into());
            }
            sleep(Duration::from_millis(20).min(time));
        }
        Ok(())
    }
}

/// A different one for every body, the same for the same body.
fn etag(body: &[u8]) -> String {
    let hash = body.iter().fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| {
        (hash ^ u64::from(*byte)).wrapping_mul(0x0100_0000_01b3)
    });
    format!("\"{hash:016x}\"")
}

/// A list in the hosts format.
pub fn hosts<S: AsRef<str>>(names: &[S]) -> Page {
    let mut text = "# A list of hosts\n127.0.0.1 localhost\n::1 localhost\n".to_owned();
    for name in names {
        writeln!(text, "0.0.0.0 {}", name.as_ref()).unwrap();
    }
    Page::text(text)
}

/// A list with one plain domain per line.
pub fn domains<S: AsRef<str>>(names: &[S]) -> Page {
    let mut text = "# A list of domains\n".to_owned();
    for name in names {
        writeln!(text, "{}", name.as_ref()).unwrap();
    }
    Page::text(text)
}
