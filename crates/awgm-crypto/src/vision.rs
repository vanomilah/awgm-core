use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use crate::reality::Tls13Stream;

const VISION_BUF: usize = 8192;
const VISION_FILTER_N: u8 = 8;
const VISION_CMD_CONTINUE: u8 = 0;
const VISION_CMD_END: u8 = 1;
const VISION_CMD_DIRECT: u8 = 2;

const PAD_SHORT_THRESHOLD: usize = 900;
const PAD_LONG_RANGE: usize = 500;
const PAD_LONG_BASE: usize = 900;
const PAD_SHORT_RANGE: usize = 256;

fn rnd_below(limit: usize) -> usize {
    if limit == 0 {
        return 0;
    }
    let mut b = [0u8; 2];
    if getrandom::getrandom(&mut b).is_err() {
        return limit / 2;
    }
    (u16::from_be_bytes(b) as usize) % limit
}

fn has_tls13_version(b: &[u8]) -> bool {
    const SV: [u8; 6] = [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];
    b.windows(SV.len()).any(|w| w == SV)
}

fn whole_tls_app_records(b: &[u8]) -> bool {
    let mut i = 0;
    while i < b.len() {
        if b.len() - i < 5 || b[i] != 0x17 || b[i + 1] != 0x03 || b[i + 2] != 0x03 {
            return false;
        }
        let len = u16::from_be_bytes([b[i + 3], b[i + 4]]) as usize;
        i += 5;
        if len == 0 || b.len() - i < len {
            return false;
        }
        i += len;
    }
    !b.is_empty()
}

fn reshape_at(b: &[u8]) -> usize {
    if b.len() < VISION_BUF - 21 {
        return b.len();
    }
    let mut i = b.len() - 3;
    loop {
        if b[i] == 0x17 && b[i + 1] == 0x03 && b[i + 2] == 0x03 {
            break;
        }
        if i == 0 {
            return VISION_BUF / 2;
        }
        i -= 1;
    }
    if !(21..=VISION_BUF - 21).contains(&i) {
        VISION_BUF / 2
    } else {
        i
    }
}

/// Pure-Rust XTLS-Vision framing state machine matching Xray `proxy/proxy.go` & `tunvless/vision.c`.
pub struct VisionState {
    uuid: [u8; 16],
    allow_direct: bool,
    is_server: bool,
    need_uuid: bool,
    filter_left: u8,
    sh_left: i32,
    sh_buf: Vec<u8>,
    sh_tail: [u8; 5],
    sh_tail_len: u8,
    cipher: u16,
    is_tls: bool,
    tls12_or_above: bool,
    enable_xtls: bool,
    is_padding: bool,
    pub tx_switch_direct: bool,

    // RX unwrap state
    recv_uuid_seen: bool,
    recv_done: bool,
    pub recv_direct: bool,
    rx_pre: [u8; 21],
    rx_pre_n: usize,
    rx_hdr: [u8; 5],
    rx_hdr_n: usize,
    rx_data_left: usize,
    rx_pad_left: usize,
    rx_end_after: bool,
    rx_direct_after: bool,
}

impl VisionState {
    pub fn new(uuid: [u8; 16]) -> Self {
        Self::new_with_direct(uuid, true)
    }

    /// Creates a server-side `VisionState` where uplink (RX, unwrapped from client) carries
    /// the inner TLS ClientHello (`filter_client_hello`) and downlink (TX, wrapped toward client)
    /// carries the inner TLS ServerHello (`filter_packet`).
    pub fn new_server(uuid: [u8; 16]) -> Self {
        let mut st = Self::new_with_direct(uuid, true);
        st.is_server = true;
        st
    }

    pub fn new_with_direct(uuid: [u8; 16], allow_direct: bool) -> Self {
        Self {
            uuid,
            allow_direct,
            is_server: false,
            need_uuid: true,
            filter_left: VISION_FILTER_N,
            sh_left: -1,
            sh_buf: Vec::new(),
            sh_tail: [0u8; 5],
            sh_tail_len: 0,
            cipher: 0,
            is_tls: false,
            tls12_or_above: false,
            enable_xtls: false,
            is_padding: true,
            tx_switch_direct: false,
            recv_uuid_seen: false,
            recv_done: false,
            recv_direct: false,
            rx_pre: [0u8; 21],
            rx_pre_n: 0,
            rx_hdr: [0u8; 5],
            rx_hdr_n: 0,
            rx_data_left: 0,
            rx_pad_left: 0,
            rx_end_after: false,
            rx_direct_after: false,
        }
    }

    pub fn is_filtering(&self) -> bool {
        self.filter_left > 0
    }

    /// Inspects client-to-server payload bytes strictly for an inner TLS ClientHello
    /// (used on the server side after unwrapping uplink Vision frames).
    pub fn filter_client_hello(&mut self, data: &[u8]) {
        if !self.is_filtering() {
            return;
        }
        for chunk in data.chunks(VISION_BUF) {
            if !self.is_filtering() {
                break;
            }
            self.filter_tx_packet(chunk);
        }
    }

    fn filter_tx_packet(&mut self, b: &[u8]) {
        if self.filter_left == 0 {
            return;
        }
        self.filter_left -= 1;
        if !self.allow_direct {
            return;
        }
        if b.len() >= 6 && b[0] == 0x16 && b[1] == 0x03 && b[5] == 0x01 {
            self.is_tls = true;
        }
    }

    pub fn filter_packet(&mut self, b: &[u8]) -> bool {
        if self.filter_left == 0 {
            return false;
        }
        self.filter_left -= 1;
        // On non-direct streams (e.g. VLESS XUDP / CommandMux), never scan inner payload for TLS
        // signatures — otherwise arbitrary UDP bytes matching 0x16 0x03 0x03 ... 0x02 at a chunk
        // boundary could latch `tls12_or_above = true` and trap TX in `long_pad` forever.
        if !self.allow_direct {
            return false;
        }
        if self.sh_left <= 0 && b.len() >= 6 {
            if b[0] == 0x16 && b[1] == 0x03 && b[2] == 0x03 && b[5] == 0x02 {
                self.sh_left = u16::from_be_bytes([b[3], b[4]]) as i32 + 5;
                self.tls12_or_above = true;
                self.is_tls = true;
                self.sh_buf.clear();
                self.sh_tail_len = 0;
            } else if b[0] == 0x16 && b[1] == 0x03 && b[5] == 0x01 {
                self.is_tls = true;
            }
        }
        if self.sh_left > 0 {
            const MAX_SH_HDR: usize = 304;
            let end = (self.sh_left as usize).min(b.len());
            self.sh_left -= b.len().min(i32::MAX as usize) as i32;
            let slice = &b[..end];
            if self.sh_buf.len() < MAX_SH_HDR {
                let take = slice.len().min(MAX_SH_HDR - self.sh_buf.len());
                self.sh_buf.extend_from_slice(&slice[..take]);
            }
            if self.cipher == 0 && self.sh_buf.len() >= 46 {
                let at = 44 + self.sh_buf[43] as usize;
                if at + 2 <= self.sh_buf.len() {
                    self.cipher = u16::from_be_bytes([self.sh_buf[at], self.sh_buf[at + 1]]);
                }
            }

            let tail_len = self.sh_tail_len as usize;
            let mut boundary = [0u8; 10];
            let head_take = slice.len().min(5);
            boundary[..tail_len].copy_from_slice(&self.sh_tail[..tail_len]);
            boundary[tail_len..tail_len + head_take].copy_from_slice(&slice[..head_take]);
            let found_tls13 =
                has_tls13_version(&boundary[..tail_len + head_take]) || has_tls13_version(slice);

            if slice.len() >= 5 {
                self.sh_tail.copy_from_slice(&slice[slice.len() - 5..]);
                self.sh_tail_len = 5;
            } else if !slice.is_empty() {
                let combined_len = tail_len + slice.len();
                let keep = combined_len.min(5);
                let start = combined_len - keep;
                let mut tmp = [0u8; 10];
                tmp[..tail_len].copy_from_slice(&self.sh_tail[..tail_len]);
                tmp[tail_len..combined_len].copy_from_slice(slice);
                self.sh_tail[..keep].copy_from_slice(&tmp[start..combined_len]);
                self.sh_tail_len = keep as u8;
            }

            if found_tls13 {
                if (0x1301..=0x1304).contains(&self.cipher) {
                    self.enable_xtls = true;
                }
                self.sh_buf = Vec::new();
                self.sh_tail_len = 0;
                self.filter_left = 0;
                return true;
            }
            if self.sh_left <= 0 {
                self.sh_buf = Vec::new();
                self.sh_tail_len = 0;
                self.filter_left = 0;
                return true;
            }
        }
        false
    }

    fn put_frame(&mut self, out: &mut Vec<u8>, cmd: u8, b: &[u8], long_pad: bool) {
        let mut pad = if b.len() < PAD_SHORT_THRESHOLD && long_pad {
            (rnd_below(PAD_LONG_RANGE) + PAD_LONG_BASE).saturating_sub(b.len())
        } else {
            rnd_below(PAD_SHORT_RANGE)
        };
        let max_pad = (VISION_BUF - 21).saturating_sub(b.len());
        if pad > max_pad {
            pad = max_pad;
        }
        if self.need_uuid {
            out.extend_from_slice(&self.uuid);
            self.need_uuid = false;
        }
        out.push(cmd);
        out.extend_from_slice(&(b.len() as u16).to_be_bytes());
        out.extend_from_slice(&(pad as u16).to_be_bytes());
        out.extend_from_slice(b);
        let start = out.len();
        out.resize(start + pad, 0);
    }

    /// Wraps `data` into Vision padded frame(s) if padding is active.
    /// Returns `None` when padding has already ended (caller should write `data` plain).
    pub fn wrap(&mut self, data: &[u8], may_direct: bool, out: &mut Vec<u8>) -> bool {
        if self.is_filtering() {
            for chunk in data.chunks(VISION_BUF) {
                if !self.is_filtering() {
                    break;
                }
                if self.is_server {
                    self.filter_packet(chunk);
                } else {
                    self.filter_tx_packet(chunk);
                }
            }
        }
        if !self.is_padding {
            return false;
        }
        let xtls = may_direct && self.allow_direct && self.enable_xtls;
        let ender = if xtls {
            VISION_CMD_DIRECT
        } else {
            VISION_CMD_END
        };
        let complete = whole_tls_app_records(data);
        let mut lng = self.is_tls;

        let mut offset = 0;
        if data.is_empty() {
            self.put_frame(out, VISION_CMD_CONTINUE, &[], lng);
            return true;
        }
        while offset < data.len() {
            let sn = (data.len() - offset).min(VISION_BUF);
            let slice = &data[offset..offset + sn];
            let cut = reshape_at(slice);
            let parts: [&[u8]; 2] = [&slice[..cut], &slice[cut..]];
            for (idx, part) in parts.iter().enumerate() {
                if part.is_empty() {
                    continue;
                }
                let part_end = offset + if idx == 0 { cut } else { sn };
                let last = part_end == data.len();
                let mut frame_lng = lng;
                let cmd;
                if self.is_tls
                    && part.len() >= 6
                    && part[0] == 0x17
                    && part[1] == 0x03
                    && part[2] == 0x03
                    && complete
                {
                    if xtls {
                        self.tx_switch_direct = true;
                    }
                    cmd = if last { ender } else { VISION_CMD_CONTINUE };
                    frame_lng = true;
                    self.is_padding = false;
                    lng = false;
                } else if !self.tls12_or_above && self.filter_left <= 1 {
                    self.is_padding = false;
                    self.put_frame(out, VISION_CMD_END, part, lng);
                    let rest = &data[part_end..];
                    out.extend_from_slice(rest);
                    return true;
                } else {
                    cmd = if last && !self.is_padding {
                        ender
                    } else {
                        VISION_CMD_CONTINUE
                    };
                }
                self.put_frame(out, cmd, part, frame_lng);
            }
            offset += sn;
        }
        true
    }

    fn finish_rx_frame(&mut self) {
        self.recv_done = true;
        self.recv_direct = self.rx_direct_after;
    }

    /// Unwraps incoming stream bytes from server into `dst`.
    /// Stops as soon as `recv_direct` flips true so the caller can switch the underlying TLS stream
    /// to direct mode before reading any further bytes!
    pub fn unwrap_into(&mut self, input: &[u8], dst: &mut Vec<u8>) -> io::Result<usize> {
        let mut pos = 0;
        while pos < input.len() {
            if self.recv_done {
                if self.recv_direct {
                    // Caller must switch underlying stream to direct first if remaining bytes exist
                    dst.extend_from_slice(&input[pos..]);
                    pos = input.len();
                } else {
                    dst.extend_from_slice(&input[pos..]);
                    pos = input.len();
                }
                break;
            }

            if !self.recv_uuid_seen {
                while self.rx_pre_n < 21 && pos < input.len() {
                    self.rx_pre[self.rx_pre_n] = input[pos];
                    self.rx_pre_n += 1;
                    pos += 1;
                }
                if self.rx_pre_n < 21 {
                    break;
                }
                if self.rx_pre[..16] != self.uuid {
                    // Server did not wrap with Vision UUID -> stream is plain
                    self.recv_done = true;
                    dst.extend_from_slice(&self.rx_pre[..self.rx_pre_n]);
                    continue;
                }
                self.recv_uuid_seen = true;
                self.rx_hdr.copy_from_slice(&self.rx_pre[16..21]);
                self.rx_hdr_n = 5;
            }

            if self.rx_data_left > 0 {
                let take = self.rx_data_left.min(input.len() - pos);
                dst.extend_from_slice(&input[pos..pos + take]);
                self.rx_data_left -= take;
                pos += take;
                if self.rx_data_left == 0 && self.rx_pad_left == 0 && self.rx_end_after {
                    self.finish_rx_frame();
                }
                continue;
            }

            if self.rx_pad_left > 0 {
                let take = self.rx_pad_left.min(input.len() - pos);
                self.rx_pad_left -= take;
                pos += take;
                if self.rx_pad_left == 0 && self.rx_end_after {
                    self.finish_rx_frame();
                }
                continue;
            }

            while self.rx_hdr_n < 5 && pos < input.len() {
                self.rx_hdr[self.rx_hdr_n] = input[pos];
                self.rx_hdr_n += 1;
                pos += 1;
            }
            if self.rx_hdr_n < 5 {
                break;
            }

            let cmd = self.rx_hdr[0];
            if cmd > VISION_CMD_DIRECT {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid XTLS-Vision command byte: {cmd}"),
                ));
            }
            if cmd == VISION_CMD_DIRECT && !self.allow_direct {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected XTLS-Vision DIRECT command on non-direct stream",
                ));
            }
            self.rx_data_left = u16::from_be_bytes([self.rx_hdr[1], self.rx_hdr[2]]) as usize;
            self.rx_pad_left = u16::from_be_bytes([self.rx_hdr[3], self.rx_hdr[4]]) as usize;
            self.rx_end_after = cmd == VISION_CMD_END || cmd == VISION_CMD_DIRECT;
            self.rx_direct_after = cmd == VISION_CMD_DIRECT;
            self.rx_hdr_n = 0;

            if self.rx_data_left == 0 && self.rx_pad_left == 0 && self.rx_end_after {
                self.finish_rx_frame();
            }
        }
        Ok(pos)
    }

    /// Flushes any `< 21` buffered non-Vision bytes when EOF arrives before UUID confirmation.
    pub fn flush_eof_pre(&mut self, dst: &mut Vec<u8>) -> bool {
        if !self.recv_done && !self.recv_uuid_seen && self.rx_pre_n > 0 {
            dst.extend_from_slice(&self.rx_pre[..self.rx_pre_n]);
            self.rx_pre_n = 0;
            self.recv_done = true;
            true
        } else {
            false
        }
    }
}

/// AsyncRead/AsyncWrite wrapper implementing `xtls-rprx-vision` over `Tls13Stream<S>`,
/// including VLESS request header prepending on first write, VLESS response header stripping on first read,
/// and zero-copy direct-copy handoff to raw underlying I/O when inner TLS 1.3 is detected.
pub struct VisionTls13Stream<S = TcpStream> {
    inner: Tls13Stream<S>,
    state: VisionState,
    pending_vless_req: Option<Vec<u8>>,
    vless_resp_parsed: bool,
    vless_resp_buf: Vec<u8>,
    rx_out: Vec<u8>,
    rx_out_pos: usize,
    tx_buf: Vec<u8>,
    tx_buf_pos: usize,
    pending_tx_direct: bool,
    may_direct: bool,
}

impl<S: AsyncRead + AsyncWrite + Unpin> VisionTls13Stream<S> {
    pub fn new(
        mut inner: Tls13Stream<S>,
        uuid: [u8; 16],
        vless_req_header: Vec<u8>,
        may_direct: bool,
    ) -> Self {
        // Disable multi-record batching while Vision RX is active so a coalesced
        // `VISION_CMD_DIRECT` outer record + first raw inner TLS record never get decrypted
        // with the outer REALITY cipher before `enable_read_direct()` runs.
        inner.set_batch_read(false);
        Self {
            inner,
            state: VisionState::new_with_direct(uuid, may_direct),
            pending_vless_req: Some(vless_req_header),
            vless_resp_parsed: false,
            vless_resp_buf: Vec::with_capacity(16),
            rx_out: Vec::with_capacity(16_384),
            rx_out_pos: 0,
            tx_buf: Vec::with_capacity(16_384),
            tx_buf_pos: 0,
            pending_tx_direct: false,
            may_direct,
        }
    }

    fn flush_tx_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.tx_buf_pos < self.tx_buf.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.tx_buf[self.tx_buf_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "TLS stream closed during Vision flush",
                    )));
                }
                Poll::Ready(Ok(n)) => self.tx_buf_pos += n,
            }
        }
        self.tx_buf.clear();
        self.tx_buf_pos = 0;

        if self.pending_tx_direct {
            match Pin::new(&mut self.inner).poll_flush(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    self.inner.enable_write_direct();
                    self.pending_tx_direct = false;
                }
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for VisionTls13Stream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();

        if this.rx_out_pos < this.rx_out.len() {
            let avail = &this.rx_out[this.rx_out_pos..];
            let n = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..n]);
            this.rx_out_pos += n;
            if this.rx_out_pos == this.rx_out.len() {
                this.rx_out.clear();
                this.rx_out_pos = 0;
            }
            return Poll::Ready(Ok(()));
        }

        // Fast path: once VLESS response parsed & Vision RX is finished, read straight from Tls13Stream
        if this.vless_resp_parsed && this.state.recv_done {
            if !this.state.recv_direct {
                this.inner.set_batch_read(true);
            }
            return Pin::new(&mut this.inner).poll_read(cx, buf);
        }

        let mut tmp = vec![0u8; 16_384];
        loop {
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        if !this.vless_resp_parsed && !this.vless_resp_buf.is_empty() {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "truncated VLESS response header at EOF",
                            )));
                        }
                        if this.vless_resp_parsed && this.state.flush_eof_pre(&mut this.rx_out) {
                            let avail = &this.rx_out[this.rx_out_pos..];
                            let n = avail.len().min(buf.remaining());
                            buf.put_slice(&avail[..n]);
                            this.rx_out_pos += n;
                            if this.rx_out_pos == this.rx_out.len() {
                                this.rx_out.clear();
                                this.rx_out_pos = 0;
                            }
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Ok(()));
                    }

                    let data: &[u8] = filled;
                    if !this.vless_resp_parsed {
                        this.vless_resp_buf.extend_from_slice(data);
                        if this.vless_resp_buf.len() < 2 {
                            continue;
                        }
                        if this.vless_resp_buf[0] != 0 {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!(
                                    "unexpected VLESS response version {}",
                                    this.vless_resp_buf[0]
                                ),
                            )));
                        }
                        let addon_len = this.vless_resp_buf[1] as usize;
                        if this.vless_resp_buf.len() < 2 + addon_len {
                            continue;
                        }
                        let leftover = this.vless_resp_buf.split_off(2 + addon_len);
                        this.vless_resp_buf.clear();
                        this.vless_resp_parsed = true;
                        if leftover.is_empty() {
                            continue;
                        }
                        if let Err(e) = this.state.unwrap_into(&leftover, &mut this.rx_out) {
                            return Poll::Ready(Err(e));
                        }
                    } else {
                        if let Err(e) = this.state.unwrap_into(data, &mut this.rx_out) {
                            return Poll::Ready(Err(e));
                        }
                    }

                    if this.state.is_filtering() && !this.rx_out.is_empty() {
                        let copy = this.rx_out.clone();
                        for chunk in copy.chunks(VISION_BUF) {
                            if this.state.filter_packet(chunk) {
                                break;
                            }
                        }
                    }

                    if this.state.recv_direct {
                        if !this.may_direct {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "unexpected XTLS-Vision DIRECT on non-direct stream",
                            )));
                        }
                        if !this.inner.is_read_direct() {
                            this.inner.enable_read_direct();
                        }
                    }

                    if !this.rx_out.is_empty() {
                        let n = this.rx_out.len().min(buf.remaining());
                        buf.put_slice(&this.rx_out[..n]);
                        this.rx_out_pos = n;
                        if this.rx_out_pos == this.rx_out.len() {
                            this.rx_out.clear();
                            this.rx_out_pos = 0;
                        }
                        return Poll::Ready(Ok(()));
                    }
                    let _ = data;
                }
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for VisionTls13Stream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();

        match this.flush_tx_buf(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        // Fast path: once VLESS header sent & Vision padding done, write straight through!
        if this.pending_vless_req.is_none() && !this.state.is_padding {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }

        // Prepend VLESS header on the very first write (bundled with the first Vision frame!)
        if let Some(hdr) = this.pending_vless_req.take() {
            this.tx_buf.extend_from_slice(&hdr);
        }

        let wrapped = this.state.wrap(buf, this.may_direct, &mut this.tx_buf);
        if !wrapped {
            this.tx_buf.extend_from_slice(buf);
        }
        if this.state.tx_switch_direct {
            this.state.tx_switch_direct = false;
            this.pending_tx_direct = true;
        }

        let _ = this.flush_tx_buf(cx)?;
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        // Allow server-speaks-first protocols (SSH, SMTP, etc.) to flush the VLESS+Vision header
        // with an empty continue frame when the client hasn't written payload bytes yet.
        if let Some(hdr) = this.pending_vless_req.take() {
            this.tx_buf.extend_from_slice(&hdr);
            this.state.wrap(&[], false, &mut this.tx_buf);
        }
        match this.flush_tx_buf(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut self.as_mut().get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vision_wrap_unwrap_plain_tcp_transitions_cleanly() {
        let uuid = [0x55u8; 16];
        let mut sender = VisionState::new(uuid);
        let mut receiver = VisionState::new(uuid);

        let mut wire = Vec::new();
        for i in 0..10 {
            let msg = format!("packet-{i}-payload");
            if !sender.wrap(msg.as_bytes(), true, &mut wire) {
                wire.extend_from_slice(msg.as_bytes());
            }
        }
        assert!(
            !sender.is_padding,
            "non-TLS stream should stop Vision padding after filter_left"
        );

        let mut decoded = Vec::new();
        receiver.unwrap_into(&wire, &mut decoded).unwrap();
        let expected: String = (0..10).map(|i| format!("packet-{i}-payload")).collect();
        assert_eq!(String::from_utf8(decoded).unwrap(), expected);
        assert!(receiver.recv_done);
        assert!(!receiver.recv_direct);
    }

    #[test]
    fn vision_flushes_short_non_vision_prefix_on_eof() {
        let uuid = [0x55u8; 16];
        let mut receiver = VisionState::new(uuid);
        let mut decoded = Vec::new();
        receiver.unwrap_into(b"HTTP/1.1 200", &mut decoded).unwrap();
        assert!(decoded.is_empty());
        assert!(receiver.flush_eof_pre(&mut decoded));
        assert_eq!(decoded, b"HTTP/1.1 200");
        assert!(receiver.recv_done);
    }

    #[test]
    fn vision_non_direct_ignores_tls_like_bytes_and_exits_padding() {
        let uuid = [0x42u8; 16];
        let mut sender = VisionState::new_with_direct(uuid, false);
        let mut receiver = VisionState::new_with_direct(uuid, false);

        // Craft a payload resembling TLS 1.3 ServerHello + supported_versions extension.
        let mut tls_like = vec![0x16, 0x03, 0x03, 0x00, 0x55, 0x02];
        tls_like.resize(90, 0x00);
        tls_like[43] = 0; // session_id len = 0
        tls_like[44] = 0x13;
        tls_like[45] = 0x01; // TLS_AES_128_GCM_SHA256
        tls_like[70..76].copy_from_slice(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);

        let mut wire = Vec::new();
        let mut expected = Vec::new();
        for _ in 0..10 {
            expected.extend_from_slice(&tls_like);
            if !sender.wrap(&tls_like, false, &mut wire) {
                wire.extend_from_slice(&tls_like);
            }
        }
        assert!(
            !sender.is_padding,
            "non-direct Vision stream must exit padding after filter_left even on TLS-like bytes"
        );
        assert!(!sender.tx_switch_direct);
        assert!(!sender.is_tls);
        assert!(!sender.tls12_or_above);

        let mut decoded = Vec::new();
        receiver.unwrap_into(&wire, &mut decoded).unwrap();
        assert_eq!(decoded, expected);
        assert!(receiver.recv_done);
        assert!(!receiver.recv_direct);
    }

    #[test]
    fn vision_non_direct_rejects_rx_direct_command() {
        let uuid = [0x77u8; 16];
        let mut receiver = VisionState::new_with_direct(uuid, false);
        let mut wire = Vec::new();
        wire.extend_from_slice(&uuid);
        wire.push(VISION_CMD_DIRECT);
        wire.extend_from_slice(&4u16.to_be_bytes());
        wire.extend_from_slice(&0u16.to_be_bytes());
        wire.extend_from_slice(b"test");

        let mut decoded = Vec::new();
        let err = receiver.unwrap_into(&wire, &mut decoded).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn vision_filter_packet_detects_large_pq_server_hello_across_boundaries() {
        let uuid = [0x99u8; 16];
        // Build a 2400-byte TLS 1.3 ServerHello with supported_versions past byte 2048.
        let rec_body_len: u16 = 2400;
        let mut sh = vec![0u8; 5 + rec_body_len as usize];
        sh[0..6].copy_from_slice(&[
            0x16,
            0x03,
            0x03,
            (rec_body_len >> 8) as u8,
            (rec_body_len & 0xff) as u8,
            0x02,
        ]);
        sh[43] = 32; // 32-byte session_id -> cipher at offset 76..78
        sh[76..78].copy_from_slice(&[0x13, 0x01]);
        sh[2200..2206].copy_from_slice(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);

        // Case 1: Single large chunk (>2048 bytes)
        let mut st1 = VisionState::new(uuid);
        assert!(st1.filter_packet(&sh));
        assert!(st1.enable_xtls);

        // Case 2: Fragmented across cipher offset, TX interleave, and right through supported_versions!
        let mut st2 = VisionState::new(uuid);
        assert!(!st2.filter_packet(&sh[..50]));
        let mut dummy_out = Vec::new();
        st2.wrap(b"interleaved-tx-bytes", true, &mut dummy_out);
        assert!(!st2.filter_packet(&sh[50..2203]));
        assert!(st2.filter_packet(&sh[2203..]));
        assert!(st2.enable_xtls);
    }

    #[test]
    fn vision_server_state_detects_downlink_tls13_server_hello_and_switches_direct() {
        let uuid = [0x42u8; 16];
        let mut srv = VisionState::new_server(uuid);

        // 1. Server unwraps client's TLS ClientHello and feeds it to filter_client_hello.
        let ch = [0x16u8, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0x00];
        srv.filter_client_hello(&ch);
        assert!(srv.is_tls);
        assert!(!srv.enable_xtls);

        // 2. Spoofed ServerHello in client uplink must NOT enable XTLS.
        let mut sh = vec![0u8; 88];
        sh[0..6].copy_from_slice(&[0x16, 0x03, 0x03, 0x00, 83, 0x02]);
        sh[43] = 32;
        sh[76..78].copy_from_slice(&[0x13, 0x01]);
        sh[82..88].copy_from_slice(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
        srv.filter_client_hello(&sh);
        assert!(!srv.enable_xtls);

        // 3. Real upstream TLS 1.3 ServerHello wrapped on downlink enables XTLS.
        let mut out1 = Vec::new();
        assert!(srv.wrap(&sh, true, &mut out1));
        assert!(srv.enable_xtls);
        assert!(!srv.tx_switch_direct);

        // 4. First complete TLS AppData record triggers VISION_CMD_DIRECT and tx_switch_direct.
        let app_rec = [0x17u8, 0x03, 0x03, 0x00, 0x04, b'd', b'a', b't', b'a'];
        let mut out2 = Vec::new();
        assert!(srv.wrap(&app_rec, true, &mut out2));
        assert!(srv.tx_switch_direct);
        assert_eq!(out2[0], VISION_CMD_DIRECT);

        // 5. Subsequent downlink writes bypass Vision padding.
        let mut out3 = Vec::new();
        assert!(!srv.wrap(&app_rec, true, &mut out3));
    }
}
