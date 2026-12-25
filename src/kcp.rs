use std::collections::BTreeSet;
use std::time::SystemTime;

use kcp::{get_conv, Kcp, KCP_OVERHEAD};
use tracing::{error, info, instrument, span, trace, warn, Level};

use crate::bytes_as_hex;

const WINDOW: u16 = 1024;

/// The KCP command of a segment that carries data.
const CMD_PUSH: u8 = 81;
/// The last of the KCP commands, which start at `CMD_PUSH`.
const CMD_LAST: u8 = 84;

pub(crate) struct KcpSniffer {
    conv_id: u32,
    kcp: Kcp<Vec<u8>>,
    time_start: SystemTime,
    /// The first segment that hasn't been captured. Nothing past it can be read.
    next_sn: u32,
    /// Segments captured past `next_sn`.
    ahead: BTreeSet<u32>,
    /// What this side acknowledged: it has every segment of the other side's
    /// before this one.
    acknowledged: u32,
}

impl KcpSniffer {
    #[instrument(skip(segment))]
    pub fn try_new(segment: &[u8]) -> Option<Self> {
        validate_kcp_segment(segment).map(Self::new).or_else(|| {
            error!("could not create new kcp instance");
            None
        })
    }

    #[instrument]
    fn new(conv_id: u32) -> Self {
        info!("new connection, created new kcp instance");

        KcpSniffer {
            conv_id,
            kcp: new_kcp(conv_id),
            time_start: SystemTime::now(),
            next_sn: 0,
            ahead: BTreeSet::new(),
            acknowledged: 0,
        }
    }

    #[instrument(skip_all, fields(conv_id = self.conv_id, len = segments.len()))]
    pub fn receive_segments(&mut self, segments: &[u8]) -> Vec<Vec<u8>> {
        let Some(conv_id) = validate_kcp_segment(segments) else {
            return Vec::new();
        };

        trace!("message data: {}", bytes_as_hex(segments));

        if conv_id != self.conv_id {
            warn!(
                expected = self.conv_id,
                "packet did not belong to conversation"
            );
            return Vec::new();
        }

        // game uses special format which adds 4 bytes at index 4,
        // reprocess to discard bytes 4..8 of every segment
        let segments = reformat_kcp_segments(segments);

        self.track(&segments);

        match self.kcp.input(&segments) {
            Ok(size) => trace!(size, "input successful"),
            Err(e) => warn!("could not input to kcp: {e}"),
        }

        let mut recv = Vec::new();
        while let Ok(size) = self.kcp.peeksize() {
            let span = span!(Level::TRACE, "receiving", size);
            let _enter = span.enter();

            let mut bytes = vec![0; size];

            match self.kcp.recv(&mut bytes) {
                Ok(_size) => {
                    recv.push(bytes);
                }
                Err(e) => {
                    warn!(%e, "could not receive kcp bytes");
                }
            }
        }

        if let Err(e) = self.kcp.update(self.clock()) {
            warn!(%e, "could not update kcp state");
        }

        recv
    }

    /// Note which segments came by, and which ones this side has acknowledged.
    fn track(&mut self, segments: &[u8]) {
        let mut rest = segments;
        while let Some(header) = rest.get(..KCP_OVERHEAD) {
            let field = |at: usize| u32::from_le_bytes(header[at..at + 4].try_into().unwrap());
            let (cmd, sn, una, len) = (header[4], field(12), field(16), field(20) as usize);
            if !(CMD_PUSH..=CMD_LAST).contains(&cmd) {
                break;
            }

            // The same window as the KCP instance, which drops anything outside it.
            if cmd == CMD_PUSH && (self.next_sn..self.next_sn.saturating_add(WINDOW.into())).contains(&sn) {
                self.ahead.insert(sn);
                while self.ahead.remove(&self.next_sn) {
                    self.next_sn += 1;
                }
            }
            self.acknowledged = self.acknowledged.max(una);

            rest = rest.get(KCP_OVERHEAD + len..).unwrap_or_default();
        }
    }

    /// The first segment this side acknowledged that wasn't captured from `sender`,
    /// which is `None` if nothing was. It won't be sent again, so unless it's just
    /// late the capture will never have it.
    pub fn missing_segment(&self, sender: Option<&Self>) -> Option<u32> {
        let next_sn = match sender {
            Some(sender) if sender.conv_id != self.conv_id => return None,
            Some(sender) => sender.next_sn,
            None => 0,
        };
        (self.acknowledged > next_sn).then_some(next_sn)
    }

    #[inline]
    fn clock(&self) -> u32 {
        SystemTime::now()
            .duration_since(self.time_start)
            .unwrap_or_default()
            .as_millis() as u32
    }
}

#[inline]
fn new_kcp(conv_id: u32) -> Kcp<Vec<u8>> {
    let mut kcp = Kcp::new(conv_id, Vec::new());
    kcp.set_wndsize(WINDOW, WINDOW);
    kcp
}

fn validate_kcp_segment(payload: &[u8]) -> Option<u32> {
    if payload.len() <= KCP_OVERHEAD {
        warn!(
            len = payload.len(),
            data = bytes_as_hex(payload),
            "kcp header was too short"
        );
        return None;
    }
    Some(get_conv(payload))
}

// reformat to skip bytes 4..8
fn reformat_kcp_segments(data: &[u8]) -> Vec<u8> {
    let span = span!(Level::TRACE, "split");
    let _enter = span.enter();

    let mut reformatted_bytes = Vec::new();

    trace!("before split: {}", bytes_as_hex(data));

    let mut i = 0;
    while i < data.len() {
        // Whatever is on these ports doesn't have to be a well-formed segment.
        let Some(header) = data.get(i..i + 28) else {
            warn!(len = data.len(), offset = i, "kcp segment header cut off");
            break;
        };
        let content_len = u32::from_le_bytes(header[24..28].try_into().unwrap()) as usize;
        if data.len() < i + 28 + content_len {
            warn!(len = data.len(), offset = i, content_len, "kcp segment content cut off");
            break;
        }

        let conv_id = &data[i..i + 4];

        let _ = &data[i + 4..i + 8]; // skip

        let remaining_header = &data[i + 8..i + 28];
        let content = &data[i + 28..i + 28 + content_len];

        for b in conv_id.iter().chain(remaining_header).chain(content) {
            reformatted_bytes.push(*b);
        }

        i += 28 + content_len;
    }

    trace!(" after split: {}", bytes_as_hex(&reformatted_bytes));

    reformatted_bytes
}
