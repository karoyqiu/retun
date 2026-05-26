use bytes::{Buf, BufMut, Bytes, BytesMut};
use std::io;
use tokio_util::codec::{Decoder, Encoder};

pub const FRAME_HEADER_SIZE: usize = 8;
pub const MAX_FRAME_SIZE: usize = 64 * 1024; // 64 KiB

#[derive(Debug, Clone, PartialEq)]
pub struct Frame {
    pub msg_type: u16,
    pub flags: u16,
    pub payload: Bytes,
}

impl Frame {
    pub fn new(msg_type: u16, payload: impl Into<Bytes>) -> Self {
        Self {
            msg_type,
            flags: 0,
            payload: payload.into(),
        }
    }

    pub fn with_flags(mut self, flags: u16) -> Self {
        self.flags = flags;
        self
    }

    pub fn is_compressed(&self) -> bool {
        self.flags & 0x01 != 0
    }
}

#[derive(Debug, Default)]
pub struct FrameCodec;

impl Decoder for FrameCodec {
    type Item = Frame;
    type Error = io::Error;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<Frame>, io::Error> {
        if src.len() < FRAME_HEADER_SIZE {
            return Ok(None);
        }
        let mut header = &src[..FRAME_HEADER_SIZE];
        let len = header.get_u32() as usize;
        if len > MAX_FRAME_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("frame too large: {len} bytes (max {MAX_FRAME_SIZE})"),
            ));
        }
        let msg_type = header.get_u16();
        let flags = header.get_u16();

        let total = FRAME_HEADER_SIZE + len;
        if src.len() < total {
            src.reserve(total - src.len());
            return Ok(None);
        }
        src.advance(FRAME_HEADER_SIZE);
        let payload = src.split_to(len).freeze();
        Ok(Some(Frame {
            msg_type,
            flags,
            payload,
        }))
    }
}

impl Encoder<Frame> for FrameCodec {
    type Error = io::Error;

    fn encode(&mut self, frame: Frame, dst: &mut BytesMut) -> Result<(), io::Error> {
        let total = FRAME_HEADER_SIZE + frame.payload.len();
        dst.reserve(total);
        dst.put_u32(frame.payload.len() as u32);
        dst.put_u16(frame.msg_type);
        dst.put_u16(frame.flags);
        dst.put_slice(&frame.payload);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_simple_frame() {
        let frame = Frame::new(1, b"hello".as_slice());
        let mut codec = FrameCodec;
        let mut buf = BytesMut::new();
        codec.encode(frame.clone(), &mut buf).unwrap();

        let decoded = codec.decode(&mut buf).unwrap().unwrap();
        assert_eq!(decoded.msg_type, 1);
        assert_eq!(decoded.flags, 0);
        assert_eq!(&decoded.payload[..], b"hello");
    }

    #[test]
    fn decode_incomplete_header() {
        let mut codec = FrameCodec;
        let mut buf = BytesMut::from(&b"\x00\x00\x00\x05\x00"[..]);
        assert!(codec.decode(&mut buf).unwrap().is_none());
    }

    #[test]
    fn decode_incomplete_payload() {
        let mut codec = FrameCodec;
        let mut buf = BytesMut::from(&b"\x00\x00\x00\x05\x00\x01\x00\x00hi"[..]);
        assert!(codec.decode(&mut buf).unwrap().is_none());
    }

    #[test]
    fn frame_with_flags() {
        let frame = Frame::new(42, b"data".as_slice()).with_flags(0x01);
        assert!(frame.is_compressed());
        assert!(!Frame::new(42, b"data".as_slice()).is_compressed());
    }
}
