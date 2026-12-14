//! One request budget shared by the outbound link and the local supervisor.
pub mod relay;

pub const MAX_REQUEST: usize = 98_304;
pub const MAX_ARGS: usize = 32;

/// The dedicated ARM service exports only a private socket directory.
pub fn agent_socket(store: &std::path::Path) -> std::path::PathBuf {
    if cfg!(all(target_os = "linux", target_arch = "aarch64"))
        && store == std::path::Path::new("/home/cells-worker/.local/share/bitop-cells/managed-v1")
    {
        "/run/bitop-cells-agent/agent.sock".into()
    } else {
        store.join("agent.sock")
    }
}

/// Supervisor replies end at EOF. Buffer a bounded frame so parsing a
/// base64 transfer does not issue a socket read for each JSON byte.
pub fn read_reply(reader: impl std::io::Read) -> std::io::Result<serde_json::Value> {
    use cells_core::link::MAX_FRAME;
    use std::io::Read;
    let mut body = Vec::with_capacity(8192);
    reader.take((MAX_FRAME + 1) as u64).read_to_end(&mut body)?;
    if body.len() > MAX_FRAME {
        return Err(std::io::Error::other("oversized supervisor reply"));
    }
    Ok(serde_json::from_slice(&body)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    struct Count<'a> {
        bytes: &'a [u8],
        calls: usize,
    }
    impl Read for Count<'_> {
        fn read(&mut self, dest: &mut [u8]) -> std::io::Result<usize> {
            self.calls += 1;
            self.bytes.read(dest)
        }
    }

    #[test]
    fn chunk_reads_are_buffered_and_oversize_is_rejected() {
        let body = serde_json::json!({"ok":{"data":"x".repeat(65536)}});
        let bytes = serde_json::to_vec(&body).unwrap();
        let mut reader = Count {
            bytes: &bytes,
            calls: 0,
        };
        assert_eq!(read_reply(&mut reader).unwrap(), body);
        assert!(reader.calls < 32);
        let mut padded = b"{}".to_vec();
        padded.resize(cells_core::link::MAX_FRAME, b' ');
        assert!(read_reply(&padded[..]).is_ok());
        padded.push(b' ');
        assert!(read_reply(&padded[..]).is_err());
        assert!(read_reply(&b"{\"ok\":"[..]).is_err());
    }
}
