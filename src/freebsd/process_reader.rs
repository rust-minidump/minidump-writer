use std::marker::PhantomData;

pub type ProcessHandle = libc::pid_t;

#[derive(Debug, thiserror::Error, serde::Serialize)]
#[error("Copy from process {child} failed (source {src}, offset: {offset}, length: {length}): {message}")]
pub struct CopyFromProcessError {
    pub child: super::Pid,
    pub src: usize,
    pub offset: usize,
    pub length: usize,
    message: String,
}

pub struct ProcessReader<'a> {
    pid: libc::pid_t,
    _phantom: PhantomData<&'a ()>,
}

impl std::fmt::Debug for ProcessReader<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ProcessReader({})", self.pid)
    }
}

impl<'a> ProcessReader<'a> {
    pub fn new(pid: ProcessHandle) -> Self {
        Self {
            pid,
            _phantom: PhantomData,
        }
    }

    pub fn read(&self, src: usize, dst: &mut [u8]) -> Result<usize, CopyFromProcessError> {
        Err(CopyFromProcessError {
            child: self.pid,
            src,
            offset: 0,
            length: dst.len(),
            message: "process reading is not supported on FreeBSD".to_string(),
        })
    }
}
