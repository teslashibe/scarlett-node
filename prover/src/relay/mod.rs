pub mod node;
pub mod ot;
pub mod record;
pub mod sealing_zk;
pub mod tag;
#[cfg(all(test, unix))]
pub(crate) mod tests;
#[cfg(unix)]
pub mod verifier;
pub mod wire;

pub const POLICY: &str = "x-relay-v1";
pub const REDDIT_POLICY: &str = "reddit-relay-v1";
pub const VERSION: u8 = 1;
pub const TRANSPORT: u8 = 2;
pub const MAX_REQUEST: usize = (1 << 14) - 1;
pub const MAX_RECORD: usize = MAX_REQUEST + 1;
pub const MAX_HIDDEN_BITS: usize = 8 * MAX_REQUEST;
