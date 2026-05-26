pub mod classify;
pub mod discover;

pub use classify::{NatType, classify_nat};
pub use discover::{NatInfo, discover_nat};
