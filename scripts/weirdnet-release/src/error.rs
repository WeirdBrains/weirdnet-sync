//! The one error type: a message printed as `release: MESSAGE` with exit status 1.

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseError(pub String);

impl fmt::Display for ReleaseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ReleaseError {}

pub type Result<T> = std::result::Result<T, ReleaseError>;

/// `Err(ReleaseError(format!(...)))`.
#[macro_export]
macro_rules! bail {
    ($($arg:tt)*) => {
        return Err($crate::error::ReleaseError(format!($($arg)*)))
    };
}

/// `ReleaseError(format!(...))`.
#[macro_export]
macro_rules! err {
    ($($arg:tt)*) => {
        $crate::error::ReleaseError(format!($($arg)*))
    };
}
