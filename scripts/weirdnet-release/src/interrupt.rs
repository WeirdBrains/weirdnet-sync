//! Ctrl-C while a cut is editing the tree: remember it, let the running hook fail, and unwind
//! through the restore (Python raised KeyboardInterrupt there).

use std::sync::atomic::{AtomicBool, Ordering};

use crate::error::{ReleaseError, Result};

static INTERRUPTED: AtomicBool = AtomicBool::new(false);
static INSTALLED: AtomicBool = AtomicBool::new(false);

pub const MESSAGE: &str = "interrupted";

/// Catch Ctrl-C from now on (once per process).
pub fn install() {
    if !INSTALLED.swap(true, Ordering::SeqCst) {
        let _ = ctrlc::set_handler(|| INTERRUPTED.store(true, Ordering::SeqCst));
    }
}

pub fn check() -> Result<()> {
    if INTERRUPTED.load(Ordering::SeqCst) {
        return Err(ReleaseError(MESSAGE.into()));
    }
    Ok(())
}

pub fn happened() -> bool {
    INTERRUPTED.load(Ordering::SeqCst)
}
