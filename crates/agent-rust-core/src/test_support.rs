use std::sync::{Mutex, MutexGuard};

static UMASK_LOCK: Mutex<()> = Mutex::new(());

pub(crate) struct UmaskGuard {
    previous: nix::sys::stat::Mode,
    _lock: MutexGuard<'static, ()>,
}

pub(crate) fn umask_guard(mask: u32) -> UmaskGuard {
    let lock = UMASK_LOCK.lock().unwrap_or_else(|error| error.into_inner());
    let previous = nix::sys::stat::umask(nix::sys::stat::Mode::from_bits_truncate(mask));
    UmaskGuard {
        previous,
        _lock: lock,
    }
}

impl Drop for UmaskGuard {
    fn drop(&mut self) {
        nix::sys::stat::umask(self.previous);
    }
}
