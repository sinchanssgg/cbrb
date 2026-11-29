//! Comparable timestamps for the experiment controller and node processes.

use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum ExperimentClock {
    #[default]
    Monotonic,
    Utc,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct EventStamp {
    pub clock: ExperimentClock,
    pub ns: u64,
    /// Linux NTP maximum-error estimate for UTC, in nanoseconds.
    pub uncertainty_ns: Option<u64>,
}

impl ExperimentClock {
    pub fn check(self) -> Result<()> {
        ensure!(
            self.stamp()?.uncertainty_ns.is_some(),
            "UTC experiment clock is unsynchronized"
        );
        Ok(())
    }

    pub fn stamp(self) -> Result<EventStamp> {
        let (ns, uncertainty_ns) = match self {
            Self::Monotonic => (monotonic_ns()?, Some(0)),
            Self::Utc => {
                let ns = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)?
                    .as_nanos()
                    .try_into()?;
                (ns, utc_error_ns())
            }
        };
        Ok(EventStamp {
            clock: self,
            ns,
            uncertainty_ns,
        })
    }
}

#[cfg(unix)]
fn monotonic_ns() -> Result<u64> {
    let mut ts = std::mem::MaybeUninit::uninit();
    // clock_gettime initializes the timespec on success.
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, ts.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let ts = unsafe { ts.assume_init() };
    Ok((ts.tv_sec as u64) * 1_000_000_000 + ts.tv_nsec as u64)
}

#[cfg(not(unix))]
fn monotonic_ns() -> Result<u64> {
    anyhow::bail!("localhost experiments require a Unix shared monotonic clock")
}

#[cfg(target_os = "linux")]
fn utc_error_ns() -> Option<u64> {
    // A zero modes field queries the kernel clock discipline without changing it.
    let mut query: libc::timex = unsafe { std::mem::zeroed() };
    let status = unsafe { libc::adjtimex(&mut query) };
    if status < 0 || status == libc::TIME_ERROR || query.status & libc::STA_UNSYNC != 0 {
        return None;
    }
    u64::try_from(query.maxerror).ok()?.checked_mul(1_000)
}

#[cfg(not(target_os = "linux"))]
fn utc_error_ns() -> Option<u64> {
    None
}
