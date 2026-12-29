//! The one join between the two halves of P3.2: `stack-p3-2` reads what the
//! governance service set and refuses an unapproved rise; `stack-admission`
//! runs a real worker and kills it at its deadline. Neither depends on the
//! other, and this crate decides nothing: it passes the reading across, and
//! [`report`] carries what really happened back.
//!
//! ```no_run
//! # fn wire(admission: stack_admission::Admission, floor_ns: u64) -> Result<stack_admission::Admission, stack_admission::BuildError> {
//! use stack_governed_deadline::GovernedDeadlineSource;
//! use stack_p3_2::governed_limits::{GovernedLimits, UnixSource};
//! use std::time::Duration;
//!
//! let service = UnixSource {
//!     path: "/run/governor/api.sock".into(),
//!     token: None,
//!     timeout: Duration::from_millis(200),
//! };
//! let limits = GovernedLimits::new(service, Duration::from_secs(1))
//!     .with_snapshot("/var/lib/stack/governed-limits.json");
//! admission.with_governed_deadlines(Box::new(GovernedDeadlineSource(limits)), floor_ns)
//! # }
//! ```
//!
//! Give the reader a snapshot file. Without one a restart forgets every limit,
//! and until the service answers every run is held. With one, an agent whose
//! tighter limit cannot be saved to it is held until it can.
//!
//! To watch it, give the kernel `Box::new(Arc::clone(&source))` and read
//! `source.0.stats()`: `not_saved_now` above 0 means agents are held for the disk.

#![forbid(unsafe_code)]

pub mod report;

use stack_admission::{DeadlineHeld, DeadlineSource, Governed};
use stack_p3_2::governed_limits::{GovernedLimits, LimitSource, NoReading};

/// [`GovernedLimits`] as the kernel's source of governed deadlines.
pub struct GovernedDeadlineSource<S: LimitSource>(pub GovernedLimits<S>);

impl<S: LimitSource> std::fmt::Debug for GovernedDeadlineSource<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GovernedDeadlineSource")
            .field("stats", &self.0.stats())
            .finish()
    }
}

impl<S: LimitSource> DeadlineSource for GovernedDeadlineSource<S> {
    fn governed(&self, agent_id: &str) -> Result<Governed, DeadlineHeld> {
        let r = self.0.governed_deadline(agent_id).map_err(|e| match e {
            NoReading::UnknownLimit => DeadlineHeld::Unknown,
            NoReading::LimitNotSaved => DeadlineHeld::NotSaved,
        })?;
        Ok(Governed {
            deadline_ns: r.limit_ns,
            version: r.version,
            confirmed: r.confirmed,
        })
    }
}
