//! Governed deadlines (P3-2 deadline contract v1): a governance service may
//! shorten the deadline a run gets, and nothing here can lengthen it.
//!
//! Off unless the operator calls [`crate::Admission::with_governed_deadlines`].
//! With it on:
//!
//! * The capability is a maximum. It is checked against the policy's limits
//!   exactly as before; the run then gets the governed deadline held between the
//!   operator's floor and the approved deadline. The other five limits are the
//!   policy's.
//! * The approved request names its agent (`subject.agent_id`), which the
//!   capability's subject digest seals. A request without a name is refused: an
//!   agent could otherwise escape its limit by leaving its name out. Requests
//!   under the `same_subject` rule have no room for a name and are refused too.
//! * When the service has never answered for that agent, the run is held
//!   (refused, before the capability is used) rather than given the maximum.
//!   So is one whose tighter limit the source could not save: a restart would
//!   forget it.
//! * The deadline is read once, before authorization, and is fixed for the run.
//!   What it was and why goes into the write-ahead record (receipt format
//!   version 4).
//!
//! What this does not show: that the name is true.

use std::fmt;

use serde_json::Value;
use stack_receipt::record::check_text;
use stack_receipt::{GovernedDeadline, MAX_ID_BYTES};

use crate::executor::ExecutionLimits;

/// The subject field that names the agent.
pub const AGENT_ID_FIELD: &str = "agent_id";

/// What a [`DeadlineSource`] knows about one agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Governed {
    /// The governed deadline, or `None` when nothing is governed for it.
    pub deadline_ns: Option<u64>,
    /// The service's version of it; 0 when it gives none.
    pub version: u64,
    /// False when this is the last known answer rather than a current one.
    pub confirmed: bool,
}

/// Why the source gives no deadline. The run is held.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeadlineHeld {
    /// The source has no answer for this agent, not even an old one.
    Unknown,
    /// The source knows the limit and could not save it, so a restart could
    /// bring back a longer one.
    NotSaved,
}

/// Where governed deadlines come from. It is asked by agent name only and is not
/// trusted with the bounds: the kernel applies its own floor and maximum to
/// whatever comes back. Whether a higher value than last time was properly
/// approved is for the source to check (`stack-p3-2`'s reader does).
pub trait DeadlineSource: Send + Sync {
    /// The governed deadline for `agent_id` now.
    fn governed(&self, agent_id: &str) -> Result<Governed, DeadlineHeld>;
}

/// So the operator can keep a handle on the source he gives the kernel, to read
/// its counters while the kernel runs.
impl<T: DeadlineSource + ?Sized> DeadlineSource for std::sync::Arc<T> {
    fn governed(&self, agent_id: &str) -> Result<Governed, DeadlineHeld> {
        (**self).governed(agent_id)
    }
}

/// The operator's setting: where governed deadlines come from and the lowest one
/// the service may set.
pub(crate) struct GovernedDeadlines {
    pub(crate) source: Box<dyn DeadlineSource>,
    pub(crate) floor_ns: u64,
}

impl fmt::Debug for GovernedDeadlines {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GovernedDeadlines")
            .field("floor_ns", &self.floor_ns)
            .finish_non_exhaustive()
    }
}

/// Why a run could not be given a governed deadline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum NoDeadline {
    Unnamed,
    Held(DeadlineHeld, String),
}

impl GovernedDeadlines {
    /// The facts the deadline of this run follows from.
    pub(crate) fn resolve(
        &self,
        subject: &Value,
        approved: &ExecutionLimits,
    ) -> Result<GovernedDeadline, NoDeadline> {
        let agent_id = subject
            .get(AGENT_ID_FIELD)
            .and_then(Value::as_str)
            .filter(|s| check_text(AGENT_ID_FIELD, s, 1, MAX_ID_BYTES).is_ok())
            .ok_or(NoDeadline::Unnamed)?;
        let g = self
            .source
            .governed(agent_id)
            .map_err(|why| NoDeadline::Held(why, agent_id.to_owned()))?;
        Ok(GovernedDeadline {
            agent_id: agent_id.to_owned(),
            approved_ns: approved.wall_clock_deadline_ns,
            floor_ns: self.floor_ns,
            governed_ns: g.deadline_ns,
            governed_version: g.version,
            confirmed: g.confirmed,
        })
    }
}

/// The approved limits with only the deadline replaced, never by a longer one.
pub(crate) fn limits_for(approved: &ExecutionLimits, g: &GovernedDeadline) -> ExecutionLimits {
    ExecutionLimits {
        wall_clock_deadline_ns: g.applied_ns().min(approved.wall_clock_deadline_ns),
        ..*approved
    }
}
