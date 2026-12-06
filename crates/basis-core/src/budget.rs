use serde::{Deserialize, Serialize};

use crate::{BudgetResource, CoreError};

/// Hard resource caps for a [`Budget`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetLimits {
    pub max_tokens: u64,
    pub max_usd_cents: u64,
    pub max_wall_secs: u64,
    pub max_turns: u64,
}

/// Incremental resource consumption recorded against a [`Budget`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetSpend {
    pub tokens: u64,
    pub usd_cents: u64,
    pub wall_secs: u64,
    pub turns: u64,
}

/// Resource budget with hard caps and spend tracking.
///
/// Limits are immutable after construction; child timelines carve out attenuated
/// sub-budgets via [`Budget::sub_budget`] bounded by the parent's remaining allowance.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Budget {
    max_tokens: u64,
    max_usd_cents: u64,
    max_wall_secs: u64,
    max_turns: u64,
    spent_tokens: u64,
    spent_usd_cents: u64,
    spent_wall_secs: u64,
    spent_turns: u64,
}

impl Budget {
    /// Creates a new [`Budget`] with the given hard caps and zero initial spend.
    #[must_use]
    pub const fn new(limits: BudgetLimits) -> Self {
        Self {
            max_tokens: limits.max_tokens,
            max_usd_cents: limits.max_usd_cents,
            max_wall_secs: limits.max_wall_secs,
            max_turns: limits.max_turns,
            spent_tokens: 0,
            spent_usd_cents: 0,
            spent_wall_secs: 0,
            spent_turns: 0,
        }
    }

    /// Returns the hard caps configured on this budget.
    #[must_use]
    pub const fn limits(&self) -> BudgetLimits {
        BudgetLimits {
            max_tokens: self.max_tokens,
            max_usd_cents: self.max_usd_cents,
            max_wall_secs: self.max_wall_secs,
            max_turns: self.max_turns,
        }
    }

    #[must_use]
    pub const fn max_tokens(&self) -> u64 {
        self.max_tokens
    }

    #[must_use]
    pub const fn max_usd_cents(&self) -> u64 {
        self.max_usd_cents
    }

    #[must_use]
    pub const fn max_wall_secs(&self) -> u64 {
        self.max_wall_secs
    }

    #[must_use]
    pub const fn max_turns(&self) -> u64 {
        self.max_turns
    }

    #[must_use]
    pub const fn spent_tokens(&self) -> u64 {
        self.spent_tokens
    }

    #[must_use]
    pub const fn spent_usd_cents(&self) -> u64 {
        self.spent_usd_cents
    }

    #[must_use]
    pub const fn spent_wall_secs(&self) -> u64 {
        self.spent_wall_secs
    }

    #[must_use]
    pub const fn spent_turns(&self) -> u64 {
        self.spent_turns
    }

    #[must_use]
    pub const fn remaining_tokens(&self) -> u64 {
        self.max_tokens.saturating_sub(self.spent_tokens)
    }

    #[must_use]
    pub const fn remaining_usd_cents(&self) -> u64 {
        self.max_usd_cents.saturating_sub(self.spent_usd_cents)
    }

    #[must_use]
    pub const fn remaining_wall_secs(&self) -> u64 {
        self.max_wall_secs.saturating_sub(self.spent_wall_secs)
    }

    #[must_use]
    pub const fn remaining_turns(&self) -> u64 {
        self.max_turns.saturating_sub(self.spent_turns)
    }

    /// Returns the remaining allowance across all budget dimensions.
    #[must_use]
    pub const fn remaining(&self) -> BudgetLimits {
        BudgetLimits {
            max_tokens: self.remaining_tokens(),
            max_usd_cents: self.remaining_usd_cents(),
            max_wall_secs: self.remaining_wall_secs(),
            max_turns: self.remaining_turns(),
        }
    }

    /// Returns `true` if any dimension has zero remaining allowance.
    #[must_use]
    pub const fn is_exhausted(&self) -> bool {
        self.spent_tokens >= self.max_tokens
            || self.spent_usd_cents >= self.max_usd_cents
            || self.spent_wall_secs >= self.max_wall_secs
            || self.spent_turns >= self.max_turns
    }

    /// Records incremental spend using saturating arithmetic and checks hard limits.
    pub fn record_spend(&mut self, spend: BudgetSpend) -> Result<(), CoreError> {
        self.spent_tokens = self.spent_tokens.saturating_add(spend.tokens);
        self.spent_usd_cents = self.spent_usd_cents.saturating_add(spend.usd_cents);
        self.spent_wall_secs = self.spent_wall_secs.saturating_add(spend.wall_secs);
        self.spent_turns = self.spent_turns.saturating_add(spend.turns);
        self.check_limit()
    }

    /// Checks whether any resource dimension has exceeded its hard cap.
    pub fn check_limit(&self) -> Result<(), CoreError> {
        if self.spent_tokens > self.max_tokens {
            return Err(CoreError::BudgetExceeded {
                resource: BudgetResource::Tokens,
                spent: self.spent_tokens,
                limit: self.max_tokens,
            });
        }
        if self.spent_usd_cents > self.max_usd_cents {
            return Err(CoreError::BudgetExceeded {
                resource: BudgetResource::UsdCents,
                spent: self.spent_usd_cents,
                limit: self.max_usd_cents,
            });
        }
        if self.spent_wall_secs > self.max_wall_secs {
            return Err(CoreError::BudgetExceeded {
                resource: BudgetResource::WallSecs,
                spent: self.spent_wall_secs,
                limit: self.max_wall_secs,
            });
        }
        if self.spent_turns > self.max_turns {
            return Err(CoreError::BudgetExceeded {
                resource: BudgetResource::Turns,
                spent: self.spent_turns,
                limit: self.max_turns,
            });
        }
        Ok(())
    }

    /// Creates an attenuated child [`Budget`] bounded by this budget's remaining allowance.
    ///
    /// Rejects the request if this parent budget has already exceeded its own limits or
    /// if any requested dimension exceeds this parent's remaining budget.
    pub fn sub_budget(&self, requested: BudgetLimits) -> Result<Self, CoreError> {
        self.check_limit()?;

        let rem_tokens = self.remaining_tokens();
        if requested.max_tokens > rem_tokens {
            return Err(CoreError::BudgetAttenuationExceeded {
                resource: BudgetResource::Tokens,
                requested: requested.max_tokens,
                remaining: rem_tokens,
            });
        }

        let rem_usd_cents = self.remaining_usd_cents();
        if requested.max_usd_cents > rem_usd_cents {
            return Err(CoreError::BudgetAttenuationExceeded {
                resource: BudgetResource::UsdCents,
                requested: requested.max_usd_cents,
                remaining: rem_usd_cents,
            });
        }

        let rem_wall_secs = self.remaining_wall_secs();
        if requested.max_wall_secs > rem_wall_secs {
            return Err(CoreError::BudgetAttenuationExceeded {
                resource: BudgetResource::WallSecs,
                requested: requested.max_wall_secs,
                remaining: rem_wall_secs,
            });
        }

        let rem_turns = self.remaining_turns();
        if requested.max_turns > rem_turns {
            return Err(CoreError::BudgetAttenuationExceeded {
                resource: BudgetResource::Turns,
                requested: requested.max_turns,
                remaining: rem_turns,
            });
        }

        Ok(Self::new(requested))
    }

    /// Reserves an attenuated child budget slice up front from this parent's remaining
    /// allowance so parallel child timelines cannot collectively overspend the parent.
    ///
    /// Call [`Budget::release_reservation`] when the child completes to refund any
    /// unspent remainder and account for actual child spend.
    pub fn reserve(&mut self, requested: BudgetLimits) -> Result<BudgetReservation, CoreError> {
        let _ = self.sub_budget(requested)?;
        self.spent_tokens = self.spent_tokens.saturating_add(requested.max_tokens);
        self.spent_usd_cents = self.spent_usd_cents.saturating_add(requested.max_usd_cents);
        self.spent_wall_secs = self.spent_wall_secs.saturating_add(requested.max_wall_secs);
        self.spent_turns = self.spent_turns.saturating_add(requested.max_turns);
        Ok(BudgetReservation { limits: requested })
    }

    /// Releases a previously created [`BudgetReservation`], refunding its reserved
    /// ceiling and recording the child's actual [`BudgetSpend`].
    pub fn release_reservation(
        &mut self,
        reservation: BudgetReservation,
        actual_spend: BudgetSpend,
    ) -> Result<(), CoreError> {
        self.spent_tokens = self
            .spent_tokens
            .saturating_sub(reservation.limits.max_tokens);
        self.spent_usd_cents = self
            .spent_usd_cents
            .saturating_sub(reservation.limits.max_usd_cents);
        self.spent_wall_secs = self
            .spent_wall_secs
            .saturating_sub(reservation.limits.max_wall_secs);
        self.spent_turns = self
            .spent_turns
            .saturating_sub(reservation.limits.max_turns);
        self.record_spend(actual_spend)
    }
}

/// Up-front budget reservation carved out for a spawned child timeline.
///
/// Consumed via [`Budget::release_reservation`] upon child completion so unspent
/// allowance is refunded back to the parent budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BudgetReservation {
    limits: BudgetLimits,
}

impl BudgetReservation {
    /// Returns the reserved hard limits for the child timeline.
    #[must_use]
    pub const fn limits(&self) -> BudgetLimits {
        self.limits
    }

    /// Constructs the child [`Budget`] bounded by this reservation's limits.
    #[must_use]
    pub const fn child_budget(&self) -> Budget {
        Budget::new(self.limits)
    }
}
