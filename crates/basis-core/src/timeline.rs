use serde::{Deserialize, Serialize};

use crate::{Budget, BudgetLimits, CapabilityKind, CapabilitySet, CoreError};

/// Metadata describing an execution timeline, its lineage, capabilities, and budget.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Timeline {
    name: String,
    parent: Option<String>,
    capabilities: CapabilitySet,
    budget: Budget,
}

impl Timeline {
    /// Creates a root timeline with no parent.
    pub fn root(
        name: impl Into<String>,
        capabilities: CapabilitySet,
        budget: Budget,
    ) -> Result<Self, CoreError> {
        let name = name.into();
        validate_timeline_name(&name)?;
        capabilities.validate()?;
        budget.check_limit()?;

        Ok(Self {
            name,
            parent: None,
            capabilities,
            budget,
        })
    }

    /// Spawns a child timeline with strictly attenuated capabilities, decremented
    /// fork depth ceiling, and a sub-budget bounded by this timeline's remaining budget.
    pub fn spawn_child(
        &self,
        name: impl Into<String>,
        requested_capabilities: &CapabilitySet,
        requested_budget: BudgetLimits,
    ) -> Result<Self, CoreError> {
        let name = name.into();
        validate_timeline_name(&name)?;
        if name == self.name {
            return Err(CoreError::InvalidTimelineName(format!(
                "child timeline name '{name}' must differ from parent"
            )));
        }

        if self.capabilities.max_fork_depth == 0 {
            return Err(CoreError::MaxForkDepthExceeded {
                parent: self.name.clone(),
            });
        }

        let max_child_depth = self.capabilities.max_fork_depth - 1;
        if requested_capabilities.max_fork_depth > max_child_depth {
            return Err(CoreError::CapabilityEscalation {
                kind: CapabilityKind::MaxForkDepth,
                detail: format!(
                    "child max_fork_depth {} exceeds remaining allowed depth {}",
                    requested_capabilities.max_fork_depth, max_child_depth
                ),
            });
        }

        let capabilities = self.capabilities.attenuate(requested_capabilities)?;
        let budget = self.budget.sub_budget(requested_budget)?;

        Ok(Self {
            name,
            parent: Some(self.name.clone()),
            capabilities,
            budget,
        })
    }

    /// Returns the timeline's name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the parent timeline's name, or `None` if this is a root timeline.
    #[must_use]
    pub fn parent(&self) -> Option<&str> {
        self.parent.as_deref()
    }

    /// Returns the timeline's immutable [`CapabilitySet`].
    #[must_use]
    pub const fn capabilities(&self) -> &CapabilitySet {
        &self.capabilities
    }

    /// Returns the timeline's [`Budget`].
    #[must_use]
    pub const fn budget(&self) -> &Budget {
        &self.budget
    }

    /// Returns a mutable reference to the timeline's [`Budget`] for recording spend.
    #[must_use]
    pub const fn budget_mut(&mut self) -> &mut Budget {
        &mut self.budget
    }
}

fn validate_timeline_name(name: &str) -> Result<(), CoreError> {
    if name.trim().is_empty() {
        return Err(CoreError::InvalidTimelineName(
            "timeline name must not be empty".to_owned(),
        ));
    }
    Ok(())
}
