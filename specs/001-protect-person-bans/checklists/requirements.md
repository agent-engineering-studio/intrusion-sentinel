# Specification Quality Checklist: A person's ban is lifted only by a person

**Purpose**: Validate specification completeness and quality before proceeding to planning
**Created**: 2026-12-26
**Feature**: [spec.md](../spec.md)

## Content Quality

- [x] No implementation details (languages, frameworks, APIs)
- [x] Focused on user value and business needs
- [x] Written for non-technical stakeholders
- [x] All mandatory sections completed

## Requirement Completeness

- [x] No [NEEDS CLARIFICATION] markers remain
- [x] Requirements are testable and unambiguous
- [x] Success criteria are measurable
- [x] Success criteria are technology-agnostic (no implementation details)
- [x] All acceptance scenarios are defined
- [x] Edge cases are identified
- [x] Scope is clearly bounded
- [x] Dependencies and assumptions identified

## Feature Readiness

- [x] All functional requirements have clear acceptance criteria
- [x] User scenarios cover primary flows
- [x] Feature meets measurable outcomes defined in Success Criteria
- [x] No implementation details leak into specification

## Notes

- Resolved on 2026-12-26: a ban that an administrator put directly on the server counts as a person's ban.
- The spec names existing actions and commands (`block-network`, `xrc-actions`) because they are what people and agents use.
- For the plan, to verify: `xrc-crowdsec unblock` deletes bans by address, not by identifier. Check whether deleting an
  address's ban also deletes a ban on the network that contains it (FR-008).
- For the plan, seen in the code: action bans carry the action's id in the reason given to CrowdSec, and hand-made bans do
  not. The reason is free text, so check the id against the executor's own record (FR-006).
- For the plan, seen in the code: `approve` refuses a request that was stored as the agent's, so a request that starts to wait
  at the second check needs a way to be approved (FR-007).
- For the plan, seen in the code: a finished unblock request still counts as open, so a later request for the same address
  gets the old answer and does nothing (FR-013).
