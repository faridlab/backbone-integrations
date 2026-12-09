// This directory's extension (hand-written; ADR-0031). The generated mod.rs (lib.rs for
// src/) pulls it in with include!, so its lines resolve against this directory.

// The hand-owned files of this layer (user_owned in metaphor.codegen.yaml): the generated
// index declares nothing for them, so they are declared here.
mod integration_connector_repository;
mod integration_event_repository;

pub use integration_connector_repository::IntegrationConnectorRepository;
pub use integration_event_repository::IntegrationEventRepository;

// The hand-written integrations SQL's parameter/projection types (see
// `integration_connector_repository` and `integration_event_repository`, both declared `user_owned` in
// metaphor.codegen.yaml).
pub use integration_connector_repository::{ConnectorGateRow, ConnectorRetryRow, NewConnectorRow};
pub use integration_event_repository::{EventOutcomeRow, FailedEventRow, NewEventRow};
