//! Names this crate's own SurrealDB queries in traces, the way an app's
//! `.traced("name")` does (g3-telemetry): a `db <name>` span that SurrealDB's
//! spans for the query nest under. The span is g3-telemetry's shape and
//! target, so an app that exports traces exports these with its own, and one
//! that does not pays only for an unrecorded span. `name` is a literal naming
//! the query, never its text or arguments.

use std::future::IntoFuture;

use tracing::{Instrument, instrument::Instrumented};

/// The target g3-telemetry exports spans from.
const TARGET: &str = "g3::telemetry";

pub(crate) trait Traced: IntoFuture + Sized {
    /// Runs this inside a `db <name>` span when awaited.
    fn traced(self, name: &'static str) -> Instrumented<Self::IntoFuture> {
        let span = tracing::info_span!(
            target: TARGET,
            "db",
            otel.name = %format_args!("db {name}"),
            otel.kind = "client",
            db.system.name = "surrealdb",
            db.operation.name = name,
        );
        self.into_future().instrument(span)
    }
}

impl<Q: IntoFuture> Traced for Q {}
