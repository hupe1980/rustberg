//! The numbers this project publishes, gated.
//!
//! What is measured lives in `observability::perf`, where `rustberg bench` runs
//! the same scenarios. This file holds only the budgets.
//!
//! # These gate regressions, not machines
//!
//! Each budget carries a design target *and* a much looser ceiling. CI runners
//! are shared and noisy, and a gate that flakes gets disabled — at which point
//! it protects nothing at all. The ceilings catch order-of-magnitude
//! regressions, the kind that come from an accidental clone in a hot path or a
//! lock held across an await. The measured value is printed either way.
//!
//! Run them:
//!
//! ```text
//! cargo test --release --all-features --test performance_tests -- --ignored --nocapture
//! ```
//!
//! They are `#[ignore]`d so an ordinary `cargo test` stays fast; CI runs them
//! explicitly.

use std::time::Duration;

use rustberg::App;
use rustberg::observability::perf::{self, Budget, Measurement};

/// Samples per measurement. Enough that a p99 means something, small enough
/// that the suite stays quick.
const SAMPLES: usize = 500;

/// Reports a measurement and fails when it is over the ceiling. Missing the
/// target is reported and is not a failure.
fn gate(measurement: &Measurement, target_ms: u64, ceiling_ms: u64) {
    let budget = Budget::new(
        Duration::from_millis(target_ms),
        Duration::from_millis(ceiling_ms),
    );
    println!("{}", measurement.describe());
    if measurement.p99 > budget.target {
        println!(
            "   note: over the {:?} design target, under the {:?} ceiling",
            budget.target, budget.ceiling
        );
    }
    assert!(
        budget.admits(measurement),
        "{}",
        budget.explain(measurement)
    );
}

/// Target < 1 ms. It runs on every request, so a regression here is paid by
/// everything.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "performance gate; run with --ignored"]
async fn authorization_stays_under_budget() {
    gate(&perf::authorization(SAMPLES).await, 1, 10);
}

/// Target < 5 ms. That a `304` never reads the metadata document is proved in
/// `integration_tests::a_conditional_load_never_reads_the_metadata_document`;
/// the time it saves is the warehouse's, which nothing here can show.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "performance gate; run with --ignored"]
async fn load_table_stays_under_budget() {
    for measurement in perf::load_table(SAMPLES).await {
        gate(&measurement, 5, 50);
    }
}

/// Target < 100 ms to the first answer. Few samples: each builds a whole
/// application and a fresh catalog.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "performance gate; run with --ignored"]
async fn cold_start_stays_under_budget() {
    gate(&perf::cold_start(20).await, 100, 1000);
}

#[test]
#[ignore = "performance gate; run with --ignored"]
fn policy_compilation_stays_under_budget() {
    gate(&perf::policy_compilation(100), 50, 500);
}

/// Target < 50 MB RSS idle. Reported on Linux, where CI runs; elsewhere reading
/// it needs platform-specific unsafe code, so it is skipped rather than guessed.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "performance gate; run with --ignored"]
async fn idle_footprint_stays_under_budget() {
    let _app = App::builder()
        .with_warehouse_location("memory://bench")
        .with_default_tenant_id("default")
        .build()
        .await
        .expect("build app");

    match perf::resident_bytes() {
        Some(bytes) => {
            let mib = bytes as f64 / (1024.0 * 1024.0);
            println!("{:<28} {mib:.1} MiB resident", "idle footprint");
            // Generous, for the same reason the latency ceilings are.
            assert!(mib < 250.0, "{mib:.1} MiB, far over the 50 MiB target");
        }
        None => println!("idle footprint: not measurable on this platform; skipped"),
    }
}
