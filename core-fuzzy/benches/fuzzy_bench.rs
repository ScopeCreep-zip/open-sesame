//! Keystroke latency of `SearchEngine::query` over 5,000 entries of four
//! fields each, several times the applications of a large desktop. The
//! launcher budget is one 60 Hz frame (16 ms) per keystroke.

use core_fuzzy::{Entry, Field, FrecencyDb, SearchEngine};
use core_types::TrustProfileName;
use criterion::{Criterion, criterion_group, criterion_main};
use std::hint::black_box;

const ENTRIES: u32 = 5_000;

fn entries() -> Vec<Entry> {
    (0..ENTRIES)
        .map(|i| Entry {
            id: format!("org.example.app{i}"),
            fields: [
                (0, format!("Application {i}")),
                (1, format!("app-{i}")),
                (2, format!("keyword-{} tool editor", i % 1009)),
                (3, format!("Category {} Viewer", i % 97)),
            ]
            .into_iter()
            .map(|(rank, text)| Field { rank, text })
            .collect(),
        })
        .collect()
}

fn search_benchmark(c: &mut Criterion) {
    let dir = tempfile::tempdir().expect("temporary directory");
    let db = FrecencyDb::open(&dir.path().join("bench.db")).expect("frecency database");
    let engine = SearchEngine::new(
        entries(),
        TrustProfileName::try_from("bench").expect("profile name"),
        db,
    )
    .expect("search engine");

    let mut group = c.benchmark_group("search_5k");
    for query in [
        "a",
        "app",
        "Application 4999",
        "aplicaton",
        "zzzz",
        "tool view",
    ] {
        group.bench_function(format!("query/{query}"), |b| {
            b.iter(|| black_box(engine.query(black_box(query), 10).hits.len()));
        });
    }
    group.finish();
}

criterion_group!(benches, search_benchmark);
criterion_main!(benches);
