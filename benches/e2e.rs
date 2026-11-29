//! Complete in-process broadcast, including authorization and reconstruction.

use crbb::protocol::{In, Node};
use crbb::test_support::deliver_messages;
use crbb::variant::Variant;
use criterion::{criterion_group, criterion_main, Criterion};
use rand::{rngs::StdRng, SeedableRng};
use std::collections::BTreeSet;

fn bench_e2e(c: &mut Criterion) {
    let payload = vec![0x42; 1024];
    for (name, variant) in [("cbrb", Variant::Crbb), ("cbrb-h", Variant::CrbbH)] {
        let mut rng = StdRng::seed_from_u64(17);
        c.bench_function(&format!("in_process_7nodes/{name}"), |b| {
            b.iter(|| {
                let mut nodes: Vec<_> = (0..7)
                    .map(|id| Node::new(id, 7, 2, 1, payload.len()).with_variant(variant))
                    .collect();
                let mid = (0, 1);
                let initial = nodes[0].initiate(&mut rng, mid, &payload);
                assert!(deliver_messages(&mut nodes, vec![(0, initial)], &mut rng).is_empty());
                let readers = BTreeSet::from([3, 4]);
                let auth = nodes
                    .iter_mut()
                    .map(|node| {
                        let outs = node.handle(
                            &mut rng,
                            In::Certificate {
                                mid,
                                readers: readers.clone(),
                            },
                        );
                        (node.id, outs)
                    })
                    .collect();
                assert_eq!(
                    deliver_messages(&mut nodes, auth, &mut rng).len(),
                    readers.len()
                );
            })
        });
    }
}

criterion_group!(benches, bench_e2e);
criterion_main!(benches);
