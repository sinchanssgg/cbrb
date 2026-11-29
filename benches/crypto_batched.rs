//! Exact and batched verification on the same valid share.

use crbb::crypto::{
    batch_verify, combine_commitments, eval_point, sample_blinding, sample_poly, CommitVec,
};
use criterion::{black_box, criterion_group, criterion_main, BenchmarkId, Criterion};
use curve25519_dalek::Scalar;
use rand::rngs::OsRng;
use zeroize::Zeroizing;

fn verification(c: &mut Criterion) {
    let mut group = c.benchmark_group("share_verification");
    let mut rng = OsRng;
    for (d, m) in [(3, 2), (32, 133), (63, 133)] {
        let p = sample_poly(&mut rng, d, vec![Scalar::ONE; m]);
        let q = sample_blinding(&mut rng, d, m);
        let vk = CommitVec::new(&p.coeffs, &q.coeffs);
        let x = eval_point(3);
        let sigma = Zeroizing::new(p.eval(x));
        let tau = Zeroizing::new(q.eval(x));
        let r = Zeroizing::new((0..m).map(|_| Scalar::random(&mut rng)).collect::<Vec<_>>());
        let combined = Zeroizing::new(combine_commitments(&vk, &r));
        let shape = format!("{}x{m}", d + 1);
        group.bench_function(BenchmarkId::new("precompute", &shape), |b| {
            b.iter(|| Zeroizing::new(combine_commitments(black_box(&vk), black_box(r.as_slice()))))
        });
        group.bench_function(BenchmarkId::new("exact", &shape), |b| {
            b.iter(|| {
                assert!(vk.verify(
                    black_box(x),
                    black_box(sigma.as_slice()),
                    black_box(tau.as_slice())
                ))
            })
        });
        group.bench_function(BenchmarkId::new("batched", &shape), |b| {
            b.iter(|| {
                assert!(batch_verify(
                    black_box(x),
                    black_box(sigma.as_slice()),
                    black_box(tau.as_slice()),
                    black_box(r.as_slice()),
                    black_box(combined.as_slice())
                ))
            })
        });
    }
    group.finish();
}

criterion_group!(benches, verification);
criterion_main!(benches);
