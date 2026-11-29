use crbb::byzantine::{ByzantineConfig, ByzantineMode};
use crbb::crypto::{decode_checked, encode_message, CommitVec, SharePair};
use crbb::message::{Message, Vote};
use crbb::protocol::{In, Node, Out};
use crbb::test_support::deliver_messages;
use crbb::variant::Variant;
use curve25519_dalek::Scalar;
use rand::{rngs::StdRng, SeedableRng};
use std::collections::BTreeSet;

const MID: (u32, u64) = (0, 1);
const PAYLOAD: [u8; 32] = [0x11; 32];

fn cluster(variant: Variant) -> Vec<Node> {
    (0..7)
        .map(|id| Node::new(id, 7, 2, 1, PAYLOAD.len()).with_variant(variant))
        .collect()
}

fn authorization(
    nodes: &mut [Node],
    readers: BTreeSet<u32>,
    rng: &mut StdRng,
) -> Vec<(u32, Vec<Out>)> {
    nodes
        .iter_mut()
        .map(|node| {
            (
                node.id,
                node.handle(
                    rng,
                    In::Certificate {
                        mid: MID,
                        readers: readers.clone(),
                    },
                ),
            )
        })
        .collect()
}

#[test]
fn authorized_delivery_and_cleanup_with_withholding_and_forgery() {
    for variant in [Variant::Crbb, Variant::CrbbH] {
        let mut rng = StdRng::seed_from_u64(23);
        let mut nodes = cluster(variant);
        nodes[1].byz.mode = ByzantineMode::WithholdShares;
        nodes[2].byz.mode = ByzantineMode::ForgeSupply;
        let messages = nodes[0].initiate(&mut rng, MID, &PAYLOAD);
        assert!(deliver_messages(&mut nodes, vec![(0, messages)], &mut rng).is_empty());
        assert!(nodes.iter().all(|node| node.instances[&MID].vk.is_some()));
        let invalid = authorization(&mut nodes, BTreeSet::from([0, 3]), &mut rng);
        assert!(invalid.iter().all(|(_, outs)| outs.is_empty()));
        assert!(nodes
            .iter()
            .all(|node| node.instances[&MID].reader_set.is_none()));
        let events = authorization(&mut nodes, BTreeSet::from([3, 4]), &mut rng);
        let mut outputs = deliver_messages(&mut nodes, events, &mut rng);
        outputs.sort_by_key(|(id, _, _)| *id);
        assert_eq!(outputs.len(), 2);
        for ((id, mid, output), expected) in outputs.into_iter().zip([3, 4]) {
            assert_eq!((id, mid), (expected, MID));
            assert_eq!(output.unwrap().as_slice(), PAYLOAD);
        }
        for node in &nodes[1..] {
            let inst = &node.instances[&MID];
            assert!(inst.own_share.is_some());
            assert!(inst.shares.is_empty() && inst.pending.is_empty());
            assert_eq!(inst.recon_done, [3, 4].contains(&node.id));
            assert_eq!(
                inst.distinct_shares_verified,
                if inst.recon_done { 4 } else { 0 }
            );
        }
    }
}

#[test]
fn baseline_waits_for_ready_quorum_and_authenticates_carry() {
    let mut rng = StdRng::seed_from_u64(8);
    let mut nodes = cluster(Variant::Crbb);
    let outs = nodes[0].initiate(&mut rng, MID, &PAYLOAD);
    let Out::ToAll(Message::Carry { vk, .. }) = outs.last().unwrap() else {
        panic!()
    };
    let node = &mut nodes[6];
    assert!(node
        .handle(
            &mut rng,
            In::Recv {
                from: 1,
                msg: Message::Carry {
                    mid: MID,
                    vk: vk.clone()
                }
            }
        )
        .is_empty());
    let vote = Vote::Full(vk.clone());
    for from in 0..5 {
        node.handle(
            &mut rng,
            In::Recv {
                from,
                msg: Message::Echo {
                    mid: MID,
                    vote: vote.clone(),
                },
            },
        );
    }
    assert!(node.instances[&MID].vk.is_none());
    for from in 0..5 {
        node.handle(
            &mut rng,
            In::Recv {
                from,
                msg: Message::Ready {
                    mid: MID,
                    vote: vote.clone(),
                },
            },
        );
        assert_eq!(node.instances[&MID].vk.is_some(), from == 4);
    }
}

#[test]
fn digest_retrieves_vector_after_rejecting_bad_reply() {
    let mut rng = StdRng::seed_from_u64(8);
    let mut nodes = cluster(Variant::CrbbH);
    let outs = nodes[0].initiate(&mut rng, MID, &PAYLOAD);
    let Out::ToAll(Message::Carry { vk, .. }) = outs.last().unwrap() else {
        panic!()
    };
    let digest = crbb::crypto::digest_vk(MID, vk);
    let node = &mut nodes[6];
    for from in 0..3 {
        node.handle(
            &mut rng,
            In::Recv {
                from,
                msg: Message::Echo {
                    mid: MID,
                    vote: Vote::Digest(digest),
                },
            },
        );
    }
    for from in 0..5 {
        let events = node.handle(
            &mut rng,
            In::Recv {
                from,
                msg: Message::Ready {
                    mid: MID,
                    vote: Vote::Digest(digest),
                },
            },
        );
        assert_eq!(
            events
                .iter()
                .filter(|out| matches!(out, Out::To(_, Message::Request { .. })))
                .count(),
            if from == 4 { 3 } else { 0 }
        );
    }
    let wrong = CommitVec::new(
        &vec![vec![Scalar::ONE; 2]; 4],
        &vec![vec![Scalar::ZERO; 2]; 4],
    );
    node.handle(
        &mut rng,
        In::Recv {
            from: 0,
            msg: Message::Reply {
                mid: MID,
                vk: wrong,
            },
        },
    );
    assert!(node.instances[&MID].vk.is_none());
    node.handle(
        &mut rng,
        In::Recv {
            from: 1,
            msg: Message::Reply {
                mid: MID,
                vk: vk.clone(),
            },
        },
    );
    assert_eq!(node.instances[&MID].vk.as_ref(), Some(vk));
}

#[test]
fn late_own_share_is_dispatched_after_reconstruction() {
    for variant in [Variant::Crbb, Variant::CrbbH] {
        let mut rng = StdRng::seed_from_u64(2);
        let mut nodes = cluster(variant);
        let mut initial = nodes[0].initiate(&mut rng, MID, &PAYLOAD);
        let index = initial
            .iter()
            .position(|out| matches!(out, Out::To(3, Message::Share { .. })))
            .unwrap();
        let late = initial.remove(index);
        deliver_messages(&mut nodes, vec![(0, initial)], &mut rng);
        let auth = authorization(&mut nodes, BTreeSet::from([3, 4]), &mut rng);
        assert_eq!(deliver_messages(&mut nodes, auth, &mut rng).len(), 2);
        assert!(nodes[3].instances[&MID].own_share.is_none());
        let Out::To(3, msg) = late else { panic!() };
        let out = nodes[3].handle(&mut rng, In::Recv { from: 0, msg });
        assert!(matches!(
            out.as_slice(),
            [Out::To(4, Message::Supply { origin: 3, .. })]
        ));
        assert!(nodes[3].instances[&MID].own_share.is_some());
    }
}

#[test]
fn pending_messages_are_deduplicated_and_nonreader_erases_them() {
    let mut rng = StdRng::seed_from_u64(5);
    let mut node = Node::new(5, 7, 2, 1, PAYLOAD.len());
    for _ in 0..10 {
        let msg = Message::Supply {
            mid: MID,
            origin: 4,
            pair: SharePair {
                sigma: vec![Scalar::ZERO; 2],
                tau: vec![Scalar::ZERO; 2],
            },
        };
        assert!(node.handle(&mut rng, In::Recv { from: 4, msg }).is_empty());
    }
    assert_eq!(node.instances[&MID].pending.len(), 1);
    node.handle(
        &mut rng,
        In::Certificate {
            mid: MID,
            readers: BTreeSet::from([3]),
        },
    );
    assert!(node.instances[&MID].pending.is_empty());
}

#[test]
fn targeted_share_relays_to_every_reader() {
    for variant in [Variant::Crbb, Variant::CrbbH] {
        let mut rng = StdRng::seed_from_u64(77);
        let mut nodes = cluster(variant);
        let helper = ByzantineConfig {
            mode: ByzantineMode::WithholdBeyondK,
            designated_helper: Some(1),
            helper_target_reader: Some(3),
            ..Default::default()
        };
        nodes[0].byz = helper.clone();
        nodes[1].byz = helper;
        let initial = nodes[0].initiate(&mut rng, MID, &PAYLOAD);
        deliver_messages(&mut nodes, vec![(0, initial)], &mut rng);
        assert!(nodes[5].instances[&MID].own_share.is_none());
        let auth = authorization(&mut nodes, BTreeSet::from([3, 4]), &mut rng);
        let delivered = deliver_messages(&mut nodes, auth, &mut rng);
        assert_eq!(delivered.len(), 2);
        assert!(delivered
            .into_iter()
            .all(|(_, _, payload)| payload.unwrap().as_slice() == PAYLOAD));
    }
}

#[test]
fn decode_rejects_out_of_range_coordinates_and_padding() {
    assert_eq!(
        decode_checked(&encode_message(&PAYLOAD), PAYLOAD.len()),
        Some(PAYLOAD.to_vec())
    );
    assert!(decode_checked(&[Scalar::from(256u64)], 1).is_none());
    assert!(decode_checked(&[], 1).is_none());
}
