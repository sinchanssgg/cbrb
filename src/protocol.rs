//! Per-broadcast CBRB state machine. The runtime authenticates input events.

use crate::byzantine::{ByzantineConfig, ByzantineMode};
use crate::crypto::*;
use crate::message::{Digest, Message, Mid, Vote};
use crate::variant::Variant;
use curve25519_dalek::{ristretto::RistrettoPoint, Scalar};
use rand_core::CryptoRngCore;
use std::collections::{BTreeMap, BTreeSet};
use zeroize::{Zeroize, Zeroizing};

#[derive(Default)]
pub struct Instance {
    initiated: bool,
    echo_sent: bool,
    ready_sent: bool,
    echoes: BTreeMap<u32, Vote>,
    readies: BTreeMap<u32, Vote>,
    local_vk: Option<(Digest, CommitVec)>,
    quorum: Option<Digest>,
    request_sent: bool,
    requested: BTreeSet<u32>,
    replied: BTreeSet<u32>,
    pub vk: Option<CommitVec>,
    own_raw: Option<SharePair>,
    raw_seen: bool,
    pub own_share: Option<SharePair>,
    pub own_dispatched: bool,
    pub shares: BTreeMap<u32, SharePair>,
    pub pending: BTreeMap<(u32, u32), SharePair>,
    seen: BTreeSet<(u32, u32)>,
    pub reader_set: Option<BTreeSet<u32>>,
    pub recon_done: bool,
    pub distinct_shares_verified: usize,
    pub peak_pending: usize,
    batch: Option<(Zeroizing<Vec<Scalar>>, Zeroizing<Vec<RistrettoPoint>>)>,
}

pub struct Node {
    pub id: u32,
    pub n: u32,
    pub t: u32,
    pub c: u32,
    pub message_len: usize,
    pub instances: BTreeMap<Mid, Instance>,
    pub variant: Variant,
    pub byz: ByzantineConfig,
}

pub enum Out {
    ToAll(Message),
    To(u32, Message),
    /// Application delivery. None is the protocol's distinguished invalid encoding.
    Deliver(Mid, Option<Zeroizing<Vec<u8>>>),
}

pub enum In {
    Recv { from: u32, msg: Message },
    Certificate { mid: Mid, readers: BTreeSet<u32> },
    Initiate { mid: Mid, payload: Vec<u8> },
    Tick,
}

impl Node {
    pub fn new(id: u32, n: u32, t: u32, c: u32, message_len: usize) -> Self {
        assert!(valid_population(n, t, c) && id < n);
        Self {
            id,
            n,
            t,
            c,
            message_len,
            instances: BTreeMap::new(),
            variant: Variant::Crbb,
            byz: ByzantineConfig::default(),
        }
    }

    pub fn with_variant(mut self, variant: Variant) -> Self {
        self.variant = variant;
        self
    }

    pub fn with_byzantine(mut self, byz: ByzantineConfig) -> Self {
        self.byz = byz;
        self
    }

    pub fn d(&self) -> usize {
        (self.t + self.c) as usize
    }

    pub fn k(&self) -> usize {
        self.d() + 1
    }

    /// Restore a private checkpoint saved after local commitment adoption.
    pub(crate) fn restore(&mut self, mid: Mid, vk: CommitVec, own: SharePair) -> bool {
        let m = num_coords(self.message_len);
        if mid.0 >= self.n
            || mid.0 == self.id
            || self.instances.contains_key(&mid)
            || vk.vk.len() != self.k()
            || vk.vk.iter().any(|row| row.len() != m)
            || !vk.eval_verify(&own, eval_point(self.id))
        {
            return false;
        }
        let mut instance = Instance {
            echo_sent: true,
            ready_sent: true,
            raw_seen: true,
            own_share: Some(own),
            ..Default::default()
        };
        if self.variant == Variant::CrbbH {
            instance.quorum = Some(digest_vk(mid, &vk));
        }
        instance.adopt(vk);
        self.instances.insert(mid, instance);
        true
    }

    pub fn initiate<R: CryptoRngCore>(
        &mut self,
        rng: &mut R,
        mid: Mid,
        payload: &[u8],
    ) -> Vec<Out> {
        assert_eq!(mid.0, self.id, "only the sender can initiate");
        assert_eq!(payload.len(), self.message_len);
        let instance = self.instances.entry(mid).or_default();
        if std::mem::replace(&mut instance.initiated, true) {
            return Vec::new();
        }
        let p = sample_poly(rng, self.d(), encode_message(payload));
        let q = sample_blinding(rng, self.d(), num_coords(payload.len()));
        let vk = CommitVec::new(&p.coeffs, &q.coeffs);
        let holders = (0..self.n).filter(|&id| id != self.id);
        let mut out = Vec::new();
        for origin in holders.clone() {
            if self.byz.mode == ByzantineMode::WithholdBeyondK {
                let excluded = &self.byz.excluded_holders;
                let skip = if excluded.is_empty() {
                    holders
                        .clone()
                        .filter(|&id| Some(id) != self.byz.designated_helper)
                        .skip(self.d())
                        .any(|id| id == origin)
                } else {
                    excluded.contains(&origin)
                };
                if skip && Some(origin) != self.byz.designated_helper {
                    continue;
                }
            }
            let x = eval_point(origin);
            let pair = SharePair {
                sigma: p.eval(x),
                tau: q.eval(x),
            };
            out.push(Out::To(origin, Message::Share { mid, origin, pair }));
        }
        if self.byz.mode == ByzantineMode::EquivocateVK {
            let other = sample_blinding(rng, self.d(), num_coords(payload.len()));
            let alternate = CommitVec::new(&p.coeffs, &other.coeffs);
            for id in 0..self.n {
                let second = if self.byz.equivocate_partition.is_empty() {
                    id >= self.n / 2
                } else {
                    self.byz.equivocate_partition.contains(&id)
                };
                let vk = if second { &alternate } else { &vk }.clone();
                out.push(Out::To(id, Message::Carry { mid, vk }));
            }
        } else {
            out.push(Out::ToAll(Message::Carry { mid, vk }));
        }
        out
    }

    pub fn handle<R: CryptoRngCore>(&mut self, rng: &mut R, input: In) -> Vec<Out> {
        let me = self.id;
        let n = self.n;
        let t = self.t;
        let k = self.k();
        let message_len = self.message_len;
        let m = num_coords(message_len);
        let variant = self.variant;
        let mut out = Vec::new();
        let valid_vk = |vk: &CommitVec| vk.vk.len() == k && vk.vk.iter().all(|row| row.len() == m);
        let valid_pair = |pair: &SharePair| pair.sigma.len() == m && pair.tau.len() == m;
        let valid_vote = |vote: &Vote| match (variant, vote) {
            (Variant::Crbb, Vote::Full(vk)) => valid_vk(vk),
            (Variant::CrbbH, Vote::Digest(_)) => true,
            _ => false,
        };
        let mid = match input {
            In::Tick => return out,
            In::Initiate { mid, payload } => {
                return self.initiate(rng, mid, &Zeroizing::new(payload))
            }
            In::Certificate { mid, readers } => {
                if mid.0 >= n
                    || me == mid.0
                    || readers.is_empty()
                    || readers.iter().any(|&id| id >= n || id == mid.0)
                {
                    return out;
                }
                let inst = self.instances.entry(mid).or_default();
                if inst.reader_set.is_some() {
                    return out;
                }
                if !readers.contains(&me) {
                    inst.pending.clear();
                    inst.seen.clear();
                }
                if self.byz.mode == ByzantineMode::FloodPending {
                    if let Some(target) = self.byz.flood_target.filter(|&id| readers.contains(&id))
                    {
                        for i in 0..self.byz.flood_count {
                            let origin = i % n;
                            if origin != mid.0 {
                                out.push(Out::To(target, forged_supply(rng, mid, origin, m)));
                            }
                        }
                    }
                }
                inst.reader_set = Some(readers);
                mid
            }
            In::Recv { from, msg } => {
                let mid = msg.mid();
                if from >= n || mid.0 >= n {
                    return out;
                }
                let inst = self.instances.entry(mid).or_default();
                match msg {
                    Message::Carry { vk, .. }
                        if from == mid.0 && !inst.echo_sent && valid_vk(&vk) =>
                    {
                        inst.echo_sent = true;
                        let vote = match variant {
                            Variant::Crbb => Vote::Full(vk),
                            Variant::CrbbH => {
                                let digest = digest_vk(mid, &vk);
                                if inst.vk.is_none() {
                                    inst.local_vk = Some((digest, vk));
                                }
                                Vote::Digest(digest)
                            }
                        };
                        out.push(Out::ToAll(Message::Echo { mid, vote }));
                    }
                    Message::Echo { vote, .. } if valid_vote(&vote) && inst.vk.is_none() => {
                        if let std::collections::btree_map::Entry::Vacant(entry) =
                            inst.echoes.entry(from)
                        {
                            entry.insert(vote.clone());
                            if !inst.ready_sent
                                && count_votes(&inst.echoes, &vote) >= (n - t) as usize
                            {
                                inst.ready_sent = true;
                                out.push(Out::ToAll(Message::Ready { mid, vote }));
                            }
                        }
                    }
                    Message::Ready { vote, .. } if valid_vote(&vote) && inst.vk.is_none() => {
                        if let std::collections::btree_map::Entry::Vacant(entry) =
                            inst.readies.entry(from)
                        {
                            entry.insert(vote.clone());
                            let count = count_votes(&inst.readies, &vote);
                            if !inst.ready_sent && count > t as usize {
                                inst.ready_sent = true;
                                out.push(Out::ToAll(Message::Ready {
                                    mid,
                                    vote: vote.clone(),
                                }));
                            }
                            match vote {
                                Vote::Full(vk) if count > 2 * t as usize => inst.adopt(vk),
                                Vote::Digest(digest) if count >= (n - t) as usize => {
                                    inst.quorum = Some(digest);
                                }
                                _ => {}
                            }
                        }
                    }
                    Message::Request { digest, .. } if variant == Variant::CrbbH => {
                        let vector = if inst.quorum == Some(digest) {
                            inst.vk.as_ref()
                        } else {
                            None
                        }
                        .or_else(|| {
                            inst.local_vk
                                .as_ref()
                                .filter(|(held_digest, _)| *held_digest == digest)
                                .map(|(_, vk)| vk)
                        });
                        if let Some(vk) = vector {
                            if inst.replied.insert(from) {
                                out.push(Out::To(
                                    from,
                                    Message::Reply {
                                        mid,
                                        vk: vk.clone(),
                                    },
                                ));
                            }
                        }
                    }
                    Message::Reply { vk, .. }
                        if inst.vk.is_none() && inst.requested.remove(&from) && valid_vk(&vk) =>
                    {
                        if Some(digest_vk(mid, &vk)) == inst.quorum {
                            inst.adopt(vk);
                        }
                    }
                    Message::Share { origin, pair, .. }
                        if from == mid.0
                            && me != mid.0
                            && origin == me
                            && !inst.raw_seen
                            && valid_pair(&pair) =>
                    {
                        inst.raw_seen = true;
                        inst.own_raw = Some(pair);
                    }
                    Message::Supply { origin, pair, .. }
                        if me != mid.0
                            && origin < n
                            && origin != mid.0
                            && valid_pair(&pair)
                            && !inst.recon_done
                            && inst
                                .reader_set
                                .as_ref()
                                .map_or(true, |readers| readers.contains(&me))
                            && inst.seen.insert((origin, from)) =>
                    {
                        inst.pending.insert((origin, from), pair);
                        inst.peak_pending = inst.peak_pending.max(inst.pending.len());
                    }
                    _ => {}
                }
                mid
            }
        };
        let inst = self.instances.get_mut(&mid).unwrap();
        if inst.vk.is_none() {
            if let Some(digest) = inst.quorum {
                if let Some((_, vk)) = inst.local_vk.as_ref().filter(|(held, _)| *held == digest) {
                    inst.adopt(vk.clone());
                } else if !inst.request_sent {
                    let targets: Vec<_> = inst
                        .echoes
                        .iter()
                        .filter(|(_, vote)| **vote == Vote::Digest(digest))
                        .map(|(&id, _)| id)
                        .take(t as usize + 1)
                        .collect();
                    if targets.len() > t as usize {
                        inst.request_sent = true;
                        inst.requested.extend(targets.iter().copied());
                        out.extend(
                            targets
                                .into_iter()
                                .map(|id| Out::To(id, Message::Request { mid, digest })),
                        );
                    }
                }
            }
        }
        let Some(vk) = inst.vk.as_ref() else {
            return out;
        };
        if let Some(raw) = inst.own_raw.take() {
            if inst.own_share.is_none() && vk.eval_verify(&raw, eval_point(me)) {
                inst.own_share = Some(raw);
            }
        }
        let Some(readers) = inst.reader_set.as_ref() else {
            return out;
        };
        let is_reader = readers.contains(&me);
        if variant == Variant::CrbbH && is_reader && !inst.recon_done && inst.batch.is_none() {
            let r = Zeroizing::new(
                (0..m)
                    .map(|_| Scalar::random(&mut *rng))
                    .collect::<Vec<_>>(),
            );
            let combined = combine_commitments(vk, &r);
            inst.batch = Some((r, Zeroizing::new(combined)));
        }
        if !inst.own_dispatched {
            if let Some(own) = inst.own_share.clone() {
                inst.own_dispatched = true;
                match self.byz.mode {
                    ByzantineMode::WithholdShares => {}
                    ByzantineMode::WithholdBeyondK if Some(me) == self.byz.designated_helper => {
                        if let Some(id) = self
                            .byz
                            .helper_target_reader
                            .filter(|id| readers.contains(id))
                        {
                            out.push(Out::To(
                                id,
                                Message::Supply {
                                    mid,
                                    origin: me,
                                    pair: own,
                                },
                            ));
                        }
                    }
                    _ => {
                        if self.byz.mode == ByzantineMode::ForgeSupply {
                            for &id in readers.iter().filter(|&&id| id != me) {
                                out.push(Out::To(id, forged_supply(rng, mid, me, m)));
                            }
                        }
                        if is_reader && !inst.recon_done {
                            inst.accept(&mut out, mid, me, me, me, own, k, message_len);
                        } else {
                            relay(&mut out, readers, mid, me, me, me, &own);
                        }
                    }
                }
            }
        }
        while !inst.recon_done {
            let Some(((origin, from), pair)) = inst.pending.pop_first() else {
                break;
            };
            inst.accept(&mut out, mid, me, from, origin, pair, k, message_len);
        }
        out
    }
}

impl Instance {
    fn adopt(&mut self, vk: CommitVec) {
        self.vk = Some(vk);
        self.echoes.clear();
        self.readies.clear();
        self.requested.clear();
        self.local_vk = None;
    }

    #[allow(clippy::too_many_arguments)]
    fn accept(
        &mut self,
        out: &mut Vec<Out>,
        mid: Mid,
        me: u32,
        from: u32,
        origin: u32,
        pair: SharePair,
        k: usize,
        message_len: usize,
    ) {
        let readers = self.reader_set.as_ref().unwrap();
        if !readers.contains(&me)
            || (from != origin && !readers.contains(&from))
            || self.shares.contains_key(&origin)
        {
            return;
        }
        let x = eval_point(origin);
        let vk = self.vk.as_ref().unwrap();
        let verified = match &self.batch {
            Some((r, combined)) if origin != me => {
                batch_verify(x, &pair.sigma, &pair.tau, r, combined)
            }
            _ => vk.eval_verify(&pair, x),
        };
        if !verified {
            return;
        }
        if origin == me {
            self.own_share.get_or_insert_with(|| pair.clone());
            self.own_dispatched = true;
        }
        relay(out, readers, mid, me, from, origin, &pair);
        self.shares.insert(origin, pair);
        self.distinct_shares_verified += 1;
        if self.shares.len() == k {
            let shares: Vec<_> = std::mem::take(&mut self.shares)
                .into_iter()
                .map(|(origin, pair)| (eval_point(origin), pair))
                .collect();
            let mut message = lagrange_at_zero(&shares);
            let payload = decode_checked(&message, message_len).map(Zeroizing::new);
            message.zeroize();
            self.recon_done = true;
            self.pending.clear();
            self.seen.clear();
            self.batch = None;
            out.push(Out::Deliver(mid, payload));
        }
    }
}

fn relay(
    out: &mut Vec<Out>,
    readers: &BTreeSet<u32>,
    mid: Mid,
    me: u32,
    from: u32,
    origin: u32,
    pair: &SharePair,
) {
    for &reader in readers {
        if reader != me && reader != from {
            out.push(Out::To(
                reader,
                Message::Supply {
                    mid,
                    origin,
                    pair: pair.clone(),
                },
            ));
        }
    }
}

fn forged_supply<R: CryptoRngCore>(rng: &mut R, mid: Mid, origin: u32, m: usize) -> Message {
    let pair = SharePair {
        sigma: (0..m).map(|_| Scalar::random(&mut *rng)).collect(),
        tau: (0..m).map(|_| Scalar::random(&mut *rng)).collect(),
    };
    Message::Supply { mid, origin, pair }
}

fn count_votes(votes: &BTreeMap<u32, Vote>, vote: &Vote) -> usize {
    votes.values().filter(|value| *value == vote).count()
}

pub fn valid_population(n: u32, t: u32, c: u32) -> bool {
    let (n, t, c) = (u64::from(n), u64::from(t), u64::from(c));
    n >= (3 * t + 1).max(2 * t + c + 2)
}

impl CommitVec {
    pub fn eval_verify(&self, pair: &SharePair, x: Scalar) -> bool {
        self.verify(x, &pair.sigma, &pair.tau)
    }
}
