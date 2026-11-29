use crate::crypto::{CommitVec, SharePair};
use serde::{Deserialize, Serialize};

pub type Mid = (u32, u64);
pub type Digest = [u8; 32];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Vote {
    Full(CommitVec),
    Digest(Digest),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Message {
    Carry {
        mid: Mid,
        vk: CommitVec,
    },
    Echo {
        mid: Mid,
        vote: Vote,
    },
    Ready {
        mid: Mid,
        vote: Vote,
    },
    Share {
        mid: Mid,
        origin: u32,
        pair: SharePair,
    },
    Supply {
        mid: Mid,
        origin: u32,
        pair: SharePair,
    },
    Request {
        mid: Mid,
        digest: Digest,
    },
    Reply {
        mid: Mid,
        vk: CommitVec,
    },
}

impl Message {
    pub fn mid(&self) -> Mid {
        match self {
            Self::Carry { mid, .. }
            | Self::Echo { mid, .. }
            | Self::Ready { mid, .. }
            | Self::Share { mid, .. }
            | Self::Supply { mid, .. }
            | Self::Request { mid, .. }
            | Self::Reply { mid, .. } => *mid,
        }
    }
}
