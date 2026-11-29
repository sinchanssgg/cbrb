//! Protocol variant selector.

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Variant {
    /// CRBB as specified in Algorithm 1: full VK in every ECHO/READY,
    /// exact Pedersen verification per share.
    Crbb,
    /// CRBB-H: digest-only ECHO/READY with REQ/REPLY retrieval,
    /// batched verification per share.
    CrbbH,
}

impl Variant {
    pub fn name(self) -> &'static str {
        match self {
            Self::Crbb => "cbrb",
            Self::CrbbH => "cbrb-h",
        }
    }

    pub fn try_parse(s: &str) -> anyhow::Result<Self> {
        match s {
            "" | "crbb" | "cbrb" => Ok(Self::Crbb),
            "crbb-h" | "cbrb-h" | "crbbh" | "h" => Ok(Self::CrbbH),
            _ => anyhow::bail!("unknown variant: {s}"),
        }
    }
}
