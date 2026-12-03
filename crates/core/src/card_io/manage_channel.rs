// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::CardErrorReason as R;
use crate::{
    bac::BacSession,
    chip_authentication::{CaSession, ConfirmedCaSession, VerifiedCa},
    pace::PaceEstablished,
    security::secure_messaging::{
        SecureMessagingKeys, SecureMessagingPolicy, SecureMessagingSession, SecureMessagingSuite,
    },
    terminal_authentication::TaSession,
};
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CardChannelKind {
    Bac,
    Pace,
    ChipAgreement,
    ConfirmedChip,
    VerifiedChip,
    Terminal,
}
enum Owner {
    Bac(SecureMessagingSession),
    Pace(PaceEstablished),
    Ca(CaSession),
    Confirmed(ConfirmedCaSession),
    Verified(VerifiedCa),
    Ta(TaSession),
}
/// An original protocol owner, not an imported success flag. Keeping the owner
/// intact preserves pending CAM evidence and existing server/issuer decisions.
///
/// ```compile_fail
/// use rmrtd_core::card_io::CardChannel;
/// fn forge() { let _:CardChannel=true.into(); }
/// ```
pub struct CardChannel {
    owner: Owner,
}
impl CardChannel {
    pub fn from_bac(session: BacSession) -> Result<Self, R> {
        let keys = SecureMessagingKeys::new(
            SecureMessagingSuite::TripleDes,
            session.encryption_key(),
            session.authentication_key(),
            session.expose_initial_counter(),
            SecureMessagingPolicy::AllowTripleDes,
        )?;
        Ok(Self {
            owner: Owner::Bac(SecureMessagingSession::new(keys)),
        })
    }
    pub fn from_pace(session: PaceEstablished) -> Self {
        Self {
            owner: Owner::Pace(session),
        }
    }
    pub fn from_chip_agreement(session: CaSession) -> Self {
        Self {
            owner: Owner::Ca(session),
        }
    }
    pub fn from_confirmed_chip(session: ConfirmedCaSession) -> Self {
        Self {
            owner: Owner::Confirmed(session),
        }
    }
    pub fn from_verified_chip(session: VerifiedCa) -> Self {
        Self {
            owner: Owner::Verified(session),
        }
    }
    pub fn from_terminal(session: TaSession) -> Self {
        Self {
            owner: Owner::Ta(session),
        }
    }
    pub fn kind(&self) -> CardChannelKind {
        match self.owner {
            Owner::Bac(_) => CardChannelKind::Bac,
            Owner::Pace(_) => CardChannelKind::Pace,
            Owner::Ca(_) => CardChannelKind::ChipAgreement,
            Owner::Confirmed(_) => CardChannelKind::ConfirmedChip,
            Owner::Verified(_) => CardChannelKind::VerifiedChip,
            Owner::Ta(_) => CardChannelKind::Terminal,
        }
    }
    pub fn verified_chip(&self) -> Option<&VerifiedCa> {
        if let Owner::Verified(v) = &self.owner {
            Some(v)
        } else {
            None
        }
    }
    pub fn terminal(&self) -> Option<&TaSession> {
        if let Owner::Ta(v) = &self.owner {
            Some(v)
        } else {
            None
        }
    }
    pub fn pace(&self) -> Option<&PaceEstablished> {
        if let Owner::Pace(v) = &self.owner {
            Some(v)
        } else {
            None
        }
    }
    pub fn into_confirmed_chip(self) -> Result<ConfirmedCaSession, R> {
        if let Owner::Confirmed(v) = self.owner {
            Ok(v)
        } else {
            Err(R::State)
        }
    }
    pub fn into_verified_chip(self) -> Result<VerifiedCa, R> {
        if let Owner::Verified(v) = self.owner {
            Ok(v)
        } else {
            Err(R::State)
        }
    }
    /// Explicitly discard protocol metadata when only a raw channel is needed
    /// for a subsequent agreement. This never constructs a new issuer decision.
    pub fn into_secure_messaging(self) -> SecureMessagingSession {
        match self.owner {
            Owner::Bac(v) => v,
            Owner::Pace(v) => v.into_parts().0,
            Owner::Ca(v) => v.into_channel(),
            Owner::Confirmed(v) => v.into_channel(),
            Owner::Verified(v) => v.into_channel(),
            Owner::Ta(v) => v.into_channel(),
        }
    }
    pub(super) fn channel(&mut self) -> &mut SecureMessagingSession {
        match &mut self.owner {
            Owner::Bac(v) => v,
            Owner::Pace(v) => v.card_channel(),
            Owner::Ca(v) => v.card_channel(),
            Owner::Confirmed(v) => v.card_channel(),
            Owner::Verified(v) => v.card_channel(),
            Owner::Ta(v) => v.card_channel(),
        }
    }
}
impl zeroize::ZeroizeOnDrop for CardChannel {}
