// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_core::pace::{
    PaceAgreement, PaceAuthentication, PaceAuthorityReferences, PaceCamEvidence,
    PaceCamVerification, PaceCommand, PaceEstablished, PaceKeySpec, PaceMapping, PaceNonce,
    PaceSecretKeySpec, PaceSession, PaceStart, PaceStaticKey,
};
use zeroize::ZeroizeOnDrop;

fn clears_on_drop<T: ZeroizeOnDrop>() {}

#[test]
fn every_owned_password_protocol_state_command_and_result_has_a_destruction_contract() {
    clears_on_drop::<PaceKeySpec>();
    clears_on_drop::<PaceSecretKeySpec>();
    clears_on_drop::<PaceStaticKey>();
    clears_on_drop::<PaceStart>();
    clears_on_drop::<PaceNonce>();
    clears_on_drop::<PaceMapping>();
    clears_on_drop::<PaceAgreement>();
    clears_on_drop::<PaceAuthentication>();
    clears_on_drop::<PaceSession>();
    clears_on_drop::<PaceCommand>();
    clears_on_drop::<PaceCamEvidence>();
    clears_on_drop::<PaceCamVerification>();
    clears_on_drop::<PaceAuthorityReferences>();
    clears_on_drop::<PaceEstablished>();
}
