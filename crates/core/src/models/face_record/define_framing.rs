// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
/// Consistency of the received total with the header and parsed image blocks.
/// This public framing classification contains no identity or image data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaceRecordLengthStatus {
    Consistent,
    Inconsistent,
}
