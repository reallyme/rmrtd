// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]
use super::ber_tlv::{
    MAX_TLV_CHILDREN, MAX_TLV_NESTING_DEPTH, MAX_TLV_NODES, check_input_limit, checked_offset_add,
    parse_tlv_prefix,
};
use super::validate_der::validate_der_value;
use crate::errors::{BerTlvErrorReason, DataGroupValidationError};

#[derive(Clone, Copy)]
pub(super) enum TreeRules<'a> {
    Lds { opaque_tags: &'a [u32] },
    Der,
}

pub(super) fn validate_tree(
    input: &[u8],
    max_depth: usize,
    rules: TreeRules<'_>,
) -> Result<(), DataGroupValidationError> {
    validate_tree_with_child_limit(input, max_depth, rules, MAX_TLV_CHILDREN)
}

pub(super) fn validate_tree_with_child_limit(
    input: &[u8],
    max_depth: usize,
    rules: TreeRules<'_>,
    max_children: usize,
) -> Result<(), DataGroupValidationError> {
    if max_children == 0 || max_children > MAX_TLV_NODES {
        return Err(DataGroupValidationError::BerTlv(
            BerTlvErrorReason::InvalidChildLimit,
        ));
    }
    check_input_limit(input)?;
    if max_depth == 0 || max_depth > MAX_TLV_NESTING_DEPTH {
        return Err(DataGroupValidationError::BerTlv(
            BerTlvErrorReason::InvalidDepthLimit,
        ));
    }
    let mut remaining = MAX_TLV_NODES;
    let consumed = validate_node(input, 0, max_depth, rules, max_children, &mut remaining)?;
    if consumed != input.len() {
        return Err(DataGroupValidationError::BerTlv(
            BerTlvErrorReason::TrailingData,
        ));
    }
    Ok(())
}

fn validate_node(
    input: &[u8],
    depth: usize,
    max_depth: usize,
    rules: TreeRules<'_>,
    max_children: usize,
    remaining: &mut usize,
) -> Result<usize, DataGroupValidationError> {
    if depth > max_depth {
        return Err(DataGroupValidationError::BerTlv(
            BerTlvErrorReason::DepthExceeded,
        ));
    }
    *remaining = remaining
        .checked_sub(1)
        .ok_or(DataGroupValidationError::BerTlv(
            BerTlvErrorReason::TooManyNodes,
        ))?;
    let (tlv, consumed) = parse_tlv_prefix(input)?;
    let first = input[0]; // Successful prefix decoding proves a leading octet exists.
    let opaque = match rules {
        TreeRules::Der => {
            validate_der_value(input, tlv.value)?;
            false
        }
        TreeRules::Lds { opaque_tags } => opaque_tags.contains(&tlv.tag),
    };
    if first & 0x20 != 0 && !opaque {
        let mut offset = 0_usize;
        let mut children = 0_usize;
        while offset < tlv.value.len() {
            if children >= max_children {
                return Err(DataGroupValidationError::BerTlv(
                    BerTlvErrorReason::TooManyChildren,
                ));
            }
            children = checked_offset_add(children, 1)?;
            let child_length = validate_node(
                &tlv.value[offset..],
                checked_offset_add(depth, 1)?,
                max_depth,
                rules,
                max_children,
                remaining,
            )?;
            offset = checked_offset_add(offset, child_length)?;
        }
    }
    Ok(consumed)
}
