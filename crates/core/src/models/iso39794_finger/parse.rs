// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{
    FingerBlockKind as K, FingerCodeView, FingerField, FingerFieldName as N, FingerNode,
    FingerSamplingUnits, FingerValue, MAX_MODERN_FINGER_IMAGE_BYTES, MAX_MODERN_FINGER_LIST,
    MAX_MODERN_FINGER_NODES, MAX_MODERN_FINGER_REPRESENTATIONS,
    schema::{self, Rule},
};
use crate::errors::{CommonBiometricErrorReason as C, ModernFingerErrorReason as R};
use crate::models::iso39794_common::{
    CommonProfile, ScoreOrError,
    record::parse_inner,
    wire::{self, Budget, Field, Fields},
};
use der_core::{AnyRef, Tag};
use zeroize::Zeroizing;

pub(super) struct Work {
    pub common: Budget,
    remaining: usize,
    images: usize,
}
impl Work {
    pub fn new() -> Self {
        Self {
            common: Budget::new(),
            remaining: MAX_MODERN_FINGER_NODES,
            images: MAX_MODERN_FINGER_REPRESENTATIONS,
        }
    }
    fn charge(&mut self) -> Result<(), R> {
        self.remaining = self.remaining.checked_sub(1).ok_or(R::NodeLimit)?;
        Ok(())
    }
}
pub(super) fn parse<'a>(kind: K, field: Field<'a>, work: &mut Work) -> Result<FingerNode<'a>, R> {
    work.charge()?;
    let mut node = FingerNode {
        kind,
        raw: field.raw,
        fields: Vec::new(),
        extensions: Vec::new(),
    };
    if let K::Enumeration(domain) = kind {
        node.fields
            .try_reserve_exact(1)
            .map_err(|_| R::Allocation)?;
        node.fields.push(FingerField {
            name: N::Value,
            raw: field.raw,
            value: FingerValue::Code(FingerCodeView::parse(domain, field, &mut work.common)?),
        });
    } else if let Some((spec, extensible)) = schema::sequence(kind) {
        let mut forms = Vec::new();
        forms
            .try_reserve_exact(spec.len())
            .map_err(|_| R::Allocation)?;
        for s in spec {
            forms.push(s.rule.constructed());
        }
        let fields = Fields::parse(field, &forms, extensible, &mut work.common)?;
        for (i, s) in spec.iter().enumerate() {
            if s.required {
                fields.required(u32::try_from(i).map_err(|_| R::Arithmetic)?)?;
            }
        }
        node.fields
            .try_reserve_exact(fields.known.len())
            .map_err(|_| R::Allocation)?;
        for (i, s) in spec.iter().enumerate() {
            let Some(f) = fields.get(u32::try_from(i).map_err(|_| R::Arithmetic)?) else {
                continue;
            };
            work.charge()?;
            let value = match s.rule {
                Rule::Unsigned(max) => {
                    let n = Zeroizing::new(wire::number(f)?);
                    if *n > max {
                        return Err(R::Range);
                    }
                    FingerValue::Unsigned(n)
                }
                Rule::Boolean => FingerValue::Boolean(Zeroizing::new(
                    AnyRef::new(Tag::Boolean, f.body)
                        .and_then(|v| v.decode_as::<bool>())
                        .map_err(|_| R::Boolean)?,
                )),
                Rule::Units => FingerValue::Units(FingerSamplingUnits::try_from(wire::number(f)?)?),
                Rule::Image => {
                    if f.body.len() > MAX_MODERN_FINGER_IMAGE_BYTES {
                        return Err(R::ImageLimit);
                    }
                    work.images = work.images.checked_sub(1).ok_or(R::ImageLimit)?;
                    FingerValue::Octets(f.body)
                }
                Rule::Comments => FingerValue::Comments(comments(f, work)?),
                Rule::Confidence => FingerValue::Confidence(ScoreOrError::parse(
                    f,
                    CommonProfile::Iso,
                    &mut work.common,
                )?),
                Rule::Code(d) => FingerValue::Code(FingerCodeView::parse(
                    d,
                    wire::exact(f.body)?,
                    &mut work.common,
                )?),
                Rule::Common(k) => {
                    FingerValue::Common(parse_inner(k, f, CommonProfile::Iso, &mut work.common)?)
                }
                Rule::Block(k) => {
                    let mut child = Vec::new();
                    child.try_reserve_exact(1).map_err(|_| R::Allocation)?;
                    child.push(parse(k, f, work)?);
                    FingerValue::Child(child)
                }
                Rule::List(k) => FingerValue::List(list(k, f, work)?),
            };
            node.fields.push(FingerField {
                name: s.name,
                raw: f.raw,
                value,
            });
        }
        node.extensions = fields.unknown;
    } else if let Some(k) = schema::list_element(kind) {
        node.fields
            .try_reserve_exact(1)
            .map_err(|_| R::Allocation)?;
        node.fields.push(FingerField {
            name: N::Value,
            raw: field.raw,
            value: FingerValue::List(list(k, field, work)?),
        });
    } else {
        return Err(C::Tag.into());
    }
    if kind == K::Representation {
        super::image::ModernFingerImageView::from_node(&node)?.identify()?;
    }
    Ok(node)
}
fn list<'a>(kind: K, field: Field<'a>, work: &mut Work) -> Result<Vec<FingerNode<'a>>, R> {
    let maximum = if kind == K::Representation {
        MAX_MODERN_FINGER_REPRESENTATIONS
    } else {
        MAX_MODERN_FINGER_LIST
    };
    let fields = wire::children_limited(field, maximum)?;
    if kind == K::Coordinates2D && fields.len() < 2 {
        return Err(R::CoordinateCount);
    }
    if kind == K::Representation && fields.is_empty() {
        return Err(R::RepresentationCount);
    }
    let mut out = Vec::new();
    out.try_reserve_exact(fields.len())
        .map_err(|_| R::Allocation)?;
    for f in fields {
        wire::root_sequence(f)?;
        out.push(parse(kind, f, work)?);
    }
    Ok(out)
}
fn comments<'a>(field: Field<'a>, work: &mut Work) -> Result<Vec<&'a [u8]>, R> {
    let fields = wire::children_limited(field, MAX_MODERN_FINGER_LIST)?;
    let mut out = Vec::new();
    out.try_reserve_exact(fields.len())
        .map_err(|_| R::Allocation)?;
    for value in fields {
        work.charge()?;
        if value.tag != Tag::VisibleString || !value.body.iter().all(|c| (0x20..=0x7e).contains(c))
        {
            return Err(R::Comment);
        }
        work.common.octets(value.body)?;
        out.push(value.body);
    }
    Ok(out)
}
