// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{
    IrisBlockKind as K, IrisCodeDomain as D, IrisCodeView, IrisField, IrisFieldName as N, IrisNode,
    IrisRangeValue, IrisValue, MAX_MODERN_IRIS_IMAGE_BYTES, MAX_MODERN_IRIS_NODES,
    MAX_MODERN_IRIS_REPRESENTATIONS, MIN_MODERN_IRIS_YEAR,
    schema::{self, Rule},
};
use crate::errors::{CommonBiometricErrorReason as C, ModernIrisErrorReason as R};
use crate::models::iso39794_common::{
    CommonData, CommonProfile,
    record::parse_inner,
    wire::{self, Budget, Field, Fields},
};
use zeroize::Zeroizing;
pub(super) struct Work {
    common: Budget,
    remaining: usize,
    images: usize,
}
impl Work {
    pub fn new() -> Self {
        Self {
            common: Budget::new(),
            remaining: MAX_MODERN_IRIS_NODES,
            images: MAX_MODERN_IRIS_REPRESENTATIONS,
        }
    }
    fn charge(&mut self) -> Result<(), R> {
        self.remaining = self.remaining.checked_sub(1).ok_or(R::NodeLimit)?;
        Ok(())
    }
}
pub(super) fn parse<'a>(kind: K, field: Field<'a>, work: &mut Work) -> Result<IrisNode<'a>, R> {
    work.charge()?;
    let mut node = IrisNode {
        kind,
        raw: field.raw,
        fields: Vec::new(),
        extensions: Vec::new(),
    };
    if let K::Enumeration(domain) = kind {
        node.fields
            .try_reserve_exact(1)
            .map_err(|_| R::Allocation)?;
        node.fields.push(IrisField {
            name: N::Value,
            raw: field.raw,
            value: IrisValue::Code(IrisCodeView::parse(domain, field, &mut work.common)?),
        });
    } else if kind == K::RangeOrError {
        node.fields
            .try_reserve_exact(1)
            .map_err(|_| R::Allocation)?;
        node.fields.push(IrisField {
            name: N::Value,
            raw: field.raw,
            value: IrisValue::Range(range(field, work)?),
        });
    } else if kind == K::RepresentationList {
        node.fields
            .try_reserve_exact(1)
            .map_err(|_| R::Allocation)?;
        node.fields.push(IrisField {
            name: N::Value,
            raw: field.raw,
            value: IrisValue::List(list(field, work)?),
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
                Rule::Unsigned(min, max) => {
                    let n = Zeroizing::new(wire::number(f)?);
                    if !(min..=max).contains(&*n) {
                        return Err(R::Range);
                    }
                    IrisValue::Unsigned(n)
                }
                Rule::Code(d) => IrisValue::Code(IrisCodeView::parse(
                    d,
                    if d.is_choice() {
                        wire::exact(f.body)?
                    } else {
                        f
                    },
                    &mut work.common,
                )?),
                Rule::Range => IrisValue::Range(range(wire::exact(f.body)?, work)?),
                Rule::Common(k) => {
                    IrisValue::Common(parse_inner(k, f, CommonProfile::Iso, &mut work.common)?)
                }
                Rule::Block(k) => {
                    let mut children = Vec::new();
                    children.try_reserve_exact(1).map_err(|_| R::Allocation)?;
                    children.push(parse(k, f, work)?);
                    IrisValue::Child(children)
                }
                Rule::List => IrisValue::List(list(f, work)?),
                Rule::Image => {
                    if f.body.len() > MAX_MODERN_IRIS_IMAGE_BYTES {
                        return Err(R::ImageLimit);
                    }
                    work.images = work.images.checked_sub(1).ok_or(R::ImageLimit)?;
                    IrisValue::Octets(f.body)
                }
            };
            node.fields.push(IrisField {
                name: s.name,
                raw: f.raw,
                value,
            });
        }
        node.extensions = fields.unknown;
    } else {
        return Err(C::Tag.into());
    }
    validate(&node)?;
    Ok(node)
}
fn range<'a>(field: Field<'a>, work: &mut Work) -> Result<IrisRangeValue<'a>, R> {
    // Annex A.1's range/error union has two primitive, closed alternatives.
    // Unlike scores, the ranging-error code has no nested extension CHOICE.
    match field.context()? {
        0 => {
            let n = Zeroizing::new(wire::number(field)?);
            if !(2..=65533).contains(&*n) {
                return Err(R::Range);
            }
            Ok(IrisRangeValue::Millimetres(Zeroizing::new(
                u16::try_from(*n).map_err(|_| R::Range)?,
            )))
        }
        1 => Ok(IrisRangeValue::Error(IrisCodeView::parse(
            D::RangingError,
            field,
            &mut work.common,
        )?)),
        _ => Err(C::Choice.into()),
    }
}
fn list<'a>(field: Field<'a>, work: &mut Work) -> Result<Vec<IrisNode<'a>>, R> {
    let fields = wire::children_limited(field, MAX_MODERN_IRIS_REPRESENTATIONS)?;
    if fields.is_empty() {
        return Err(R::RepresentationCount);
    }
    let mut out = Vec::new();
    out.try_reserve_exact(fields.len())
        .map_err(|_| R::Allocation)?;
    for f in fields {
        wire::root_sequence(f)?;
        out.push(parse(K::Representation, f, work)?);
    }
    Ok(out)
}
fn validate(node: &IrisNode<'_>) -> Result<(), R> {
    match node.kind() {
        K::Representation => super::image::ModernIrisImageView::from_node(node)?.identify()?,
        K::Data => {
            let Some(IrisValue::Common(CommonData::Version(v))) =
                node.field(N::Version).map(|v| v.value())
            else {
                return Err(C::MissingField.into());
            };
            if v.year() < MIN_MODERN_IRIS_YEAR {
                return Err(R::Version);
            }
        }
        K::Localisation => {
            // Local consistency policy: available lower/upper hints must form
            // an interval. Missing bounds remain missing rather than becoming zero.
            for (low, high) in [
                (N::XSmallest, N::XLargest),
                (N::YSmallest, N::YLargest),
                (N::DiameterSmallest, N::DiameterLargest),
            ] {
                if let (Some(low), Some(high)) = (node.unsigned(low), node.unsigned(high))
                    && low > high
                {
                    return Err(R::LocalisationOrder);
                }
            }
        }
        _ => {}
    }
    Ok(())
}
