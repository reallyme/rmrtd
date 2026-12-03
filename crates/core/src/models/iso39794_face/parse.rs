// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{
    FaceAlternative as A, FaceBlockKind as K, FaceEnumDomain as D, FaceEnumerationView, FaceField,
    FaceFieldName as N, FaceIntegerView, FaceNode, FaceProfile, FaceValue,
    MAX_MODERN_FACE_IMAGE_BYTES, MAX_MODERN_FACE_LIST, MAX_MODERN_FACE_NODES,
    MAX_MODERN_FACE_REPRESENTATIONS,
    schema::{self, Rule},
};
use crate::errors::{CommonBiometricErrorReason as C, ModernFaceErrorReason as R};
use crate::models::iso39794_common::{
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
            remaining: MAX_MODERN_FACE_NODES,
            images: MAX_MODERN_FACE_REPRESENTATIONS,
        }
    }
    fn charge(&mut self) -> Result<(), R> {
        self.remaining = self.remaining.checked_sub(1).ok_or(R::NodeLimit)?;
        Ok(())
    }
}
pub(super) fn parse<'a>(
    kind: K,
    field: Field<'a>,
    profile: FaceProfile,
    work: &mut Work,
) -> Result<FaceNode<'a>, R> {
    work.charge()?;
    let mut node = FaceNode {
        kind,
        raw: field.raw,
        fields: Vec::new(),
        extensions: Vec::new(),
        alternative: None,
    };
    if let K::Enumeration(domain) = kind {
        node.fields
            .try_reserve_exact(1)
            .map_err(|_| R::Allocation)?;
        node.fields.push(FaceField {
            name: N::ChoiceValue,
            raw: field.raw,
            value: FaceValue::Enumeration(FaceEnumerationView::parse(
                domain,
                field,
                profile,
                &mut work.common,
            )?),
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
            if let Some(f) = fields.get(u32::try_from(i).map_err(|_| R::Arithmetic)?) {
                work.charge()?;
                let value = match s.rule {
                    Rule::Unsigned(min, max) => {
                        let n = FaceIntegerView::parse(f)?;
                        if min != 0 || max.is_some() {
                            let v = n.to_u64()?;
                            if v < u64::from(min) || max.is_some_and(|m| v > u64::from(m)) {
                                return Err(R::Range);
                            }
                        }
                        FaceValue::Unsigned(n)
                    }
                    Rule::Boolean => FaceValue::Boolean(Zeroizing::new(
                        AnyRef::new(Tag::Boolean, f.body)
                            .and_then(|v| v.decode_as::<bool>())
                            .map_err(|_| R::Boolean)?,
                    )),
                    Rule::Angle => {
                        let n = Zeroizing::new(
                            AnyRef::new(Tag::Integer, f.body)
                                .and_then(|v| v.decode_as::<i16>())
                                .map_err(|_| C::Integer)?,
                        );
                        if !(-180..=180).contains(&*n) {
                            return Err(R::Range);
                        }
                        FaceValue::Angle(n)
                    }
                    Rule::Octets => {
                        work.common.octets(f.body)?;
                        FaceValue::Octets(f.body)
                    }
                    Rule::Image => {
                        if f.body.len() > MAX_MODERN_FACE_IMAGE_BYTES {
                            return Err(R::ImageLimit);
                        }
                        work.images = work.images.checked_sub(1).ok_or(R::ImageLimit)?;
                        FaceValue::Octets(f.body)
                    }
                    Rule::Common(k) => {
                        FaceValue::Common(parse_inner(k, f, profile.common(), &mut work.common)?)
                    }
                    Rule::Enumeration(d) => FaceValue::Enumeration(FaceEnumerationView::parse(
                        d,
                        wire::exact(f.body)?,
                        profile,
                        &mut work.common,
                    )?),
                    Rule::Block(k) => {
                        // X.680 31.2.7(c): a tag on an untagged CHOICE is EXPLICIT.
                        let f = if is_choice(k) {
                            wire::exact(f.body)?
                        } else {
                            f
                        };
                        let mut child = Vec::new();
                        child.try_reserve_exact(1).map_err(|_| R::Allocation)?;
                        child.push(parse(k, f, profile, work)?);
                        FaceValue::Child(child)
                    }
                    Rule::List(k) => FaceValue::List(list(k, f, profile, work)?),
                };
                node.fields.push(FaceField {
                    name: s.name,
                    raw: f.raw,
                    value,
                });
            }
        }
        node.extensions = fields.unknown;
    } else if let Some(k) = list_element(kind) {
        node.fields
            .try_reserve_exact(1)
            .map_err(|_| R::Allocation)?;
        node.fields.push(FaceField {
            name: N::ChoiceValue,
            raw: field.raw,
            value: FaceValue::List(list(k, field, profile, work)?),
        });
    } else {
        choice(&mut node, field, profile, work)?;
    }
    super::validate::node(&node, profile)?;
    Ok(node)
}
pub(super) fn is_choice(k: K) -> bool {
    matches!(
        k,
        K::Enumeration(_)
            | K::LandmarkKind
            | K::LandmarkCoordinates
            | K::AnthropometricLandmark
            | K::ImageRepresentation
    )
}
fn list_element(k: K) -> Option<K> {
    match k {
        K::RepresentationList => Some(K::Representation),
        K::LandmarkList => Some(K::Landmark),
        K::Coordinate2DList => Some(K::Coordinates2D),
        K::ColourEntryList => Some(K::ColourEntry),
        _ => None,
    }
}
fn list<'a>(
    kind: K,
    field: Field<'a>,
    profile: FaceProfile,
    work: &mut Work,
) -> Result<Vec<FaceNode<'a>>, R> {
    let maximum = if kind == K::Representation {
        MAX_MODERN_FACE_REPRESENTATIONS
    } else {
        MAX_MODERN_FACE_LIST
    };
    let fields = wire::children_limited(field, maximum)?;
    if kind == K::Representation
        && (fields.is_empty() || profile != FaceProfile::Iso && fields.len() != 1)
    {
        return Err(R::RepresentationCount);
    }
    let mut out = Vec::new();
    out.try_reserve_exact(fields.len())
        .map_err(|_| R::Allocation)?;
    for f in fields {
        wire::root_sequence(f)?;
        out.push(parse(kind, f, profile, work)?);
    }
    Ok(out)
}
fn choice<'a>(
    node: &mut FaceNode<'a>,
    field: Field<'a>,
    profile: FaceProfile,
    work: &mut Work,
) -> Result<(), R> {
    match field.context()? {
        1 => {
            if node.kind == K::ImageRepresentation && profile == FaceProfile::EmrtdPrimary {
                return Err(R::Profile);
            }
            node.extensions = Fields::parse(field, &[], true, &mut work.common)?.unknown;
            node.alternative = Some(A::Extension);
            return Ok(());
        }
        0 => {
            field.form(true)?;
        }
        _ => return Err(C::Choice.into()),
    }
    let inner = wire::exact(field.body)?;
    let number = inner.context()?;
    let (name, alternative, kind, domain) = match (node.kind, number) {
        (K::LandmarkKind, 0) => (N::MpegFeaturePoint, A::Mpeg, None, Some(D::Mpeg)),
        (K::LandmarkKind, 1) => (
            N::Anthropometric,
            A::Anthropometric,
            Some(K::AnthropometricLandmark),
            None,
        ),
        (K::AnthropometricLandmark, 0) => (
            N::AnthropometricName,
            A::Name,
            None,
            Some(D::AnthropometricName),
        ),
        (K::AnthropometricLandmark, 1) => (
            N::AnthropometricPointName,
            A::PointName,
            None,
            Some(D::AnthropometricPointName),
        ),
        (K::AnthropometricLandmark, 2) => (
            N::AnthropometricPointId,
            A::PointId,
            None,
            Some(D::AnthropometricPointId),
        ),
        (K::LandmarkCoordinates, 0) => {
            (N::Cartesian2D, A::Cartesian2D, Some(K::Coordinates2D), None)
        }
        (K::LandmarkCoordinates, 1) => (N::TextureCoordinates, A::Texture, Some(K::Texture), None),
        (K::LandmarkCoordinates, 2) => {
            (N::Cartesian3D, A::Cartesian3D, Some(K::Coordinates3D), None)
        }
        (K::ImageRepresentation, 0) => (N::Image2D, A::Image2D, Some(K::Image2D), None),
        (K::ImageRepresentation, 1) => return Err(R::UnsupportedRepresentation),
        _ => return Err(C::Choice.into()),
    };
    inner.form(true)?;
    let value = if let Some(d) = domain {
        FaceValue::Enumeration(FaceEnumerationView::parse(
            d,
            wire::exact(inner.body)?,
            profile,
            &mut work.common,
        )?)
    } else if let Some(k) = kind {
        let f = if is_choice(k) {
            wire::exact(inner.body)?
        } else {
            inner
        };
        let mut child = Vec::new();
        child.try_reserve_exact(1).map_err(|_| R::Allocation)?;
        child.push(parse(k, f, profile, work)?);
        FaceValue::Child(child)
    } else {
        return Err(C::Choice.into());
    };
    node.alternative = Some(alternative);
    node.fields
        .try_reserve_exact(1)
        .map_err(|_| R::Allocation)?;
    node.fields.push(FaceField {
        name,
        raw: inner.raw,
        value,
    });
    Ok(())
}
