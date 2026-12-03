// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::error::fail;
use super::{Asn1Error, Asn1ErrorReason};
use crate::errors::BerTlvErrorReason;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TagClass {
    Universal,
    Application,
    ContextSpecific,
    Private,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TagForm {
    Primitive,
    Constructed,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tag {
    class: TagClass,
    number: u32,
    form: TagForm,
}

impl Tag {
    // Local wire representation: one class/form octet and at most three base-128 octets.
    pub const MAX_NUMBER: u32 = 0x1F_FFFF;
    pub const BOOLEAN: Self = Self {
        class: TagClass::Universal,
        number: 1,
        form: TagForm::Primitive,
    };
    pub const INTEGER: Self = Self {
        number: 2,
        ..Self::BOOLEAN
    };
    pub const OCTET_STRING: Self = Self {
        number: 4,
        ..Self::BOOLEAN
    };
    pub const SEQUENCE: Self = Self {
        class: TagClass::Universal,
        number: 16,
        form: TagForm::Constructed,
    };
    pub fn new(class: TagClass, number: u32, form: TagForm) -> Result<Self, Asn1Error> {
        if number > Self::MAX_NUMBER {
            return Err(fail(BerTlvErrorReason::TagTooLong));
        }
        if class == TagClass::Universal && number == 0 {
            return Err(fail(BerTlvErrorReason::EndOfContents));
        }
        Ok(Self {
            class,
            number,
            form,
        })
    }
    pub fn class(self) -> TagClass {
        self.class
    }
    pub fn number(self) -> u32 {
        self.number
    }
    pub fn form(self) -> TagForm {
        self.form
    }
    pub(super) fn same_identity(self, other: Self) -> bool {
        self.class == other.class && self.number == other.number
    }
    pub(super) fn from_identifier(bytes: &[u8]) -> Result<Self, Asn1Error> {
        let first = *bytes
            .first()
            .ok_or(Asn1Error(Asn1ErrorReason::EmptyInput))?;
        let class = match first & 0xC0 {
            0 => TagClass::Universal,
            0x40 => TagClass::Application,
            0x80 => TagClass::ContextSpecific,
            _ => TagClass::Private,
        };
        let form = if first & 0x20 != 0 {
            TagForm::Constructed
        } else {
            TagForm::Primitive
        };
        let mut number = u32::from(first & 31);
        if number == 31 {
            number = 0;
            for byte in bytes.iter().skip(1) {
                number = number
                    .checked_mul(128)
                    .and_then(|n| n.checked_add(u32::from(byte & 127)))
                    .ok_or(fail(BerTlvErrorReason::TagTooLong))?;
            }
        }
        Self::new(class, number, form)
    }
    pub(super) fn identifier(self) -> Result<Vec<u8>, Asn1Error> {
        let class = match self.class {
            TagClass::Universal => 0,
            TagClass::Application => 0x40,
            TagClass::ContextSpecific => 0x80,
            TagClass::Private => 0xC0,
        };
        let form = if self.form == TagForm::Constructed {
            0x20
        } else {
            0
        };
        if self.number < 31 {
            return Ok(vec![
                class
                    | form
                    | u8::try_from(self.number).map_err(|_| fail(BerTlvErrorReason::TagTooLong))?,
            ]);
        }
        // X.690 8.1.2.4: shortest base-128 tag number, most significant group first.
        let mut tail = [0_u8; 3];
        let mut index = tail.len();
        let mut number = self.number;
        loop {
            index = index
                .checked_sub(1)
                .ok_or(fail(BerTlvErrorReason::TagTooLong))?;
            tail[index] =
                u8::try_from(number & 127).map_err(|_| fail(BerTlvErrorReason::TagTooLong))?;
            if index != 2 {
                tail[index] |= 128;
            }
            number >>= 7;
            if number == 0 {
                break;
            }
        }
        let mut out = vec![class | form | 31];
        out.extend_from_slice(&tail[index..]);
        Ok(out)
    }
}
