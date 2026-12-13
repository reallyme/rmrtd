// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::errors::ErrorReason;

macro_rules! schema_serde {
    ($domain:ty, $projection:ty, $input:ty) => {
        impl Serialize for $domain {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                let projection =
                    <$projection>::try_from(self).map_err(serde::ser::Error::custom)?;
                projection
                    .serialize(serializer)
                    .map_err(|_| serde::ser::Error::custom(ErrorReason::EncodeFailed))
            }
        }
        impl<'de> Deserialize<'de> for $domain {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let input = <$input>::deserialize(deserializer)
                    .map_err(|_| serde::de::Error::custom(ErrorReason::DecodeFailed))?;
                Self::try_from(input).map_err(serde::de::Error::custom)
            }
        }
    };
}

pub(super) use schema_serde;

pub(super) fn enum_value<T: buffa::Enumeration + Copy>(
    value: &buffa::EnumValue<T>,
) -> Result<T, ErrorReason> {
    value.as_known().ok_or(ErrorReason::UnsupportedOperation)
}
