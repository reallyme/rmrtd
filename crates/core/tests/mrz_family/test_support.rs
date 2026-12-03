// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Independent synthetic wire construction using the Doc 9303 field directories.
use std::ops::Range;

#[derive(Clone, Copy, Debug)]
pub enum Layout {
    Td1,
    Td2,
    Td3,
    Mrva,
    Mrvb,
}
pub const LAYOUTS: [Layout; 5] = [
    Layout::Td1,
    Layout::Td2,
    Layout::Td3,
    Layout::Mrva,
    Layout::Mrvb,
];
pub struct Wire {
    pub bytes: Vec<u8>,
    pub names: Range<usize>,
    pub number: Range<usize>,
    pub birth: Range<usize>,
    pub expiry: Range<usize>,
    pub optional: Range<usize>,
    pub nationality: Range<usize>,
    pub sex: usize,
    pub doc_digit: usize,
    pub composite: Option<usize>,
}
impl Wire {
    pub fn new(layout: Layout) -> Self {
        let mut wire = match layout {
            Layout::Td1 => Self {
                bytes: vec![b'<'; 90],
                names: 60..90,
                number: 5..14,
                birth: 30..36,
                expiry: 38..44,
                optional: 15..30,
                nationality: 45..48,
                sex: 37,
                doc_digit: 14,
                composite: Some(59),
            },
            Layout::Td2 | Layout::Mrvb => Self {
                bytes: vec![b'<'; 72],
                names: 5..36,
                number: 36..45,
                birth: 49..55,
                expiry: 57..63,
                optional: 64..if matches!(layout, Layout::Td2) {
                    71
                } else {
                    72
                },
                nationality: 46..49,
                sex: 56,
                doc_digit: 45,
                composite: if matches!(layout, Layout::Td2) {
                    Some(71)
                } else {
                    None
                },
            },
            Layout::Td3 | Layout::Mrva => Self {
                bytes: vec![b'<'; 88],
                names: 5..44,
                number: 44..53,
                birth: 57..63,
                expiry: 65..71,
                optional: 72..if matches!(layout, Layout::Td3) {
                    86
                } else {
                    88
                },
                nationality: 54..57,
                sex: 64,
                doc_digit: 53,
                composite: if matches!(layout, Layout::Td3) {
                    Some(87)
                } else {
                    None
                },
            },
        };
        wire.bytes[0] = match layout {
            Layout::Td1 | Layout::Td2 => b'I',
            Layout::Td3 => b'P',
            Layout::Mrva | Layout::Mrvb => b'V',
        };
        wire.bytes[2..5].copy_from_slice(b"UTO");
        wire.bytes[wire.nationality.clone()].copy_from_slice(b"UTO");
        for (range, value) in [
            (wire.names.clone(), b"SYNTHETIC<<ALPHA<BETA".as_slice()),
            (wire.number.clone(), b"AB123"),
            (wire.birth.clone(), b"900101"),
            (wire.expiry.clone(), b"300101"),
        ] {
            for (slot, byte) in wire.bytes[range].iter_mut().zip(value) {
                *slot = *byte;
            }
        }
        wire.bytes[wire.sex] = b'F';
        wire.refresh();
        wire
    }
    pub fn refresh(&mut self) {
        self.bytes[self.doc_digit] = digit(&self.bytes[self.number.clone()]);
        self.bytes[self.birth.end] = digit(&self.bytes[self.birth.clone()]);
        self.bytes[self.expiry.end] = digit(&self.bytes[self.expiry.clone()]);
        if self.composite == Some(87) {
            self.bytes[86] = digit(&self.bytes[72..86]);
        }
        self.refresh_composite();
    }
    pub fn refresh_composite(&mut self) {
        let ranges = match self.composite {
            Some(59) => vec![5..37, 38..45, 48..59],
            Some(71) => vec![36..46, 49..56, 57..71],
            Some(87) => vec![44..54, 57..64, 65..87],
            _ => return,
        };
        let mut covered = Vec::new();
        for range in ranges {
            covered.extend_from_slice(&self.bytes[range]);
        }
        if let Some(index) = self.composite {
            self.bytes[index] = digit(&covered);
        }
    }
    pub fn extended(&mut self, continuation: &[u8], remainder: &[u8]) {
        self.bytes[self.number.clone()].copy_from_slice(b"ABC123456");
        let mut full = b"ABC123456".to_vec();
        full.extend_from_slice(continuation);
        let check = digit(&full);
        let mut optional = continuation.to_vec();
        optional.push(check);
        optional.push(b'<');
        optional.extend_from_slice(remainder);
        self.bytes[self.optional.clone()].fill(b'<');
        for (slot, byte) in self.bytes[self.optional.clone()].iter_mut().zip(optional) {
            *slot = byte;
        }
        self.bytes[self.doc_digit] = b'<';
        self.refresh_composite();
    }
}
pub fn digit(input: &[u8]) -> u8 {
    let mut sum = 0_u8;
    for (i, byte) in input.iter().enumerate() {
        let value = match byte {
            b'0'..=b'9' => byte - b'0',
            b'A'..=b'Z' => byte - b'A' + 10,
            _ => 0,
        };
        // Test fixtures are at most 90 bytes; each residue is bounded by nine.
        let product = u16::from(value) * [7_u16, 3, 1][i % 3];
        sum = u8::try_from((u16::from(sum) + product) % 10).unwrap_or(0);
    }
    b'0' + sum
}
