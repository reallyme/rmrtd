// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#![no_main]
use libfuzzer_sys::fuzz_target;
use rmrtd_core::{
    CommandApduView, DataGroupId, ExpectedLength,
    card_io::{
        CardCapabilities, CardCommand, CardConnection, CardControl, CardEvent, CardFile,
        CardInterruption, CardStatus, CardTransport, CardTransportErrorReason, CommandDelivery,
        EvidenceSource, EvidenceSourceErrorReason, EvidenceStore, ExchangeRecovery, FileAddressing,
        FragmentCache, ReadBinaryPlan,
    },
};
struct Control {
    remaining: usize,
}
impl CardControl for Control {
    fn check(&mut self) -> Result<(), CardInterruption> {
        self.remaining = self
            .remaining
            .checked_sub(1)
            .ok_or(CardInterruption::Cancelled)?;
        Ok(())
    }
    fn observe(&mut self, _event: CardEvent) {}
}
struct Input<'a> {
    raw: &'a [u8],
    positive: bool,
}
impl zeroize::ZeroizeOnDrop for Input<'_> {}
impl CardTransport for Input<'_> {
    fn open(&mut self, _control: &mut dyn CardControl) -> Result<(), CardTransportErrorReason> {
        Ok(())
    }
    fn close(&mut self) -> Result<(), CardTransportErrorReason> {
        Ok(())
    }
    fn transmit(
        &mut self,
        command: &[u8],
        out: &mut [u8],
        _control: &mut dyn CardControl,
    ) -> Result<usize, CardTransportErrorReason> {
        if self.positive {
            let response = if command.get(1) == Some(&0xb0) {
                &[0x61, 4, 1, 2, 3, 4, 0x90, 0][..]
            } else {
                &[0x90, 0][..]
            };
            out.get_mut(..response.len())
                .ok_or(CardTransportErrorReason::Delivery)?
                .copy_from_slice(response);
            return Ok(response.len());
        }
        let prefix = self
            .raw
            .get(..2)
            .ok_or(CardTransportErrorReason::Disconnected)?;
        let count = usize::from(u16::from_be_bytes([prefix[0], prefix[1]]));
        if count == usize::from(u16::MAX) {
            return Ok(usize::MAX);
        }
        let end = 2usize
            .checked_add(count)
            .ok_or(CardTransportErrorReason::Delivery)?;
        let response = self
            .raw
            .get(2..end)
            .ok_or(CardTransportErrorReason::Delivery)?;
        self.raw = self
            .raw
            .get(end..)
            .ok_or(CardTransportErrorReason::Delivery)?;
        out.get_mut(..count)
            .ok_or(CardTransportErrorReason::Delivery)?
            .copy_from_slice(response);
        Ok(count)
    }
}
struct Source<'a> {
    raw: &'a [u8],
    chunk: usize,
    reported: bool,
}
impl zeroize::ZeroizeOnDrop for Source<'_> {}
impl EvidenceSource for Source<'_> {
    fn read(&mut self, out: &mut [u8]) -> Result<usize, EvidenceSourceErrorReason> {
        if self.reported {
            return Ok(usize::MAX);
        }
        let count = out.len().min(self.raw.len()).min(self.chunk);
        out.get_mut(..count)
            .ok_or(EvidenceSourceErrorReason::Read)?
            .copy_from_slice(
                self.raw
                    .get(..count)
                    .ok_or(EvidenceSourceErrorReason::Read)?,
            );
        self.raw = self
            .raw
            .get(count..)
            .ok_or(EvidenceSourceErrorReason::Read)?;
        Ok(count)
    }
    fn close(&mut self) -> Result<(), EvidenceSourceErrorReason> {
        Ok(())
    }
}
fn read_input(raw: &[u8]) -> Option<(ReadBinaryPlan, &[u8])> {
    let offset = usize::try_from(u32::from_be_bytes(raw.get(..4)?.try_into().ok()?)).ok()?;
    // Independent controls let a valid large-file offset coexist with a
    // nonzero request length and a correctly tagged response object.
    let requested = usize::from(*raw.get(4)?);
    let response = raw.get(5..)?;
    let file = CardFile::data_group(DataGroupId::Dg1).ok()?;
    let plan = ReadBinaryPlan::new(
        file,
        FileAddressing::ShortIdentifier,
        offset,
        16_777_216,
        requested,
        256,
    )
    .ok()?;
    Some((plan, response))
}
fn positive() -> Result<(), rmrtd_core::card_io::CardErrorReason> {
    use rmrtd_core::card_io::CardErrorReason as R;
    let (plan, response) =
        read_input(&[0, 0, 0x80, 0, 8, 0x53, 2, 0xab, 0xcd]).ok_or(R::Structure)?;
    if plan.response_data(CardStatus::new(0x9000), response)? != [0xab, 0xcd] {
        return Err(R::Structure);
    }
    let mut control = Control { remaining: 64 };
    let mut c = CardConnection::open(
        Input {
            raw: &[],
            positive: true,
        },
        CardCapabilities::short(),
        &mut control,
    )
    .map_err(|e| e.reason)?;
    c.select_emrtd(&mut control).map_err(|e| e.reason)?;
    let file = CardFile::data_group(DataGroupId::Dg1)?;
    if c.open_file(file, 8, FileAddressing::ShortIdentifier, &mut control)
        .map_err(|e| e.reason)?
        != 6
    {
        return Err(R::Structure);
    }
    let mut out = zeroize::Zeroizing::new([0; 6]);
    if c.read_file(0, &mut out[..], &mut control)
        .map_err(|e| e.reason)?
        != 6
        || *out != [0x61, 4, 1, 2, 3, 4]
    {
        return Err(R::Structure);
    }
    c.close(&mut control).map_err(|e| e.reason)
}
fuzz_target!(|raw: &[u8]| {
    if raw.len() > 8193 {
        return;
    }
    static POSITIVE: std::sync::Once = std::sync::Once::new();
    POSITIVE.call_once(|| assert!(positive().is_ok()));
    let Some(first) = raw.first().copied() else {
        return;
    };
    let size = raw.len().min(1024);
    if let Ok(mut cache) = FragmentCache::new(size) {
        let offset = usize::from(first).min(size);
        let Some(remaining) = size.checked_sub(offset) else {
            return;
        };
        let count = raw.len().min(remaining);
        if let Some(bytes) = raw.get(..count) {
            let _ = cache.insert(offset, bytes);
        }
        let _ = cache.get(offset, count);
        let _ = cache.missing(usize::MAX, usize::from(first));
        let _ = cache.contiguous(offset);
    }
    let length = size.checked_add(usize::from(first & 1)).unwrap_or(size);
    if let Ok(store) = EvidenceStore::new(
        Source {
            raw: raw.get(..size).unwrap_or(&[]),
            chunk: usize::from(first % 33),
            reported: first == 255,
        },
        length,
    ) {
        let mut a = store.cursor();
        let mut b = store.cursor();
        let mut output = zeroize::Zeroizing::new([0; 32]);
        for (index, op) in raw.iter().take(64).enumerate() {
            let cursor = if index % 2 == 0 { &mut a } else { &mut b };
            match op % 6 {
                0 => {
                    let _ = cursor.read(&mut output[..]);
                }
                1 => {
                    let _ = cursor.skip(i64::from(*op));
                }
                2 => {
                    let _ = cursor.mark(usize::from(*op));
                }
                3 => {
                    let _ = cursor.reset();
                }
                4 => {
                    let _ = cursor.seek(usize::from(*op));
                }
                _ => {
                    let _ = cursor.available();
                }
            }
        }
        let _ = store.close();
        let _ = a.read(&mut output[..]);
    }
    if let Some((plan, response)) = read_input(raw) {
        let _ = plan.command().and_then(|c| c.encoded());
        let _ = plan.response_data(CardStatus::new(0x9000), response);
    }
    if let Ok(file) = CardFile::data_group(DataGroupId::Dg1) {
        let mut control = Control { remaining: 64 };
        if let Ok(mut connection) = CardConnection::open(
            Input {
                raw,
                positive: false,
            },
            CardCapabilities::short(),
            &mut control,
        ) {
            let _ = connection.select_emrtd(&mut control);
            let _ = connection.open_file(file, 1024, FileAddressing::ShortIdentifier, &mut control);
            let mut output = zeroize::Zeroizing::new([0; 32]);
            let _ = connection.read_file(usize::from(first), &mut output[..], &mut control);
        }
    }
    if let Ok(view) = CommandApduView::parse(raw) {
        let recovery = if first & 1 == 0 {
            ExchangeRecovery::ReadOnly
        } else {
            ExchangeRecovery::Never
        };
        if let Ok(command) = CardCommand::new(
            view.header(),
            view.data(),
            view.expected_length()
                .or_else(|| ExpectedLength::new(32).ok()),
            recovery,
            CommandDelivery::Single,
        ) {
            let mut control = Control { remaining: 32 };
            if let Ok(mut connection) = CardConnection::open(
                Input {
                    raw: raw.get(4..).unwrap_or(&[]),
                    positive: false,
                },
                CardCapabilities::short(),
                &mut control,
            ) {
                let _ = connection.exchange(&command, &mut control);
            }
        }
    }
});
