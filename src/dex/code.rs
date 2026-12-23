//! Code items: registers, instructions and exception handlers.

use super::{Instructions, fits, span};
use didik_core::{Error, Reader, Result, Span};
use std::collections::HashMap;

/// The body of a method.
#[derive(Debug, Clone)]
pub struct Code<'a> {
    /// Offset of the code item.
    pub offset: u32,
    /// Length of the code item, exception tables included.
    pub len: u32,
    /// Number of registers.
    pub registers: u16,
    /// Words of incoming arguments. They occupy the last registers.
    pub ins: u16,
    /// Words of space for outgoing arguments.
    pub outs: u16,
    /// Offset of the debug information, or 0.
    pub debug_info_off: u32,
    /// Offset of the first instruction.
    pub insns_offset: u32,
    /// The instructions, two bytes per code unit.
    pub insns: &'a [u8],
    /// Protected ranges.
    pub tries: Vec<Try>,
    /// Handler lists that the ranges point to.
    pub handlers: Vec<Handler>,
}

/// A range of instructions protected by a handler list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Try {
    /// First code unit covered.
    pub start: u32,
    /// Number of code units covered.
    pub count: u16,
    /// Index into [`Code::handlers`].
    pub handler: usize,
}

impl Try {
    /// The first code unit after the range.
    pub fn end(&self) -> u32 {
        self.start.saturating_add(self.count.into())
    }
}

/// A list of catch clauses. The first that matches is taken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Handler {
    /// Offset of the encoded list.
    pub offset: u32,
    /// Typed clauses, in order.
    pub catches: Vec<Catch>,
    /// Address of the clause that catches everything.
    pub catch_all: Option<u32>,
}

/// One typed catch clause.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Catch {
    /// Type index of the exception.
    pub ty: u32,
    /// Code unit address of the handler.
    pub address: u32,
}

impl<'a> Code<'a> {
    pub(super) fn read(r: &mut Reader<'a>) -> Result<Self> {
        let offset = r.offset() as u32;
        let (registers, ins, outs, tries_size) = (r.u16()?, r.u16()?, r.u16()?, r.u16()?);
        let debug_info_off = r.u32()?;
        let units = r.u32()?;
        fits(r, units, 2)?;
        let insns_offset = r.offset() as u32;
        let insns = r.take(units as usize * 2)?;
        if ins > registers {
            return Err(Error::malformed(
                offset.into(),
                format!("{ins} argument registers of {registers}"),
            ));
        }
        let (mut tries, mut handlers) = (Vec::new(), Vec::new());
        if tries_size != 0 {
            if units % 2 != 0 {
                r.skip(2)?;
            }
            let table = r.offset();
            let mut raw = r.clone();
            r.skip(u64::from(tries_size) * 8)?;
            let base = r.position();
            let mut known = HashMap::new();
            let count = r.uleb(32)? as u32;
            fits(r, count, 1)?;
            for i in 0..count as usize {
                known.insert(r.position() - base, i);
                handlers.push(Handler::read(r)?);
            }
            for i in 0..u64::from(tries_size) {
                let (start, count, at) = (raw.u32()?, raw.u16()?, raw.u16()?);
                let handler = *known.get(&usize::from(at)).ok_or_else(|| {
                    Error::malformed(
                        table + i * 8 + 6,
                        format!("handler offset {at:#x} is not the start of a list"),
                    )
                })?;
                tries.push(Try {
                    start,
                    count,
                    handler,
                });
            }
        }
        Ok(Self {
            offset,
            len: (r.offset() - u64::from(offset)) as u32,
            registers,
            ins,
            outs,
            debug_info_off,
            insns_offset,
            insns,
            tries,
            handlers,
        })
    }

    /// The code item.
    pub fn span(&self) -> Span {
        span(self.offset, self.len)
    }

    /// Number of 16-bit code units.
    pub fn units(&self) -> u32 {
        (self.insns.len() / 2) as u32
    }

    /// Decodes the instructions from first to last. Payload tables that sit
    /// between instructions are returned like instructions.
    pub fn instructions(&self) -> Instructions<'a> {
        Instructions::new(self.insns, self.insns_offset)
    }

    /// The register of the first argument, `p0` in smali.
    pub fn first_argument(&self) -> u16 {
        self.registers - self.ins
    }
}

impl Handler {
    fn read(r: &mut Reader<'_>) -> Result<Self> {
        let offset = r.offset() as u32;
        let size = r.sleb(32)?;
        let count = size.unsigned_abs() as u32;
        fits(r, count, 2)?;
        let mut catches = Vec::with_capacity(count as usize);
        for _ in 0..count {
            catches.push(Catch {
                ty: r.uleb(32)? as u32,
                address: r.uleb(32)? as u32,
            });
        }
        let catch_all = if size <= 0 {
            Some(r.uleb(32)? as u32)
        } else {
            None
        };
        Ok(Self {
            offset,
            catches,
            catch_all,
        })
    }
}
