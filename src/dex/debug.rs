//! Debug information: line numbers and local variable names.
//!
//! Shrinkers let methods of different length share one table that is long
//! enough for all of them. Reading stops where the code of the method ends.

use super::{Code, NO_INDEX};
use didik_core::{Error, Reader, Result};

/// The source line that starts at an address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Position {
    /// Code unit address.
    pub address: u32,
    /// Line in the source file.
    pub line: u32,
}

/// A register that holds a named variable for a range of addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Local {
    /// Register number.
    pub register: u16,
    /// String index of the name. `None` for `this` and for unnamed variables.
    pub name: Option<u32>,
    /// Type index.
    pub ty: Option<u32>,
    /// String index of the generic signature.
    pub signature: Option<u32>,
    /// First address where the variable is live.
    pub start: u32,
    /// First address where it no longer is.
    pub end: u32,
    /// True for the receiver of an instance method.
    pub is_this: bool,
}

/// Decoded debug information of one method.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DebugInfo {
    /// String indices of the parameter names, without `this`.
    pub parameters: Vec<Option<u32>>,
    /// Line table, by address.
    pub positions: Vec<Position>,
    /// Local variables, in the order their ranges end.
    pub locals: Vec<Local>,
}

fn index(r: &mut Reader<'_>) -> Result<Option<u32>> {
    // Stored plus one, so that zero can stand for "none".
    let v = r.uleb(32)? as u32;
    let v = v.wrapping_sub(1);
    Ok((v != NO_INDEX).then_some(v))
}

impl DebugInfo {
    pub(super) fn read(
        r: &mut Reader<'_>,
        code: &Code<'_>,
        this: Option<u32>,
        params: &[(u32, bool)],
    ) -> Result<Self> {
        let mut out = Self::default();
        let mut line = r.uleb(32)? as u32;
        let count = r.uleb(32)?;
        if count != params.len() as u64 {
            return Err(Error::malformed(
                r.offset(),
                format!("{count} parameter names for {} parameters", params.len()),
            ));
        }
        let mut live: Vec<Option<Local>> = vec![None; code.registers.into()];
        // Kept after a variable ends, because it can be restarted by register.
        let mut last = live.clone();
        let mut next = u32::from(code.first_argument());
        let mut argument = |local: Local, words: u32| -> Result<()> {
            let slot = live
                .get_mut(next as usize)
                .ok_or_else(|| Error::malformed(r.offset(), "more parameters than registers"))?;
            *slot = Some(Local {
                register: next as u16,
                ..local
            });
            next += words;
            Ok(())
        };
        let blank = Local {
            register: 0,
            name: None,
            ty: None,
            signature: None,
            start: 0,
            end: 0,
            is_this: false,
        };
        if let Some(class) = this {
            argument(
                Local {
                    ty: Some(class),
                    is_this: true,
                    ..blank
                },
                1,
            )?;
        }
        let mut names = Vec::with_capacity(params.len());
        let mut names_reader = r.clone();
        for _ in params {
            names.push(index(&mut names_reader)?);
        }
        for (&(ty, wide), &name) in params.iter().zip(&names) {
            argument(
                Local {
                    name,
                    ty: Some(ty),
                    ..blank
                },
                1 + u32::from(wide),
            )?;
        }
        *r = names_reader;
        out.parameters = names;
        last.clone_from(&live);

        let mut address = 0u32;
        let overflow = |r: &Reader<'_>| Error::malformed(r.offset(), "debug address overflows");
        while address < code.units() {
            let at = r.offset();
            let opcode = r.u8()?;
            match opcode {
                0 => break,
                1 => {
                    address = address
                        .checked_add(r.uleb(32)? as u32)
                        .ok_or_else(|| overflow(r))?;
                }
                2 => line = line.wrapping_add_signed(r.sleb(32)? as i32),
                3..=6 => {
                    let register = r.uleb(32)?;
                    let slot = usize::try_from(register).unwrap_or(usize::MAX);
                    if slot >= live.len() {
                        return Err(Error::malformed(
                            at,
                            format!("variable in register {register} of {}", live.len()),
                        ));
                    }
                    let started = match opcode {
                        3 | 4 => Some(Local {
                            register: register as u16,
                            name: index(r)?,
                            ty: index(r)?,
                            signature: if opcode == 4 { index(r)? } else { None },
                            start: address,
                            ..blank
                        }),
                        6 if live[slot].is_none() => last[slot].map(|l| Local {
                            start: address,
                            ..l
                        }),
                        6 => continue,
                        _ => None,
                    };
                    // A variable replaced where it starts was never visible.
                    let replaced = |l: &Local| opcode != 5 && l.start == address;
                    if let Some(ended) = live[slot].take().filter(|l| !replaced(l)) {
                        out.locals.push(Local {
                            end: address,
                            ..ended
                        });
                    }
                    if started.is_some() {
                        live[slot] = started;
                        last[slot] = started;
                    }
                }
                7 | 8 => {}
                9 => {
                    r.uleb(32)?;
                }
                _ => {
                    let adjusted = u32::from(opcode - 10);
                    address = address
                        .checked_add(adjusted / 15)
                        .ok_or_else(|| overflow(r))?;
                    line = line.wrapping_add_signed((adjusted % 15) as i32 - 4);
                    if address < code.units() {
                        out.positions.push(Position { address, line });
                    }
                }
            }
        }
        out.locals.extend(live.into_iter().flatten().map(|l| Local {
            end: code.units(),
            ..l
        }));
        Ok(out)
    }

    /// The source line of an address: the last entry at or before it.
    pub fn line_at(&self, address: u32) -> Option<u32> {
        let after = self.positions.partition_point(|p| p.address <= address);
        Some(self.positions.get(after.checked_sub(1)?)?.line)
    }
}
