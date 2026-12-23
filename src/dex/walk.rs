//! Visiting every method body without being led in circles.
//!
//! Methods may legitimately share one code item, and shrinkers make use of
//! that. A crafted file can take it further and point a million methods at the
//! same large body, so the total work is bounded by the size of the file.

use super::{ClassData, ClassDef, Code, Dex, Member};
use didik_core::Error;

/// How many times over the file may be read in one pass.
const PASSES: u64 = 16;
/// How many problems a pass keeps. The rest is only counted.
pub const MAX_PROBLEMS: usize = 100;

/// Work left, in bytes.
#[derive(Debug, Clone)]
pub struct Budget {
    left: u64,
    exhausted: bool,
}

impl Budget {
    /// A budget that suits a file of `len` bytes.
    pub fn for_len(len: usize) -> Self {
        Self {
            left: (len as u64).saturating_mul(PASSES).saturating_add(1 << 16),
            exhausted: false,
        }
    }
    /// Takes `cost` from the budget. False when there is not enough left.
    pub fn spend(&mut self, cost: u64) -> bool {
        match self.left.checked_sub(cost) {
            Some(left) => self.left = left,
            None => {
                self.left = 0;
                self.exhausted = true;
            }
        }
        !self.exhausted
    }
    /// True once a request was refused.
    pub fn exhausted(&self) -> bool {
        self.exhausted
    }
}

/// A method together with its code.
#[derive(Debug, Clone)]
pub struct Body<'a> {
    /// The class that defines the method.
    pub class: ClassDef,
    /// The method.
    pub method: Member,
    /// Its code.
    pub code: Code<'a>,
}

/// Iterates over all methods that have code, class by class.
#[derive(Debug)]
pub struct Bodies<'d, 'a> {
    dex: &'d Dex<'a>,
    next_class: u32,
    class: Option<ClassDef>,
    members: std::vec::IntoIter<Member>,
    budget: Budget,
    /// The first [`MAX_PROBLEMS`] things that could not be read. Complete once
    /// the iterator is finished.
    pub problems: Vec<Error>,
    /// How many more there were.
    pub more_problems: u64,
}

impl<'a> Dex<'a> {
    /// Every method body in the file. Members that cannot be read are skipped
    /// and listed in [`Bodies::problems`].
    pub fn bodies(&self) -> Bodies<'_, 'a> {
        Bodies {
            dex: self,
            next_class: 0,
            class: None,
            members: Vec::new().into_iter(),
            budget: Budget::for_len(self.data.len()),
            problems: Vec::new(),
            more_problems: 0,
        }
    }
}

impl<'a> Iterator for Bodies<'_, 'a> {
    type Item = Body<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            while let (Some(class), Some(method)) = (self.class, self.members.next()) {
                if method.code_off == 0 {
                    continue;
                }
                let (code, read) = self.dex.code_and_cost(method.code_off);
                if !self.budget.spend(read) {
                    return self.give_up(method.offset);
                }
                match code {
                    Ok(code) => {
                        return Some(Body {
                            class,
                            method,
                            code,
                        });
                    }
                    Err(e) => self.problem(e),
                }
            }
            if self.next_class >= self.dex.classes.count {
                return None;
            }
            let index = self.next_class;
            self.next_class += 1;
            let class = match self.dex.class(index) {
                Ok(class) => class,
                Err(e) => {
                    self.problem(e);
                    continue;
                }
            };
            let data = match self.dex.class_data(&class) {
                Ok(data) => data,
                Err(e) => {
                    let read = e.offset.saturating_sub(class.class_data_off.into());
                    self.problem(e);
                    if !self.budget.spend(read) {
                        return self.give_up(class.offset);
                    }
                    continue;
                }
            };
            if !self.budget.spend(size_of_members(&data)) {
                return self.give_up(class.offset);
            }
            self.class = Some(class);
            let mut methods = data.direct_methods;
            methods.extend(data.virtual_methods);
            self.members = methods.into_iter();
        }
    }
}

fn size_of_members(data: &ClassData) -> u64 {
    data.fields()
        .chain(data.methods())
        .map(|m| u64::from(m.len))
        .sum()
}

impl<'a> Bodies<'_, 'a> {
    fn problem(&mut self, e: Error) {
        if self.problems.len() < MAX_PROBLEMS {
            self.problems.push(e);
        } else {
            self.more_problems += 1;
        }
    }

    fn give_up(&mut self, at: u32) -> Option<Body<'a>> {
        self.problems.push(Error::limit(
            at.into(),
            "methods overlap so much that the rest of the code was not read",
        ));
        self.next_class = self.dex.classes.count;
        self.members = Vec::new().into_iter();
        None
    }
}
