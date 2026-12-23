//! See what an Android app asks for and exposes, without installing or
//! decompiling it.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod dex;
pub mod manifest;
pub mod permissions;
pub mod res;
