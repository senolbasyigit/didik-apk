//! See what an Android app asks for and exposes, without installing or
//! decompiling it.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod apk;
pub mod dex;
pub mod findings;
pub mod manifest;
pub mod network;
pub mod permissions;
pub mod res;
pub mod search;
pub mod sign;

/// Shortens text to at most `max` bytes, plus `...` when something was cut.
fn cut(mut text: String, max: usize) -> String {
    if text.len() > max {
        let end = (0..=max).rev().find(|&i| text.is_char_boundary(i));
        text.truncate(end.unwrap_or(0));
        text.push_str("...");
    }
    text
}

/// The examples in the README compile.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;
