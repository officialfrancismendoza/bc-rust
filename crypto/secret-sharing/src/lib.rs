//! Threshold secret sharing: a secret split into `n` shares, any `m` of which recombine to it and
//! fewer than `m` of which say nothing about it.
//!
//! Shamir's scheme as OASIS SAM TSS v1.0 specifies it for interoperation, as the module
//! [`tss1`], is the crate's one member today.
//!
//! # Usage Examples
//!
//! See [the `tss1` module's](tss1#usage-examples).
//!
//! # Memory Usage
//!
//! See [the `tss1` module's table](tss1#memory-usage).
//!
//! # 🚨 Security Considerations 🚨
//!
//! See [the `tss1` module's](tss1#-security-considerations-).
//!
//! # Features
//!
//! `alloc`, and `std`, which is on by default and implies it, turn on the features of those names
//! in `bouncycastle-core`. Of its own, `alloc` adds the `split` and `recombine` that return
//! `SecretVec`s; without it the crate needs no allocator.

#![no_std]
#![forbid(unsafe_code)]
#![forbid(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;

// Its docs link to the allocating forms, which a build without `alloc` does not have.
#[cfg_attr(not(feature = "alloc"), allow(rustdoc::broken_intra_doc_links))]
pub mod tss1;
