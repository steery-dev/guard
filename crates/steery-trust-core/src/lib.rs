//! Pure cryptographic trust-chain and envelope kernel shared across server, CLI, Public Guard,
//! and WebAssembly (`PolyForm-Shield-1.0.0`).
//!
//! Zero I/O, zero network, zero clocks, and zero randomness during verification so server, CLI,
//! Public Guard, Page host, and Web execute the exact same `Chain::verify`, `Envelope::verify`,
//! and `TrustEnvelope` v2 code.

#[macro_export]
macro_rules! spelled {
    (
        #[stored_in($($column:literal),+)]
        $($enum:tt)*
    ) => {
        $crate::spelled! { $($enum)* }
    };
    (
        $(#[$meta:meta])*
        $vis:vis enum $name:ident {
            $($(#[$variant_meta:meta])* $variant:ident = $spelling:literal,)*
        }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, ::serde::Serialize, ::serde::Deserialize)]
        $vis enum $name {
            $($(#[$variant_meta])* #[serde(rename = $spelling)] $variant,)*
        }

        impl $name {
            /// Every variant, in the order they are declared.
            pub const ALL: [Self; [$($spelling),*].len()] = [$(Self::$variant),*];

            /// The stored word.
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $spelling,)*
                }
            }

            /// The stored word, back; `None` for one this build has no variant for.
            pub fn from_stored(stored: &str) -> Option<Self> {
                Some(match stored {
                    $($spelling => Self::$variant,)*
                    _ => return None,
                })
            }

            /// The stored word as a SQL literal, `'word'`: SQL text takes a word from its
            /// enum through this rather than writing it out (rule `stored_words`).
            pub const fn sql_word(self) -> &'static str {
                match self {
                    $(Self::$variant => concat!("'", $spelling, "'"),)*
                }
            }

            /// Every stored word, in declaration order.
            pub const fn all_words() -> &'static [&'static str] {
                &[$($spelling),*]
            }
        }
    };
}

pub mod canonical;
pub mod chain;
pub mod crypto;
#[cfg(feature = "envelope")]
pub mod envelope;
pub mod roles;
pub mod standing;
pub mod time;

pub use time::{Timestamp, parse_rfc3339};
