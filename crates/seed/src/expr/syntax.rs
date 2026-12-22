// TODO
#![allow(dead_code)]

use core::{error, fmt};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Error {
    pub span: Span,
    pub kind: ErrorKind,
}
impl error::Error for Error {}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "from {}: {}", self.span, self.kind)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Brace {
    Paren,
    Square,
    Curly,
}

impl fmt::Display for Brace {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use Brace::*;
        f.write_str(match *self {
            Paren => "paren",
            Square => "square bracket",
            Curly => "curly brace",
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ErrorKind {
    UnmatchedOpen(Brace),
    UnmatchedClose(Brace),
    UnsupportedCharEscape(char),
    UnrecognizedEscape(String),
    UnrecognizedUnicodeEscape(u32),
    LegacyWordSyntax(String),
    UnknownPosixEntry(String),
    InvalidRangeEntry(char, char),
    InvalidGeneratorLike(String),
    InvalidCountLike(String),
    Nom(nom::error::ErrorKind),
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use ErrorKind::*;
        match *self {
            UnmatchedOpen(brace) => write!(f, "unmatched open {brace}"),
            UnmatchedClose(brace) => write!(f, "unmatched close {brace}"),
            UnsupportedCharEscape(c) => write!(
                f,
                r#"unsupported escape {c:?} (supported: \n, \r, \t or ASCII punctuation)"#
            ),
            UnrecognizedEscape(ref s) => write!(f, "unrecognized escape sequence {s:?}"),
            UnrecognizedUnicodeEscape(n) => {
                write!(f, "not a recognized Unicode code point: {n:x?}")
            }
            LegacyWordSyntax(ref s) => {
                write!(f, "unsupported legacy word syntax {s:?} (use {{word}})")
            }
            UnknownPosixEntry(ref s) => write!(f, "not a known POSIX class: [:{s}:]"),
            InvalidRangeEntry(a, b) => {
                write!(f, "invalid range [{a:?}-{b:?}]: {b:?} comes before {a:?}",)
            }
            InvalidGeneratorLike(ref s) => write!(
                f,
                "generator-like form {{{s}}} must start with a lower-case ASCII character"
            ),
            InvalidCountLike(ref s) => write!(
                f,
                "invalid count-like form {{{s}}} (supported: {{[[a],]b}})"
            ),
            Nom(kind) => write!(f, "internal error: {kind:?}"),
        }
    }
}

pub enum Ast {
    Literal(Box<Literal>),
    ClassSpecial(Box<ClassSpecial>),
    ClassBracketed(Box<ClassBracketed>),
    List(Box<List>),
    Count(Box<Count>),
    Generator(Box<Generator>),
}

pub struct Literal {
    span: Span,
    kind: LiteralKind,
}

pub enum LiteralKind {
    Verbatim(char),
    Escaped(char),
    Hex(u8),
    UnicodeFixed(char),
    UnicodeBrace(char),
}

pub struct ClassSpecial {
    span: Span,
    kind: ClassSpecialKind,
}

pub enum ClassSpecialKind {
    Digit,
    Word,
}

pub struct ClassBracketed {
    span: Span,
    contents: Vec<ClassEntry>,
}

pub struct ClassEntry {
    span: Span,
    kind: ClassEntryKind,
}

pub enum ClassEntryKind {
    Posix(PosixKind),
    Special(ClassSpecialKind),
    Single(char),
    Range(char, char),
}

pub enum PosixKind {
    Lower,
    Upper,
    Alpha,
    Alnum,
    Digit,
    XDigit,
    Punct,
    Print,
}

pub struct List {
    pub span: Span,
    pub parens: bool,
    pub inner: Vec<Ast>,
}

pub struct Count {
    pub span: Span,
    pub inner: Ast,
    pub kind: CountKind,
}

pub enum CountKind {
    Single(u32),
    ToMax(u32),
    Range(u32, u32),
}

pub struct Generator {
    span: Span,
    gene: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Span {
    pub start: usize,
    pub len: usize,
}

impl fmt::Display for Span {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}–{}", self.start, self.start + self.len)
    }
}

impl Ast {
    pub fn canonical(&self) -> Self {
        todo!()
    }
}
