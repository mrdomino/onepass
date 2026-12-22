// Header {{{1

use core::str::{FromStr, from_utf8};

use nom::{
    AsChar, Finish, Input as InputT, Parser,
    branch::alt,
    bytes::complete::{is_not, tag, take_while_m_n, take_while1},
    character::complete::{anychar, char, none_of, one_of, u32},
    combinator::{
        all_consuming, cut, map, map_opt, map_res, not, opt, peek, success, value, verify,
    },
    error::ParseError,
    multi::{fold, many1},
    sequence::{delimited, preceded, separated_pair, terminated},
};
use nom_locate::LocatedSpan;

use super::{
    Context, Expr, Node,
    chars::Chars,
    generator::Generator,
    syntax::{self, Ast, Count, CountKind, Error, ErrorKind, List, Span},
};

enum StringFragment<'a> {
    Verbatim(&'a str),
    Escaped(char),
}

enum CharFragment {
    Single((char, char)),
    Multi(&'static [(char, char)]),
}

enum Brace {
    Paren,
    Curly,
    Square,
}

type Input<'a> = LocatedSpan<&'a str>;
type IResult<'a, T> = nom::IResult<Input<'a>, T, Error>;

impl<'a> ParseError<Input<'a>> for Error {
    fn from_error_kind(input: Input<'a>, kind: nom::error::ErrorKind) -> Self {
        Error {
            span: Span {
                start: input.location_offset(),
                len: 0,
            },
            kind: syntax::ErrorKind::Nom(kind),
        }
    }
    fn append(_: Input<'a>, _: nom::error::ErrorKind, other: Self) -> Self {
        other
    }
}

// Expr {{{1

impl Expr {
    /// Expressions can be parsed from UTF-8 strings.
    ///
    /// The following syntax is supported:
    ///
    /// # String literals
    /// Any literal string that does not otherwise consist of syntax characters stands for itself.
    /// A schema consisting of a literal string generates itself as the single password. Other
    /// characters may be escaped with `'\\'`; any ASCII punctuation character stands for itself as
    /// a literal value when preceded by a backslash.
    /// ```
    /// # use {onepass_seed::expr::Node, core::str::FromStr};
    /// assert_eq!(Node::Literal("test".into()), "test".parse().unwrap());
    /// assert_eq!(Node::Literal("(escape){}[]".into()), r#"\(escape\)\{\}\[\]"#.parse().unwrap());
    /// ```
    ///
    /// Arbitrary Unicode characters may also be insterted as `\uXXXX`, or hex sequences (so long
    /// as they encode valid ASCII or UTF-8 byte sequences) as `\xXX`.
    ///
    /// # Character classes
    /// The special character classes `\w` and `\d` stand for word (alphanumeric plus underscore)
    /// and digit characters respectively. They may show up anywhere in an expression and stand for
    /// a single character in their range.
    ///
    /// Square bracket character classes are also supported, including the following POSIX
    /// character classes:
    /// - `[:lower:]` - lowercase ASCII letters
    /// - `[:upper:]` - uppercase ASCII letters
    /// - `[:alpha:]` - upper or lowercase ASCII letters
    /// - `[:digit:]` - decimal digits
    /// - `[:xdigit:]` - lowercase hexadecimal digits
    /// - `[:punct:]` - ASCII punctuation, aka special characters
    /// - `[:print:]` - printable ASCII characters
    ///
    /// Single characters (`[a]`) and unicode character ranges (`[a-z]`) are also supported.
    ///
    /// Any of these ranges may be combined within square brackets; `[[:upper:][a-z]\d]`
    /// corresponds to uppercase ASCII, lowercase ASCII, and decimal digits.
    ///
    /// ```
    /// # use {onepass_seed::expr::Node, core::str::FromStr};
    /// assert_eq!("[a-z]".parse::<Node>().unwrap(), "[[:lower:]]".parse().unwrap());
    /// assert_eq!("[A-Za-z0-9_]".parse::<Node>().unwrap(), "\\w".parse().unwrap());
    /// ```
    ///
    /// In many regex languages, it is possible to write a negated character class by preceding a
    /// square bracket range with a caret, like: `[^a-z]` to mean “not lowercase ASCII letters.”
    /// Onepass expressions do not support this form of negation, but because the syntax is so
    /// common, a caret at the beginning of a square bracket class that contains other characters is
    /// rejected:
    ///
    /// ```
    /// # use {onepass_seed::expr::Node, core::str::FromStr};
    /// assert!("[^a-z]".parse::<Node>().is_err());
    /// assert!("[a-z^]".parse::<Node>().is_ok());
    /// ```
    ///
    /// # Lists
    /// A sequence of nodes is represented by its concatenation. A nested list may be created using
    /// parentheses (`()`). This is of limited utility since the language does not support choices,
    /// but does allow e.g. setting a count on a sequence, like:
    /// `([[:lower:]][[:digit:]][[:lower:]]){3}`.
    ///
    /// ```
    /// # use core::str::FromStr;
    /// # use crypto_bigint::{NonZero, U256};
    /// # use num_traits::pow;
    /// # use onepass_seed::expr::{Eval, Expr};
    /// assert_eq!(
    ///     NonZero::new(U256::from_u64((26u64*10*26).pow(3))).unwrap(),
    ///     Expr::new("([[:lower:]][[:digit:]][[:lower:]]){3}".parse().unwrap()).size()
    /// );
    /// ```
    ///
    /// # Counts
    /// As alluded to, expressions may be repeated for specified counts. The syntax is
    /// `expr{min,max}`. If `max` is omitted, i.e. `expr{min}`, then `max == min`. If `min` is
    /// omitted, i.e. `expr{,max}`, then `min == 0`.
    ///
    /// **NB.** In the current revision of the schema language, a count after a literal applies to
    /// the whole string, not just the last character; so `ab{2}` is equivalent to `(ab){2}`, not
    /// `a(b){2}`:
    /// ```
    /// # use {onepass_seed::expr::Node, core::str::FromStr};
    /// assert_eq!("(ab){2}".parse::<Node>().unwrap(), "ab{2}".parse().unwrap());
    /// ```
    ///
    /// # Generators
    /// Arbitrary library-suppliable generators may be called. The library includes two: `word` to
    /// produce a single word, and `words` to produce a sequence of words. Generators are
    /// surrounded by curly braces and must start with a lowercase ASCII letter, e.g. `{word}`.
    /// (This rule is what differentiates them from counts, which must start with an ASCII digit.)
    ///
    /// Generators may take arguments. The first non–lowercase-ASCII character in a generator
    /// expression is taken as an argument separator, so e.g. `{words:2:U}` calls generator `words`
    /// with arguments `"2"` and `"U"`.
    ///
    /// # Reserved syntax
    /// The `|` character may be used inside of generators as an argument separator, like
    /// `{word|U}`, but may not be used unescaped anywhere else in an expression. This syntax is
    /// reserved for possible future expansion.
    ///
    /// # Errors
    /// It is an error to write a character class with the higher character before the lower
    /// character, e.g. `[b-a]`.
    /// ```
    /// # use core::str::FromStr;
    /// # use onepass_seed::expr::Node;
    /// assert!("[b-a]".parse::<Node>().is_err());
    /// ```
    ///
    /// Partial remainders, e.g. in the case of unbalanced delimiters, yield an error. (These can,
    /// and should, simply be backslash-escaped.)
    /// ```
    /// # use core::str::FromStr;
    /// # use onepass_seed::expr::Node;
    /// assert!("abcd}".parse::<Node>().is_err());
    /// assert!("abcd\\}".parse::<Node>().is_ok());
    /// ```
    ///
    /// At present, hex sequences that do not encode valid UTF-8 encoded text are an error.
    ///
    /// The syntax `[:word:]` (and `[:Word:]`) used to be the way to generate a word from a
    /// dictionary in `onepass` v2. In the current syntax, these would both parse to degenerate
    /// character classes, e.g. `[:dorw]`. Since this is virtually never intended, those specific
    /// strings are presently a parse error.
    ///
    /// # Context
    /// This function returns an expression against the default context.
    /// [`Self::parse_with_context`] may be used to parse an expression against a custom context.
    pub fn parse(input: &str) -> Result<Self, Error> {
        Ok(Expr::new(input.parse()?))
    }

    /// [`parse`][Self::parse] an expression with the given [`Context`].
    pub fn parse_with_context(input: &str, context: &Context) -> Result<Self, Error> {
        Ok(Expr::with_context(input.parse()?, context))
    }
}

// Node {{{1
// Top {{{2

/// Parse a schema to [`Ast`].
pub fn parse(input: &str) -> Result<Ast, Error> {
    all_consuming(ast_inner)
        .parse(Input::new(input))
        .finish()
        .map(|(_, node)| node)
}

fn fail<'a, T>(span: Span, kind: ErrorKind) -> IResult<'a, T> {
    Err(nom::Err::Failure(Error { span, kind }))
}

fn spanned<'a, T>(
    mut p: impl Parser<Input<'a>, Output = T, Error = Error>,
) -> impl FnMut(Input<'a>) -> IResult<'a, (Span, T)> {
    move |i| {
        let (rest, t) = p.parse(i)?;
        Ok((rest, (between(i, rest), t)))
    }
}

fn between(a: Input<'_>, b: Input<'_>) -> Span {
    let start = a.location_offset();
    let len = b.location_offset() - start;
    Span { start, len }
}

fn ast_inner(input: Input<'_>) -> IResult<Ast> {
    let (rest, open) = opt(char('(')).parse(input)?;
    let parens = open.is_some();
    let (rest, inner) = many1(count).parse(rest)?;
    let (rest, _) = if parens {
        cut(char(')')).parse(rest)?
    } else {
        success('.').parse(rest)?
    };
    let span = between(input, rest);
    let ast = match (parens, inner.len()) {
        (_, 0) => unreachable!(),
        (false, 1) => inner.into_iter().next().unwrap(),
        _ => Ast::List(Box::new(List {
            span,
            parens,
            inner,
        })),
    };
    Ok((rest, ast))
}

fn count_kind(input: Input<'_>) -> IResult<CountKind> {
    let inner = move |i| {
        alt((
            map(u32, CountKind::Single),
            map(preceded(char(','), u32), CountKind::ToMax),
            // TODO verify range full
            map(separated_pair(u32, char(','), u32), |(a, b)| {
                CountKind::Range(a, b)
            }),
        ))
        .parse(i)
    };
    braced(
        Brace::Curly,
        preceded(
            peek(verify(anychar, |&c| c == ',' || c.is_ascii_digit())),
            cut(inner),
        ),
    )
    .parse(input)
}

fn count(input: Input<'_>) -> IResult<Ast> {
    let (rest, mut inner) = single(input)?;
    let (rest, kinds) = opt(many1(spanned(count_kind))).parse(rest)?;
    for (span, kind) in kinds.into_iter().flatten() {
        inner = Ast::Count(Box::new(Count { span, inner, kind }));
    }
    Ok((rest, inner))
}

fn single(input: Input<'_>) -> IResult<Ast> {
    /*
    alt((
        map(parse_chars, Node::Chars),
        map(parse_literal, Node::Literal),
        map(parse_generator, Node::Generator),
        parse_list,
    ))
    .parse(input)
    */
    todo!()
}

fn parse_list(input: &str) -> IResult<&str, Node> {
    braced(Brace::Paren, parse_node_inner).parse(input)
}

// Literals {{{2

fn parse_literal(input: &str) -> IResult<&str, Box<str>> {
    map(escaped_verbatim(parse_literal_verbatim), Into::into).parse(input)
}

fn parse_literal_verbatim(input: &str) -> IResult<&str, &str> {
    is_not("\\[](){}|\n\r\t").parse(input)
}

fn parse_escape(input: &str) -> IResult<&str, char> {
    let _ = peek((char('\\'), is_not("dw"))).parse(input)?;
    let special = alt((
        value('\n', char('n')),
        value('\r', char('r')),
        value('\t', char('t')),
        verify(anychar, char::is_ascii_punctuation),
    ));
    cut(alt((
        parse_hex_char,
        parse_unicode_char,
        preceded(char('\\'), special),
    )))
    .parse(input)
}

fn parse_unicode_char(input: &str) -> IResult<&str, char> {
    let hex_range = |a, b| take_while_m_n(a, b, |c: char| c.is_ascii_hexdigit());
    let inner = alt((hex_range(4, 4), braced(Brace::Curly, hex_range(1, 6))));
    preceded(
        tag("\\u"),
        cut(map_res(
            map_res(inner, |s| u32::from_str_radix(s, 16)),
            char::try_from,
        )),
    )
    .parse(input)
}

fn parse_hex_char(input: &str) -> IResult<&str, char> {
    let (mut remaining, b) = parse_hex_byte(input)?;
    let size = b.leading_ones() as usize;
    match size {
        0 => return Ok((remaining, b as char)),
        1 | 5.. => return cut(fail()).parse(input),
        2..=4 => (),
    }
    let mut bs = [b, 0, 0, 0];
    for slot in &mut bs[1..size] {
        (remaining, *slot) = cut(parse_hex_byte).parse(remaining)?;
    }
    let (_, c) = cut(map_opt(success(()), |()| {
        from_utf8(&bs[..size]).ok().and_then(|s| s.chars().next())
    }))
    .parse(input)?;
    Ok((remaining, c))
}

fn parse_hex_byte(input: &str) -> IResult<&str, u8> {
    preceded(
        tag("\\x"),
        cut(map_res(
            take_while_m_n(2, 2, |c: char| c.is_ascii_hexdigit()),
            |s| u8::from_str_radix(s, 16),
        )),
    )
    .parse(input)
}

// Chars {{{2

fn parse_chars(input: &str) -> IResult<&str, Chars> {
    let _ = parse_legacy_words_err(input)?;
    alt((
        parse_chars_brackets,
        map(parse_chars_special, |ps| {
            Chars::from_ranges(ps.iter().copied())
        }),
    ))
    .parse(input)
}

fn parse_legacy_words_err(input: &str) -> IResult<&str, ()> {
    cut(not(alt((tag("[:word:]"), tag("[:Word:]"))))).parse(input)
}

fn parse_chars_brackets(input: &str) -> IResult<&str, Chars> {
    let choice = alt((
        map(parse_chars_posix, CharFragment::Multi),
        map(parse_chars_special, CharFragment::Multi),
        map(parse_chars_range, CharFragment::Single), // must come last
    ));
    let reduce = |mut chars: Vec<(char, char)>, fragment| {
        match fragment {
            CharFragment::Single(p) => chars.push(p),
            CharFragment::Multi(ps) => chars.extend(ps),
        }
        chars
    };
    let inner = map(fold(1.., choice, Vec::new, reduce), Chars::from_ranges);
    let no_caret = preceded(char('['), cut(not(char('^'))));
    alt((
        map(tag("[^]"), |_| Chars::from_ranges([('^', '^')])),
        preceded(peek(no_caret), braced(Brace::Square, inner)),
    ))
    .parse(input)
}

static LOWER: &[(char, char)] = &[('a', 'z')];
static UPPER: &[(char, char)] = &[('A', 'Z')];
static ALPHA: &[(char, char)] = &[('A', 'Z'), ('a', 'z')];
static ALNUM: &[(char, char)] = &[('0', '9'), ('A', 'Z'), ('a', 'z')];
static DIGIT: &[(char, char)] = &[('0', '9')];
static XDIGIT: &[(char, char)] = &[('0', '9'), ('a', 'f')];
static PUNCT: &[(char, char)] = &[('!', '/'), (':', '@'), ('[', '`'), ('{', '~')];
static PRINT: &[(char, char)] = &[(' ', '~')];
static WORD: &[(char, char)] = &[('0', '9'), ('A', 'Z'), ('_', '_'), ('a', 'z')];

fn parse_chars_posix(input: &str) -> IResult<&str, &'static [(char, char)]> {
    let (remaining, class) = delimited(
        tag("[:"),
        take_while1(|c: char| c.is_ascii_alphabetic()),
        tag(":]"),
    )
    .parse(input)?;
    Ok((
        remaining,
        match class {
            "lower" => LOWER,
            "upper" => UPPER,
            "alpha" => ALPHA,
            "alnum" => ALNUM,
            "digit" => DIGIT,
            "xdigit" => XDIGIT,
            "punct" => PUNCT,
            "print" => PRINT,
            _ => return cut(fail()).parse(input),
        },
    ))
}

fn parse_chars_range(input: &str) -> IResult<&str, (char, char)> {
    let inner = (
        parse_chars_single,
        opt(preceded(char('-'), parse_chars_single)),
    );
    let inner = map(
        cut(verify(inner, |&(a, b)| b.is_none_or(|b| a <= b))),
        |(a, b)| (a, b.unwrap_or(a)),
    );
    preceded(peek(not(char(']'))), inner).parse(input)
}

fn parse_chars_single(input: &str) -> IResult<&str, char> {
    alt((none_of("\\]\n\r\t"), parse_escape)).parse(input)
}

fn parse_chars_special(input: &str) -> IResult<&str, &'static [(char, char)]> {
    let inner = alt((value(WORD, char('w')), value(DIGIT, char('d'))));
    preceded(char('\\'), inner).parse(input)
}

// Generators {{{2

fn parse_generator(input: &str) -> IResult<&str, Generator> {
    let _ = peek((char('{'), verify(anychar, |c| c.is_ascii_lowercase()))).parse(input)?;
    let inner = map(escaped_verbatim(parse_generator_verbatim), Generator::from);
    braced(Brace::Curly, inner).parse(input)
}

fn parse_generator_verbatim(input: &str) -> IResult<&str, &str> {
    is_not("\\}\n\r\t").parse(input)
}

// Utility {{{2

fn braced<I, O, E, F>(brace: Brace, inner: F) -> impl Parser<I, Output = O, Error = E>
where
    I: InputT,
    <I as InputT>::Item: AsChar,
    E: ParseError<I>,
    F: Parser<I, Output = O, Error = E>,
{
    let (open, close) = match brace {
        Brace::Paren => ('(', ')'),
        Brace::Curly => ('{', '}'),
        Brace::Square => ('[', ']'),
    };
    delimited(char(open), inner, cut(char(close)))
}

fn escaped_verbatim<'a, F>(
    verbatim: F,
) -> impl Parser<&'a str, Output = String, Error = NomError<&'a str>>
where
    F: Parser<&'a str, Output = &'a str, Error = NomError<&'a str>>,
{
    let alt = alt((
        map(verbatim, StringFragment::Verbatim),
        map(parse_escape, StringFragment::Escaped),
    ));
    let reduce = |mut string: String, fragment| {
        match fragment {
            StringFragment::Escaped(c) => string.push(c),
            StringFragment::Verbatim(s) => string.push_str(s),
        }
        string
    };
    fold(1.., alt, String::new, reduce)
}

// Tests {{{1

#[cfg(test)]
mod tests {
    use nom::error::ErrorKind;

    use crate::expr::CharRange;

    use super::*;

    #[track_caller]
    fn assert_parse(input: &str, want: Node) {
        assert_eq!(Ok(want), parse_node(input), "{input}");
    }

    macro_rules! assert_err {
        ($input:expr, $rest:expr, $kind:ident $(,)?) => {
            assert_eq!(
                Err(NomError::new($rest, ErrorKind::$kind)),
                parse_node($input)
            )
        };
    }

    #[test]
    fn test_literal() {
        assert_parse("cats", lit("cats"));
        assert_parse(
            r#"\\cats\tand\[dogs\]\{woof\}"#,
            lit("\\cats\tand[dogs]{woof}"),
        );
        assert_parse("\\!", lit("!"));
    }

    #[test]
    fn test_bad_escape() {
        assert_err!("\\a", "a", Verify);
        assert_err!("\\\n", "\n", Verify);
        assert_err!("\\é", "é", Verify);
    }

    #[test]
    fn test_chars() {
        assert_parse("[A-Za-z0123-9]", cs([('0', '9'), ('A', 'Z'), ('a', 'z')]));
        assert_err!("[z-a]", "z-a]", Verify);
        assert_err!("[]", "[]", Char);
    }

    #[test]
    fn test_chars_table() {
        let tests = [
            (vec![('A', 'Z')], "[A-MD-Z]"),
            (vec![('A', 'Z')], "[D-ZA-M]"),
            (vec![('a', 'j')], "[a-cb-ea-fb-j]"),
            (vec![('a', 'a'), ('c', 'c')], "[ac]"),
            (vec![('0', '9'), ('A', 'Z'), ('_', '_'), ('a', 'z')], "\\w"),
            (vec![('0', '9')], "[[:digit:]]"),
            (vec![('a', 'z')], "[[:lower:]]"),
            (
                vec![('!', '/'), (':', '@'), ('[', '`'), ('{', '~')],
                "[[:punct:]]",
            ),
            (vec![('!', '~')], "[[:punct:]\\w]"),
        ];
        for (ranges, inp) in tests {
            assert_parse(inp, cs(ranges));
        }
    }

    #[test]
    fn test_chars_after_literal() {
        let chars = "\\w".parse().unwrap();
        assert_parse("a\\w", list([lit("a"), chars]));
    }

    #[test]
    fn test_posix_errors() {
        assert_err!("[[:foo:]]", "[:foo:]]", Fail);
        assert_err!("[[:Digit:]]", "[:Digit:]]", Fail);
        assert_parse("[[:]", cs([(':', ':'), ('[', '[')]));
    }

    #[test]
    fn test_generators() {
        assert_parse("{word\\tup\\}}", gener("word\tup}"));
    }

    #[test]
    fn test_multi() {
        assert_parse(
            "{word}(-{word}){4}",
            list([gener("word"), count(list([lit("-"), gener("word")]), 4, 4)]),
        );
    }

    #[test]
    fn test_legacy_words_err() {
        assert_err!("[:word:]", "[:word:]", Not);
    }

    #[test]
    fn test_literal_digits() {
        assert_parse(r#"\xe2\x80\x94"#, lit("—"));
        assert_parse("\\u2014", lit("—"));
        assert_parse("\\u{002014}", lit("—"));
        assert_parse("\\x0a", lit("\n"));
        assert_err!("\\x80", "\\x80", Fail);
        assert_err!("\\xd0a", "a", Tag);
        assert_err!("\\xd0\\x00", "\\xd0\\x00", MapOpt);
        assert_err!("\\ud800", "d800", MapRes);
        assert_err!("\\u{}", "}", TakeWhileMN);
        assert_err!("\\u{za}", "za}", TakeWhileMN);
        assert_err!("\\xza", "za", TakeWhileMN);
    }

    #[test]
    fn test_remaining() {
        assert_err!("a\\", "\\", Eof);
    }

    #[test]
    fn test_reserved() {
        assert_err!("a|test", "|test", Eof);
    }

    #[test]
    fn test_counts() {
        fn extract_count(s: &str) -> Result<(u32, u32), NomError<&'_ str>> {
            parse_node(s).map(|node| match node {
                Node::Count(_, min, max) => (min, max),
                _ => panic!(),
            })
        }
        assert_eq!(extract_count("a{2,5}"), Ok((2, 5)));
        assert_eq!(extract_count("a{,3}"), Ok((0, 3)));
        assert_eq!(
            extract_count(&format!("a{{{},{}}}", u32::MAX, u32::MAX)),
            Ok((u32::MAX, u32::MAX))
        );
        assert_parse("a{1}{2}", count(count(lit("a"), 1, 1), 2, 2));
        assert_err!("a{5,2}", ",2}", Char);
        assert_err!("a{3,}", ",}", Char);
    }

    #[test]
    fn test_misc() {
        assert_parse(
            "{words:4:-:U}\\d",
            list([gener("words:4:-:U"), cs([('0', '9')])]),
        );
        let node = list([
            cs([('a', 'z')]),
            cs([('A', 'Z')]),
            cs([('0', '9')]),
            lit("!"),
            count(cs([('0', '9'), ('A', 'Z'), ('_', '_'), ('a', 'z')]), 16, 16),
        ]);
        assert_parse("[[:lower:]][[:upper:]][[:digit:]]!\\w{16}", node);
    }

    #[test]
    fn test_banned_whitespace() {
        assert_err!("\n", "\n", Char);
        assert_err!("\r", "\r", Char);
        assert_err!("\t", "\t", Char);
        assert_parse("\\n", lit("\n"));
        assert_parse("\\r", lit("\r"));
        assert_parse("\\t", lit("\t"));
        assert_parse(" ", lit(" "));
    }

    #[test]
    fn test_caret() {
        assert_parse("[^]", cs([('^', '^')]));
        assert_err!("[^a-z]", "^a-z]", Not);
        assert_parse("[\\^a-z]", cs([('^', '^'), ('a', 'z')]));
        assert_parse("[a-z^]", cs([('^', '^'), ('a', 'z')]));
    }

    fn lit<S: AsRef<str>>(s: S) -> Node {
        Node::Literal(s.as_ref().into())
    }
    fn cs<T: Into<CharRange>, C: IntoIterator<Item = T>>(c: C) -> Node {
        Node::Chars(unsafe { Chars::from_ranges_unchecked(c) })
    }
    fn list<N: IntoIterator<Item = Node>>(n: N) -> Node {
        Node::List(n.into_iter().collect())
    }
    fn count(n: Node, a: u32, b: u32) -> Node {
        Node::Count(Box::new(n), a, b)
    }
    fn gener<S: AsRef<str>>(g: S) -> Node {
        Node::Generator(Generator::new(g.as_ref()))
    }
}

// Coda {{{1
// vim:fdm=marker
