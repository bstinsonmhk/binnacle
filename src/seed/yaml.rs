//! A small, strict view of YAML: text, lists and mappings with their lines.
//!
//! The only place that knows the YAML library. Another one would have to fill the same
//! [`Node`].
//!
//! Anchors, aliases, tags and several documents are refused. A seed file needs none
//! of them, a person reviewing a change would have to resolve them by hand, and an
//! export could not keep them. Aliases can also make a small file enormous.

use std::collections::HashSet;

use granit_parser::{Event, Options, Parser};

use super::{Errors, shown};

/// How deeply lists and mappings may be nested, for each of the two styles of YAML.
/// The format needs seven levels.
const MAX_NESTING: usize = 16;

/// Something in the file and where it begins.
#[derive(Debug)]
pub struct Node {
    pub line: usize,
    pub value: Value,
}

/// What a [`Node`] holds.
#[derive(Debug)]
pub enum Value {
    /// Text as written, whatever type other programs would see in it.
    Text(String),
    /// Nothing, or a word that means nothing.
    Empty,
    List(Vec<Node>),
    Map(Vec<(Key, Node)>),
}

/// A key of a mapping.
#[derive(Debug)]
pub struct Key {
    pub line: usize,
    pub text: String,
}

/// Reads a file. `None` if it is not YAML at all or has no content.
pub fn parse(text: &str, errors: &mut Errors) -> Option<Node> {
    let mut options = Options::default();
    options.block_nesting_limit = MAX_NESTING;
    options.flow_nesting_limit = MAX_NESTING;
    options.disallow_directives = true;
    options.strict_indentation = true;
    let mut reader = Reader {
        parser: Parser::new_from_str_with_options(text, options),
        errors,
    };
    let mut root = None;
    while let Some((line, event)) = reader.next()? {
        match event {
            Event::StreamStart { .. } | Event::DocumentStart { .. } | Event::DocumentEnd { .. } => {
            }
            Event::StreamEnd { .. } => break,
            event if root.is_none() => root = Some(reader.node(line, event)?),
            _ => {
                let message = "a second document begins here; a seed file is a single one";
                reader.errors.add(line, message);
                return None;
            }
        }
    }
    if root.is_none() {
        errors.add(1, "the file is empty; it needs at least \"version: 1\"");
    }
    root
}

struct Reader<'a, 'e> {
    parser: Parser<'a, granit_parser::StrInput<'a>>,
    errors: &'e mut Errors,
}

impl<'a> Reader<'a, '_> {
    /// The next event. The outer `None` means that the rest cannot be read, and that
    /// this has been reported.
    #[allow(clippy::option_option)] // The end and an error are different things.
    fn next(&mut self) -> Option<Option<(usize, Event<'a>)>> {
        match self.parser.next() {
            None => Some(None),
            Some(Ok((event, span))) => Some(Some((span.start.line().max(1), event))),
            Some(Err(error)) => {
                let message = format!("this is not valid YAML: {}", error.info());
                self.errors.add(error.marker().line().max(1), message);
                None
            }
        }
    }

    fn node(&mut self, line: usize, event: Event<'a>) -> Option<Node> {
        if event.anchor_id().is_some_and(|id| id != 0) && !event.is_alias() {
            self.errors.add(line, "anchors (&name) are not supported");
        }
        if event.tag().is_some() {
            self.errors.add(line, "tags (!name) are not supported");
        }
        let value = match event {
            Event::Scalar { value, style, .. } => {
                if style.is_plain() && is_nothing(&value) {
                    Value::Empty
                } else {
                    Value::Text(value.into_owned())
                }
            }
            Event::SequenceStart { .. } => {
                let mut items = Vec::new();
                loop {
                    match self.next()?? {
                        (_, Event::SequenceEnd { .. }) => break Value::List(items),
                        (line, event) => items.push(self.node(line, event)?),
                    }
                }
            }
            Event::MappingStart { .. } => self.mapping()?,
            Event::Alias { .. } => {
                self.errors.add(line, "aliases (*name) are not supported");
                Value::Empty
            }
            _ => {
                self.errors
                    .add(line, "this is not text, a list or a mapping");
                return None;
            }
        };
        Some(Node { line, value })
    }

    fn mapping(&mut self) -> Option<Value> {
        let mut entries = Vec::new();
        let mut seen = HashSet::new();
        loop {
            let (line, event) = self.next()??;
            if matches!(event, Event::MappingEnd { .. }) {
                return Some(Value::Map(entries));
            }
            let key = self.node(line, event)?;
            let (line, event) = self.next()??;
            let value = self.node(line, event)?;
            let Value::Text(text) = key.value else {
                self.errors.add(key.line, "a key has to be a single word");
                continue;
            };
            if !seen.insert(text.clone()) {
                let message = format!("{} is given twice", shown(&text));
                self.errors.add(key.line, message);
                continue;
            }
            let line = key.line;
            entries.push((Key { line, text }, value));
        }
    }
}

/// What YAML programs read as "no value" if it has no quotes.
fn is_nothing(text: &str) -> bool {
    matches!(text, "" | "~" | "null" | "Null" | "NULL")
}
