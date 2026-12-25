//! Paths followed in the text of a JSON document, without a tree of its values.
//!
//! JSON values are kept as canonical text (see [`JsonValue::to_canonical_string`]), and so is each
//! part of one. A path without wildcards and ranges therefore gives a slice of the document.

use std::cell::RefCell;
use std::rc::Rc;

use super::{ArrayIndex, JsonPath, PathLeg, parse_json_path, write_json_escaped_str};
use crate::error::{Span, SqlError};

/// Paths that a thread keeps. A statement has few, and uses each of them for every row.
const MAX_CACHED: usize = 16;

/// Legs that are followed from many values. The tree has a limit for the work.
const MAX_LEGS_OF_MANY: usize = 100;

thread_local! {
    static PATHS: RefCell<Vec<(Box<str>, Rc<JsonPath>)>> = const { RefCell::new(Vec::new()) };
}

/// [`parse_json_path`], once for the rows of a statement.
pub fn cached_json_path(raw: &str, span: Option<Span>) -> Result<Rc<JsonPath>, SqlError> {
    let known = PATHS.with_borrow(|paths| {
        let found = paths.iter().find(|(text, _)| **text == *raw);
        found.map(|(_, path)| Rc::clone(path))
    });
    if let Some(path) = known {
        return Ok(path);
    }
    let path = Rc::new(parse_json_path(raw, span)?);
    PATHS.with_borrow_mut(|paths| {
        if paths.len() >= MAX_CACHED {
            paths.remove(0);
        }
        paths.push((raw.into(), Rc::clone(&path)));
    });
    Ok(path)
}

/// The part of the canonical document `doc` that `path` leads to; `Some(None)` if there is none.
/// `None` if the path has wildcards or ranges, or `doc` is not what was expected.
pub fn text_at_path<'a>(doc: &'a str, path: &JsonPath) -> Option<Option<&'a str>> {
    if path.has_wildcard_or_range {
        return None;
    }
    let mut value = doc;
    for leg in &path.legs {
        match one_step(value, leg)? {
            Some(found) => value = found,
            None => return Some(None),
        }
    }
    Some(Some(value))
}

/// Appends all parts of the canonical document `doc` that `path` leads to, in their order. `None` if
/// the path has a `**` or is very long, or `doc` is not what was expected.
pub fn texts_at_path<'a>(doc: &'a str, path: &JsonPath, out: &mut Vec<&'a str>) -> Option<()> {
    let is_one = |leg: &PathLeg| matches!(leg, PathLeg::Member(_) | PathLeg::ArrayIndex(_));
    let mut value = doc;
    let mut legs = path.legs.as_slice();
    while let Some((leg, rest)) = legs.split_first().filter(|(leg, _)| is_one(leg)) {
        match one_step(value, leg)? {
            Some(found) => value = found,
            None => return Some(()),
        }
        legs = rest;
    }
    if legs.len() > MAX_LEGS_OF_MANY {
        return None;
    }
    let mut values = vec![value];
    for leg in legs {
        let mut next = Vec::new();
        for value in values {
            many_steps(value, leg, &mut next)?;
        }
        values = next;
    }
    out.append(&mut values);
    Some(())
}

/// Follows a leg that leads to at most one value.
fn one_step<'a>(value: &'a str, leg: &PathLeg) -> Option<Option<&'a str>> {
    match leg {
        PathLeg::Member(name) if value.starts_with('{') => member(value, name.as_str()),
        PathLeg::Member(_) => Some(None),
        PathLeg::ArrayIndex(ArrayIndex::FromStart(wanted)) if value.starts_with('[') => {
            let mut position = 0;
            each(value, |_, _| {
                position += 1;
                position > *wanted
            })
        }
        PathLeg::ArrayIndex(index) if value.starts_with('[') => {
            let mut items = Vec::new();
            children(value, &mut items)?;
            Some(index.resolve_in_bounds(items.len()).map(|at| items[at]))
        }
        // Any other value counts as an array of one element.
        PathLeg::ArrayIndex(index) => {
            Some((index.resolve_in_bounds(1) == Some(0)).then_some(value))
        }
        _ => None,
    }
}

fn many_steps<'a>(value: &'a str, leg: &PathLeg, out: &mut Vec<&'a str>) -> Option<()> {
    match leg {
        PathLeg::Member(_) | PathLeg::ArrayIndex(_) => out.extend(one_step(value, leg)?),
        PathLeg::MemberWildcard if value.starts_with('{') => children(value, out)?,
        PathLeg::ArrayWildcard if value.starts_with('[') => children(value, out)?,
        PathLeg::MemberWildcard | PathLeg::ArrayWildcard => {}
        PathLeg::ArrayRange(from, to) => {
            let mut items = Vec::new();
            if value.starts_with('[') {
                children(value, &mut items)?;
            } else {
                items.push(value);
            }
            if let (Some(from), Some(to)) = (from.resolve(items.len()), to.resolve(items.len())) {
                let end = items.len().min(to.saturating_add(1));
                out.extend(items.get(from..end).unwrap_or_default());
            }
        }
        PathLeg::DoubleAsterisk => return None,
    }
    Some(())
}

/// Appends the elements of an array, or the values of an object.
fn children<'a>(container: &'a str, out: &mut Vec<&'a str>) -> Option<()> {
    each(container, |_, value| {
        out.push(value);
        false
    })?;
    Some(())
}

fn member<'a>(object: &'a str, name: &str) -> Option<Option<&'a str>> {
    let mut quoted = String::new();
    let plain = !name.bytes().any(|b| b < 0x20 || b == b'"' || b == b'\\');
    if !plain {
        write_json_escaped_str(&mut quoted, name);
    }
    each(object, |key, _| {
        if plain {
            key[1..key.len() - 1] == *name
        } else {
            key == quoted
        }
    })
}

/// The first element of an array, or value of an object, for which `wanted` holds. `wanted` gets the
/// key of the value with its quotes, or nothing for an element, and the value. `None` if the text is
/// malformed.
fn each<'a>(
    container: &'a str,
    mut wanted: impl FnMut(&str, &'a str) -> bool,
) -> Option<Option<&'a str>> {
    let bytes = container.as_bytes();
    let is_object = bytes.first() == Some(&b'{');
    let mut pos = 1;
    if matches!(bytes.get(pos)?, b'}' | b']') {
        return Some(None);
    }
    loop {
        let mut key = "";
        if is_object {
            let end = end_of_value(bytes, pos)?;
            key = container.get(pos..end)?;
            if key.len() < 2 || !key.starts_with('"') || bytes.get(end..end + 2)? != b": " {
                return None;
            }
            pos = end + 2;
        }
        let end = end_of_value(bytes, pos)?;
        let value = container.get(pos..end)?;
        if wanted(key, value) {
            return Some(Some(value));
        }
        match bytes.get(end)? {
            b',' if bytes.get(end + 1) == Some(&b' ') => pos = end + 2,
            b'}' | b']' => return Some(None),
            _ => return None,
        }
    }
}

/// Where the value that starts at `pos` ends.
fn end_of_value(bytes: &[u8], mut pos: usize) -> Option<usize> {
    let mut depth = 0usize;
    loop {
        match bytes.get(pos)? {
            b'"' => {
                pos += 1;
                loop {
                    match bytes.get(pos)? {
                        b'"' => break,
                        b'\\' => pos += 2,
                        _ => pos += 1,
                    }
                }
                pos += 1;
            }
            b'{' | b'[' => {
                depth += 1;
                pos += 1;
            }
            b'}' | b']' => {
                depth = depth.checked_sub(1)?;
                pos += 1;
            }
            _ => {
                while !matches!(
                    bytes.get(pos),
                    None | Some(b',' | b'}' | b']' | b'"' | b'{' | b'[')
                ) {
                    pos += 1;
                }
                if depth > 0 && bytes.get(pos) == Some(&b',') {
                    pos += 1;
                }
            }
        }
        if depth == 0 {
            return Some(pos);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::{json_extract, parse_json};

    #[test]
    fn gives_what_the_tree_gives() {
        let docs = [
            r#"{"a": {"b": 5, "a": [1, [2, 3], {"c": null}]}, "tags": ["x", "y"], "": 0}"#,
            r#"{"a\"b": "}", "b": "a, \"b\": 1]", "c\\": "\\", "\u0001": [], "ключ": {"é": "ü"}}"#,
            r#"[[], {}, [[]], [{}], "", -1.5e10, true, {"a": {}}]"#,
            r#""text""#,
            "17",
            "null",
            "[]",
            "{}",
            r#"{"a": [{"b": 1}, {"b": [10, 20, 30]}], "aa": 2, "b": 3}"#,
        ];
        let legs = [
            ".a",
            ".b",
            ".aa",
            ".\"\"",
            ".\"a\\\"b\"",
            ".\"c\\\\\"",
            ".\"\\u0001\"",
            ".ключ",
            ".é",
            ".tags",
            "[0]",
            "[1]",
            "[2]",
            "[7]",
            "[9]",
            "[last]",
            "[last-1]",
            "[last-9]",
        ];
        let mut paths = vec!["$".to_owned()];
        for _ in 0..3 {
            let longer = |p: &String| legs.map(|leg| format!("{p}{leg}"));
            paths = std::iter::once("$".to_owned())
                .chain(paths.iter().flat_map(longer))
                .collect();
        }
        for doc in docs {
            let tree = parse_json(doc, None).unwrap();
            let text = tree.to_canonical_string();
            for path in &paths {
                let path = parse_json_path(path, None).unwrap();
                let expected = json_extract(&tree, std::slice::from_ref(&path), None).unwrap();
                assert_eq!(
                    text_at_path(&text, &path).expect("followed in the text"),
                    expected.map(|v| v.to_canonical_string()).as_deref(),
                    "{text} {path:?}"
                );
            }
        }
        let wild = parse_json_path("$.*", None).unwrap();
        assert!(text_at_path("{}", &wild).is_none());
    }

    #[test]
    fn leaves_malformed_text_to_the_parser() {
        let path = parse_json_path("$.b", None).unwrap();
        for text in [
            "{",
            r#"{"a"#,
            r#"{"a": "#,
            r#"{"a":1}"#,
            r#"{"a": 1"#,
            r#"{"a": [1}"#,
        ] {
            assert!(text_at_path(text, &path).is_none(), "{text}");
        }
    }
}
