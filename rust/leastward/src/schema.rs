//! Tool schemas: normalisation, type sets, the argument summary and the
//! schema hash (sections 3.1 to 3.3).
//!
//! `normalize_schema` rewrites the schema shapes Pydantic produces into the
//! typed form the projection reads, in two steps per node:
//! 1. local references are inlined: `{"$ref": "#/$defs/Filter"}` (any `#/...`
//!    JSON pointer, or `#`) is replaced by its target, merged with sibling
//!    annotations. A pointer token indexes an array only when it is ASCII
//!    digits without a leading zero. A token holding a `%` not followed by
//!    two hex digits, or percent-encoded bytes that are not UTF-8, does not
//!    resolve. A `$ref` with other siblings, an external or dangling
//!    reference, a reference already being expanded on the current path,
//!    every reference past `MAX_REF_EXPANSION_COUNT` expansions per schema,
//!    and a reference whose target holds more JSON values than are left of
//!    `MAX_REF_EXPANSION_SIZE` per schema are left as they are.
//! 2. nullable unions are collapsed: an `anyOf` / `oneOf` that leaves exactly
//!    one typed branch once its `{"type": "null"}` branches are dropped, or a
//!    one-branch `allOf`, is merged with the parent's other keywords.
//!
//! Nodes at depth `MAX_DEPTH` (one level per step through `properties`,
//! `additionalProperties`, `items`, and per union branch) keep their other
//! members but lose their children and their union. Members keep their
//! order throughout: the expansion budget depends on it.
//!
//! A schema is normalized and hashed once per process (`get_normalized`,
//! the last `SCHEMA_CACHE_SIZE` schemas): within the expansion budget, a
//! schema of a few hundred kilobytes can still normalize to millions of
//! nodes.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};

use sha2::{Digest, Sha256};

use crate::canonical::{write_string, CanonicalJsonError};
use crate::json::{
    get_member, set_member, JsonString, Members, Number, NumberKind, Value, MAX_DEPTH,
};

/// Bytes of SHA-256 kept in the schema hash of `mcp:schema`.
pub const SCHEMA_HASH_LENGTH: usize = 16;
/// `$ref` expansions per normalized schema, against exponential blow-up.
pub const MAX_REF_EXPANSION_COUNT: usize = 1000;
/// JSON values inlined by `$ref` expansions per normalized schema: a target
/// is expanded only when its size (`value_count`) fits in what is left.
/// The normalized schema has at most this many values more than the schema.
pub const MAX_REF_EXPANSION_SIZE: usize = 100_000;

/// The type names of JSON Schema; other names in `type` make a node untyped.
pub const JSON_TYPE_LIST: [&str; 7] = [
    "null", "boolean", "object", "array", "number", "string", "integer",
];

const UNION_KEY_LIST: [&str; 3] = ["anyOf", "oneOf", "allOf"];
const TYPING_KEY_LIST: [&str; 2] = ["type", "format"];
const CHILD_KEY_LIST: [&str; 3] = ["properties", "additionalProperties", "items"];
// keywords that may sit beside a $ref without changing what it types
const ANNOTATION_KEY_LIST: [&str; 8] = [
    "title",
    "description",
    "default",
    "examples",
    "deprecated",
    "readOnly",
    "writeOnly",
    "$comment",
];

/// A set of JSON Schema type names, sorted.
pub type TypeSet = std::collections::BTreeSet<&'static str>;

/// The type names of a node's `type`, unique, in their order; empty
/// (untyped) when `type` is missing or holds anything but the seven names.
pub fn get_type_list(schema: &Value) -> Vec<&'static str> {
    match schema {
        Value::Object(members) => get_member_type_list(members),
        _ => Vec::new(),
    }
}

/// The type names of an object node, by its members (see `get_type_list`).
fn get_member_type_list(members: &Members) -> Vec<&'static str> {
    let item_list: Vec<&Value> = match get_member(members, "type") {
        None | Some(Value::Null) => return Vec::new(),
        Some(Value::Array(items)) => items.iter().collect(),
        Some(other) => vec![other],
    };
    let mut type_list = Vec::new();
    for item in item_list {
        let name = match item
            .as_str()
            .and_then(|text| JSON_TYPE_LIST.iter().find(|&&name| name == text))
        {
            Some(name) => *name,
            None => return Vec::new(),
        };
        if let Value::String(text) = item {
            if text.has_surrogate() {
                return Vec::new();
            }
        }
        if !type_list.contains(&name) {
            type_list.push(name);
        }
    }
    type_list
}

/// The type set of a node (see `get_type_list`).
pub fn get_type_set(schema: &Value) -> TypeSet {
    get_type_list(schema).into_iter().collect()
}

fn get_member_type_set(members: &Members) -> TypeSet {
    get_member_type_list(members).into_iter().collect()
}

/// A copy of a schema with local `$ref`s inlined and unions collapsed (see
/// the module documentation); a value that is not an object is returned
/// unchanged. A copy of the cached normalization (`get_normalized`).
pub fn normalize_schema(schema: &Value) -> Value {
    get_normalized(schema).value.clone()
}

/// A tool's schema normalized, with its schema hash (section 3.3).
#[derive(Debug)]
pub struct NormalizedSchema {
    pub value: Value,
    pub hash: Result<[u8; SCHEMA_HASH_LENGTH], CanonicalJsonError>,
}

/// Normalized schemas the process keeps; the cache is emptied when full.
pub const SCHEMA_CACHE_SIZE: usize = 256;

type SchemaCache = HashMap<[u8; 32], Arc<NormalizedSchema>>;

static SCHEMA_CACHE: LazyLock<Mutex<SchemaCache>> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// The normalized schema and schema hash of a tool's schema, computed once
/// per schema and kept in a process-wide cache keyed by the schema as given
/// (member order, number texts and lone surrogates included). Listings,
/// calls and refusals read the same schemas again and again, and a schema
/// at the expansion budget costs seconds to normalize and hash.
pub fn get_normalized(schema: &Value) -> Arc<NormalizedSchema> {
    let key = fingerprint(schema);
    if let Some(found) = lock_cache().get(&key) {
        return Arc::clone(found);
    }

    let value = normalize_uncached(schema);
    let hash = hash_summary(&value);
    let normalized = Arc::new(NormalizedSchema { value, hash });
    let mut cache = lock_cache();
    if cache.len() >= SCHEMA_CACHE_SIZE {
        cache.clear();
    }
    cache.insert(key, Arc::clone(&normalized));
    normalized
}

fn lock_cache() -> std::sync::MutexGuard<'static, SchemaCache> {
    SCHEMA_CACHE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// SHA-256 of an unambiguous encoding of a value: every node by a tag, then
/// its length and content, in document order, without recursion.
fn fingerprint(value: &Value) -> [u8; 32] {
    enum Item<'a> {
        Node(&'a Value),
        Key(&'a JsonString),
    }

    fn write(hasher: &mut Sha256, tag: u8, length: usize, content: &[u8]) {
        hasher.update([tag]);
        hasher.update((length as u64).to_le_bytes());
        hasher.update(content);
    }

    fn write_string(hasher: &mut Sha256, tag: u8, text: &JsonString) {
        // a lone surrogate is kept as U+FFFD in the text: tag it apart
        let tag = if text.has_surrogate() {
            tag.to_ascii_uppercase()
        } else {
            tag
        };
        write(hasher, tag, text.as_str().len(), text.as_str().as_bytes());
    }

    let mut hasher = Sha256::new();
    let mut pending = vec![Item::Node(value)];
    while let Some(item) = pending.pop() {
        match item {
            Item::Key(key) => write_string(&mut hasher, b'k', key),
            Item::Node(Value::Null) => write(&mut hasher, b'z', 0, b""),
            Item::Node(Value::Bool(flag)) => write(&mut hasher, b'b', 1, &[u8::from(*flag)]),
            Item::Node(Value::Number(number)) => {
                let tag = match number.kind() {
                    NumberKind::Json => b'n',
                    NumberKind::Decimal => b'd',
                    NumberKind::NonFinite => b'i',
                };
                write(
                    &mut hasher,
                    tag,
                    number.text().len(),
                    number.text().as_bytes(),
                );
            }
            Item::Node(Value::String(text)) => write_string(&mut hasher, b's', text),
            Item::Node(Value::Array(items)) => {
                write(&mut hasher, b'a', items.len(), b"");
                pending.extend(items.iter().rev().map(Item::Node));
            }
            Item::Node(Value::Object(members)) => {
                write(&mut hasher, b'o', members.len(), b"");
                for (key, child) in members.iter().rev() {
                    pending.push(Item::Node(child));
                    pending.push(Item::Key(key));
                }
            }
        }
    }
    hasher.finalize().into()
}

fn normalize_uncached(schema: &Value) -> Value {
    match schema {
        Value::Object(members) => {
            let mut resolver = RefResolver {
                root: schema,
                remaining: MAX_REF_EXPANSION_COUNT,
                remaining_size: MAX_REF_EXPANSION_SIZE,
                size_by_reference: HashMap::new(),
            };
            Value::Object(normalize(members.clone(), &mut resolver, &[], 0))
        }
        other => other.clone(),
    }
}

struct RefResolver<'a> {
    root: &'a Value,
    remaining: usize,
    remaining_size: usize,
    // a target is counted once, however many nodes reference it
    size_by_reference: HashMap<String, usize>,
}

impl<'a> RefResolver<'a> {
    /// The target of a local reference, None if it does not resolve.
    fn resolve(&self, reference: &str) -> Option<&'a Value> {
        if reference == "#" {
            return Some(self.root);
        }
        let pointer = reference.strip_prefix("#/")?;
        let mut node = self.root;
        for token in pointer.split('/') {
            let token = percent_decode(token)?.replace("~1", "/").replace("~0", "~");
            node = match node {
                Value::Object(members) => get_member(members, &token)?,
                Value::Array(items) => {
                    let is_index = token == "0"
                        || (!token.starts_with('0')
                            && !token.is_empty()
                            && token.bytes().all(|byte| byte.is_ascii_digit()));
                    if !is_index {
                        return None;
                    }
                    items.get(token.parse::<usize>().ok()?)?
                }
                _ => return None,
            };
        }
        Some(node)
    }
}

/// Percent-decodes a URI fragment token: None when a `%` is not followed by
/// two hex digits or the bytes are not UTF-8.
fn percent_decode(token: &str) -> Option<String> {
    let bytes = token.as_bytes();
    let mut output = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let hex = std::str::from_utf8(bytes.get(index + 1..index + 3)?).ok()?;
            if !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return None;
            }
            output.push(u8::from_str_radix(hex, 16).ok()?);
            index += 3;
        } else {
            output.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(output).ok()
}

fn has_key(members: &Members, key: &str) -> bool {
    members.iter().any(|(name, _)| name.as_str() == key)
}

/// Normalizes one node at `depth`; `refs` holds the references being
/// expanded on its path.
fn normalize(
    members: Members,
    resolver: &mut RefResolver,
    refs: &[String],
    depth: usize,
) -> Members {
    if depth >= MAX_DEPTH {
        return truncate(members);
    }
    let (mut result, refs) = normalize_node(members, resolver, refs.to_vec(), depth);
    for (key, value) in result.iter_mut() {
        match (key.as_str(), value) {
            ("properties", Value::Object(properties)) => {
                for (_, sub_schema) in properties.iter_mut() {
                    if let Value::Object(sub_members) = sub_schema {
                        let taken = std::mem::take(sub_members);
                        *sub_members = normalize(taken, resolver, &refs, depth + 1);
                    }
                }
            }
            ("additionalProperties" | "items", Value::Object(sub_members)) => {
                let taken = std::mem::take(sub_members);
                *sub_members = normalize(taken, resolver, &refs, depth + 1);
            }
            _ => {}
        }
    }
    result
}

/// A node at `MAX_DEPTH` as it is, without its children and its union.
fn truncate(members: Members) -> Members {
    members
        .into_iter()
        .filter(|(key, _)| {
            !CHILD_KEY_LIST.contains(&key.as_str()) && !UNION_KEY_LIST.contains(&key.as_str())
        })
        .collect()
}

/// Inlines the local `$ref` of a node, and of its targets in turn.
fn inline_ref(
    mut members: Members,
    resolver: &mut RefResolver,
    mut refs: Vec<String>,
) -> (Members, Vec<String>) {
    loop {
        let reference = match get_member(&members, "$ref") {
            Some(Value::String(text)) if !text.has_surrogate() => text.as_str().to_owned(),
            _ => return (members, refs),
        };
        if refs.contains(&reference) || resolver.remaining == 0 {
            return (members, refs);
        }
        let siblings: Members = members
            .iter()
            .filter(|(key, _)| key.as_str() != "$ref")
            .cloned()
            .collect();
        if siblings
            .iter()
            .any(|(key, _)| !ANNOTATION_KEY_LIST.contains(&key.as_str()))
        {
            return (members, refs);
        }
        let target = match resolver.resolve(&reference) {
            Some(target @ Value::Object(_)) => target,
            _ => return (members, refs),
        };
        let size = *resolver
            .size_by_reference
            .entry(reference.clone())
            .or_insert_with(|| value_count(target));
        if size > resolver.remaining_size {
            return (members, refs);
        }
        let Value::Object(target) = target.clone() else {
            unreachable!("matched as an object");
        };
        resolver.remaining -= 1;
        resolver.remaining_size -= size;
        // {**target, **siblings}
        let mut merged = target;
        for (key, value) in siblings {
            set_member(&mut merged, key.as_str(), value);
        }
        members = merged;
        refs.push(reference);
    }
}

/// The number of JSON values in a value, itself included: every object,
/// array, string, number, boolean and null at any depth (member names are
/// not values).
pub fn value_count(value: &Value) -> usize {
    let mut count = 0;
    let mut pending = vec![value];
    while let Some(node) = pending.pop() {
        count += 1;
        match node {
            Value::Array(items) => pending.extend(items),
            Value::Object(members) => pending.extend(members.iter().map(|(_, child)| child)),
            _ => {}
        }
    }
    count
}

/// Inlines the references of one node and collapses its union, not its
/// children; returns the node and the references expanded on its path.
fn normalize_node(
    members: Members,
    resolver: &mut RefResolver,
    refs: Vec<String>,
    depth: usize,
) -> (Members, Vec<String>) {
    let (members, refs) = inline_ref(members, resolver, refs);
    collapse_union(members, resolver, refs, depth)
}

/// Merges a nullable union into its node; unchanged when it does not
/// collapse. A merged node takes the references of its typed branch.
fn collapse_union(
    members: Members,
    resolver: &mut RefResolver,
    refs: Vec<String>,
    depth: usize,
) -> (Members, Vec<String>) {
    let union_key_list: Vec<&str> = UNION_KEY_LIST
        .iter()
        .copied()
        .filter(|key| has_key(&members, key))
        .collect();
    if union_key_list.len() != 1 || TYPING_KEY_LIST.iter().any(|key| has_key(&members, key)) {
        return (members, refs);
    }
    let union_key = union_key_list[0];
    let branch_list: Vec<Members> = match get_member(&members, union_key) {
        Some(Value::Array(items)) => match items
            .iter()
            .map(|item| item.as_object().cloned())
            .collect::<Option<Vec<_>>>()
        {
            Some(branch_list) => branch_list,
            None => return (members, refs),
        },
        _ => return (members, refs),
    };

    // a branch is one level deeper than its node
    let branch_pair_list: Vec<(Members, Vec<String>)> = if depth + 1 >= MAX_DEPTH {
        branch_list
            .into_iter()
            .map(|branch| (truncate(branch), refs.clone()))
            .collect()
    } else {
        branch_list
            .into_iter()
            .map(|branch| normalize_node(branch, resolver, refs.clone(), depth + 1))
            .collect()
    };
    let branch_count = branch_pair_list.len();
    let typed_pair_list: Vec<(Members, Vec<String>)> = if union_key == "allOf" {
        branch_pair_list
    } else {
        branch_pair_list
            .into_iter()
            .filter(|(branch, _)| get_member_type_list(branch) != ["null"])
            .collect()
    };
    if typed_pair_list.len() != 1 {
        return (members, refs);
    }
    let typed_count = typed_pair_list.len();
    let (branch, branch_refs) = typed_pair_list.into_iter().next().expect("one branch");
    let type_set = get_member_type_set(&branch);
    // an untyped branch (unresolved $ref, {}) would become "null only"
    if type_set.is_empty() {
        return (members, refs);
    }

    let mut merged: Members = members
        .into_iter()
        .filter(|(key, _)| key.as_str() != union_key)
        .collect();
    for (key, value) in branch {
        set_member(&mut merged, key.as_str(), value);
    }
    if typed_count < branch_count {
        let mut type_set = type_set;
        type_set.insert("null");
        set_member(
            &mut merged,
            "type",
            Value::Array(type_set.into_iter().map(Value::string).collect()),
        );
    }
    (merged, branch_refs)
}

/// The argument summary of a tool's schema (section 3.2): one
/// `{"path", "type"[, "format"]}` per argument path of the normalized
/// schema, depth first in schema order.
pub fn get_argument_summary(schema: &Value) -> Vec<Value> {
    summarize(&normalize_schema(schema))
}

/// The summary of a normalized schema.
pub fn summarize(normalized: &Value) -> Vec<Value> {
    let mut summary = Vec::new();
    if let Value::Object(members) = normalized {
        collect_summary(members, &[], &mut summary);
    }
    summary
}

fn collect_summary(members: &Members, path: &[Value], summary: &mut Vec<Value>) {
    let mut child_list: Vec<(Value, Option<&Value>)> = Vec::new();
    if let Some(Value::Object(properties)) = get_member(members, "properties") {
        child_list.extend(
            properties
                .iter()
                .map(|(key, value)| (Value::String(key.clone()), Some(value))),
        );
    }
    // null: any key not in `properties`; 0: any index
    child_list.push((Value::Null, get_member(members, "additionalProperties")));
    child_list.push((
        Value::Number(Number::from_i64(0)),
        get_member(members, "items"),
    ));

    for (step, child) in child_list {
        let child_members = match child {
            Some(Value::Object(child_members)) => child_members,
            _ => continue,
        };
        let mut child_path = path.to_vec();
        child_path.push(step);
        let type_list: Vec<Value> = get_member_type_set(child_members)
            .into_iter()
            .map(Value::string)
            .collect();
        let mut entry: Members = vec![
            (JsonString::new("path"), Value::Array(child_path.clone())),
            (JsonString::new("type"), Value::Array(type_list)),
        ];
        if let Some(format @ Value::String(_)) = get_member(child_members, "format") {
            entry.push((JsonString::new("format"), format.clone()));
        }
        summary.push(Value::Object(entry));
        collect_summary(child_members, &child_path, summary);
    }
}

/// The schema hash of a tool's schema, as in `mcp:schema` (section 3.3).
pub fn get_schema_hash(schema: &Value) -> Result<[u8; SCHEMA_HASH_LENGTH], CanonicalJsonError> {
    get_normalized(schema).hash.clone()
}

/// The schema hash of a normalized schema: summary entries sorted by the
/// canonical JSON of their path (by code points), the list as canonical
/// JSON in UTF-8, SHA-256, first 16 bytes.
///
/// Each entry is written to its canonical text as the summary is walked and
/// the sorted list is streamed to the digest, without building the summary
/// as values: a schema at the expansion budget has millions of entries.
pub fn hash_summary(normalized: &Value) -> Result<[u8; SCHEMA_HASH_LENGTH], CanonicalJsonError> {
    let mut keyed = Vec::new();
    if let Value::Object(members) = normalized {
        collect_canonical_entries(members, &mut Vec::new(), &mut keyed)?;
    }
    keyed.sort_by(|(left, _), (right, _)| left.cmp(right));

    let mut hasher = Sha256::new();
    hasher.update(b"[");
    for (index, (_, entry)) in keyed.iter().enumerate() {
        if index > 0 {
            hasher.update(b",");
        }
        hasher.update(entry.as_bytes());
    }
    hasher.update(b"]");
    let digest = hasher.finalize();
    let mut hash = [0; SCHEMA_HASH_LENGTH];
    hash.copy_from_slice(&digest[..SCHEMA_HASH_LENGTH]);
    Ok(hash)
}

/// The summary entries under a node as `(canonical path, canonical entry)`,
/// in the order of `collect_summary`; `path` holds the canonical text of
/// each step above the node. An entry's members are written in canonical
/// order: `format`, `path`, `type`.
fn collect_canonical_entries(
    members: &Members,
    path: &mut Vec<String>,
    keyed: &mut Vec<(String, String)>,
) -> Result<(), CanonicalJsonError> {
    // a step is None for a name holding a lone surrogate: an error only if
    // its child makes an entry, as a child that is no object is skipped
    let mut child_list: Vec<(Option<String>, Option<&Value>)> = Vec::new();
    if let Some(Value::Object(properties)) = get_member(members, "properties") {
        for (key, value) in properties {
            let step = (!key.has_surrogate()).then(|| {
                let mut step = String::new();
                write_string(key.as_str(), &mut step);
                step
            });
            child_list.push((step, Some(value)));
        }
    }
    child_list.push((
        Some("null".to_owned()),
        get_member(members, "additionalProperties"),
    ));
    child_list.push((Some("0".to_owned()), get_member(members, "items")));

    for (step, child) in child_list {
        let child_members = match child {
            Some(Value::Object(child_members)) => child_members,
            _ => continue,
        };
        path.push(step.ok_or(CanonicalJsonError::Surrogate)?);
        let key = format!("[{}]", path.join(","));
        let mut entry = String::from("{");
        if let Some(Value::String(format)) = get_member(child_members, "format") {
            if format.has_surrogate() {
                return Err(CanonicalJsonError::Surrogate);
            }
            entry.push_str("\"format\":");
            write_string(format.as_str(), &mut entry);
            entry.push(',');
        }
        entry.push_str("\"path\":");
        entry.push_str(&key);
        entry.push_str(",\"type\":[");
        let type_list: Vec<String> = get_member_type_set(child_members)
            .into_iter()
            .map(|name| format!("\"{name}\""))
            .collect();
        entry.push_str(&type_list.join(","));
        entry.push_str("]}");
        keyed.push((key, entry));

        collect_canonical_entries(child_members, path, keyed)?;
        path.pop();
    }
    Ok(())
}

/// A step of an argument path: an object key, or an array index.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum PathStep {
    Key(String),
    Index(u64),
}

/// The sub-schema at an argument path, None if the path leaves the schema:
/// keys follow `properties`, then `additionalProperties`; indexes `items`.
pub fn get_sub_schema<'a>(schema: &'a Value, path: &[PathStep]) -> Option<&'a Value> {
    let mut node = schema;
    for step in path {
        let next = match step {
            PathStep::Index(_) => node.get("items"),
            PathStep::Key(key) => match node
                .get("properties")
                .and_then(Value::as_object)
                .and_then(|properties| properties.iter().find(|(name, _)| name.as_str() == key))
            {
                Some((_, sub_schema)) => Some(sub_schema),
                None => node.get("additionalProperties"),
            },
        };
        node = match next {
            Some(sub_schema @ Value::Object(_)) => sub_schema,
            _ => return None,
        };
    }
    Some(node)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::{read_str, ReadOptions};

    fn read(text: &str) -> Value {
        read_str(text, &ReadOptions::lenient()).unwrap()
    }

    #[test]
    fn nullable_union_collapses() {
        let schema = read(r#"{"anyOf": [{"type": "integer"}, {"type": "null"}], "title": "x"}"#);
        let normalized = normalize_schema(&schema);
        assert!(crate::json::json_equal(
            &normalized,
            &read(r#"{"title": "x", "type": ["integer", "null"]}"#)
        ));
    }

    /// The schema hash as the summary values give it: the reference of the
    /// streamed `hash_summary`.
    fn hash_by_values(normalized: &Value) -> Result<Vec<u8>, CanonicalJsonError> {
        use crate::canonical::to_canonical_json;

        let mut keyed = Vec::new();
        for entry in summarize(normalized) {
            keyed.push((to_canonical_json(entry.get("path").unwrap())?, entry));
        }
        keyed.sort_by(|(left, _), (right, _)| left.cmp(right));
        let summary = Value::Array(keyed.into_iter().map(|(_, entry)| entry).collect());
        let digest = Sha256::digest(to_canonical_json(&summary)?.as_bytes());
        Ok(digest[..SCHEMA_HASH_LENGTH].to_vec())
    }

    #[test]
    fn streamed_hash_is_the_hash_of_the_summary() {
        for text in [
            r#"{}"#,
            r#"[1]"#,
            r#"{"type": "object", "properties": {"b": {"type": "string",
                "format": "date-time"}, "a\"\u00e9": {"type": ["integer", "null"]},
                "c": {"type": "array", "items": {"type": "object",
                "additionalProperties": {"type": "number"}}}}}"#,
            r#"{"properties": {"x": {"format": 5}, "y": {"type": "bogus"}}}"#,
            r#"{"properties": {"\ud835(": "object", "\udc00": 5, "y": {"type": "string"}}}"#,
            r#"{"properties": {"x": {"description": "\ud800", "enum": ["\udfff"]}}}"#,
        ] {
            let normalized = normalize_uncached(&read(text));
            assert_eq!(
                hash_summary(&normalized).map(|hash| hash.to_vec()),
                hash_by_values(&normalized),
                "{text}"
            );
        }

        for text in [
            r#"{"properties": {"\ud800": {"type": "string"}}}"#,
            r#"{"properties": {"x": {"format": "\ud800"}}}"#,
        ] {
            let normalized = normalize_uncached(&read(text));
            assert_eq!(
                hash_summary(&normalized),
                Err(CanonicalJsonError::Surrogate)
            );
            assert_eq!(
                hash_by_values(&normalized),
                Err(CanonicalJsonError::Surrogate)
            );
        }
    }

    #[test]
    fn schemas_are_normalized_once() {
        let schema = read(r#"{"properties": {"cache_test": {"type": "string"}}}"#);
        let first = get_normalized(&schema);
        assert!(Arc::ptr_eq(&first, &get_normalized(&schema.clone())));
        assert_eq!(first.value, normalize_uncached(&schema));
        assert_eq!(get_schema_hash(&schema), hash_summary(&first.value));
    }

    #[test]
    fn fingerprints_tell_apart_what_normalization_reads() {
        let pair_list = [
            (r#"{"a": 1, "b": 2}"#, r#"{"b": 2, "a": 1}"#),
            (r#"[1]"#, r#"[1.0]"#),
            (r#"["ab"]"#, r#"["a", "b"]"#),
            (r#"[["a"], "b"]"#, r#"[["a", "b"]]"#),
            (r#"{"a": "b"}"#, r#"["a", "b"]"#),
            (r#"["\ud800"]"#, r#"["\ufffd"]"#),
            (r#"[true]"#, r#"[false]"#),
            (r#"[null]"#, r#"[]"#),
        ];
        for (left, right) in pair_list {
            assert_ne!(
                fingerprint(&read(left)),
                fingerprint(&read(right)),
                "{left} {right}"
            );
        }
        assert_ne!(
            fingerprint(&Value::Number(Number::from_json_text("1"))),
            fingerprint(&Value::Number(Number::from_decimal_text("1")))
        );
        assert_eq!(
            fingerprint(&read(r#"{"a": [1]}"#)),
            fingerprint(&read(r#"{"a":[1]}"#))
        );
    }

    #[test]
    fn percent_decoding() {
        assert_eq!(percent_decode("a%20b").as_deref(), Some("a b"));
        assert_eq!(percent_decode("a%2"), None);
        assert_eq!(percent_decode("%ff"), None);
    }
}
