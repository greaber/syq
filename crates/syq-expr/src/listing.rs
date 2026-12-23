use super::{Type, Value};
use anyhow::Result;
use std::collections::HashMap;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Requirements {
    pub needs_xattrs: bool,
    pub needs_s3_head: bool,
    pub needs_s3_tags: bool,
}

#[derive(Clone, Debug)]
pub(super) enum Attribute {
    Etag,
    StorageClass,
    Meta(String),
    Tag(String, bool),
    Xattr(Vec<u8>, bool),
}

impl Attribute {
    fn presence(&self) -> bool {
        matches!(self, Self::Tag(_, true) | Self::Xattr(_, true))
    }

    pub(super) fn ty(&self) -> Type {
        if self.presence() {
            Type::Bool
        } else {
            Type::String
        }
    }

    pub(super) fn absent(&self) -> Value<&'static [u8]> {
        if self.presence() {
            Value::Bool(false)
        } else {
            Value::Null
        }
    }
}

#[derive(Debug)]
pub enum Need {
    Head,
    Tags,
    /// Both, whatever either of them returns. What HEAD returns is read first.
    HeadAndTags,
    /// Both, with the tags read first.
    TagsAndHead,
    /// The value of a filesystem extended attribute.
    Xattr(Vec<u8>),
    /// Only whether a filesystem extended attribute exists.
    HasXattr(Vec<u8>),
}

/// The values of two operands that are both read in any case, `a` first.
/// Where each needs a different S3 request, the error asks for both.
pub(super) fn both<T>(a: Result<T>, b: Result<T>) -> Result<(T, T)> {
    use Need::{Head, HeadAndTags, Tags, TagsAndHead};
    match (a, b) {
        (Ok(a), Ok(b)) => Ok((a, b)),
        (Err(a), Err(b)) => Err(match (a.downcast_ref(), b.downcast_ref()) {
            (Some(Head), Some(Tags | HeadAndTags | TagsAndHead)) => HeadAndTags.into(),
            (Some(Tags), Some(Head | HeadAndTags | TagsAndHead)) => TagsAndHead.into(),
            _ => a,
        }),
        (Err(error), _) | (_, Err(error)) => Err(error),
    }
}

/// The extended attributes of one filesystem entry read so far.
#[derive(Default)]
pub struct Xattrs {
    pub values: HashMap<Vec<u8>, Option<Vec<u8>>>,
    /// Whether attributes exist, for names whose values were not read.
    pub present: HashMap<Vec<u8>, bool>,
}

impl std::fmt::Display for Need {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "expression needs metadata: {self:?}")
    }
}
impl std::error::Error for Need {}

#[derive(Clone, Copy)]
pub enum ListingFields<'a> {
    Absent,
    Local(&'a Xattrs),
    S3 {
        etag: Option<&'a str>,
        storage_class: Option<&'a str>,
        metadata: Option<&'a HashMap<String, String>>,
        tags: Option<&'a HashMap<String, String>>,
    },
}

impl<'a> ListingFields<'a> {
    pub(super) fn value(self, attr: &Attribute) -> Result<Value<&'a [u8]>> {
        let value = match (self, attr) {
            (Self::Local(xattrs), Attribute::Xattr(key, presence)) => {
                match (xattrs.values.get(key), xattrs.present.get(key)) {
                    (Some(value), _) => value.as_deref(),
                    (None, Some(&present)) if *presence => return Ok(Value::Bool(present)),
                    (None, _) if *presence => return Err(Need::HasXattr(key.clone()).into()),
                    (None, _) => return Err(Need::Xattr(key.clone()).into()),
                }
            }
            (Self::S3 { etag, .. }, Attribute::Etag) => etag.map(str::as_bytes),
            (Self::S3 { storage_class, .. }, Attribute::StorageClass) => {
                storage_class.map(str::as_bytes)
            }
            (Self::S3 { metadata, .. }, Attribute::Meta(key)) => {
                metadata.ok_or(Need::Head)?.get(key).map(String::as_bytes)
            }
            (Self::S3 { tags, .. }, Attribute::Tag(key, _)) => {
                tags.ok_or(Need::Tags)?.get(key).map(String::as_bytes)
            }
            _ => None,
        };
        Ok(if attr.presence() {
            Value::Bool(value.is_some())
        } else {
            value.map_or(Value::Null, Value::String)
        })
    }
}
