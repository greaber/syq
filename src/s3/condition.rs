//! What has to have the name of an object for a write to take place.
//!
//! A copy can look at what is there before it writes, for example with
//! `--if-exists=update-if-older`. Another program can change that in between. A write with
//! a [`Condition`] is refused then, and the copy looks again.
//!
//! `--if-exists=update` needs none. It replaces whatever is there.
use super::{google, tuning::fails_condition, Options};
use aws_sdk_s3::{
    error::{ProvideErrorMetadata, SdkError},
    operation::head_object::HeadObjectOutput,
};
use aws_smithy_runtime_api::client::orchestrator::HttpResponse;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Condition {
    /// Nothing has it.
    New,
    /// The object with this ETag still does.
    Etag(String),
    /// Google Cloud Storage knows an object by its generation instead.
    Generation(String),
}

impl Condition {
    /// For a write that only replaces the object that `head` describes, or nothing if that
    /// is none. Returns none where the service isn't known to keep to it.
    pub fn of(options: &Options, head: Option<&HeadObjectOutput>, in_parts: bool) -> Option<Self> {
        let google = options.is_google();
        // Google keeps to none when an upload in parts is complete, and its own can have no
        // headers for other services beside it.
        if !options.keeps_what_is_there() || google && (in_parts || options.has_headers()) {
            return None;
        }
        let Some(head) = head else {
            return Some(Self::New);
        };
        match google {
            true => google::generation(head).map(|it| Self::Generation(it.to_owned())),
            false => head.e_tag().map(|it| Self::Etag(it.to_owned())),
        }
    }

    /// The header that asks for it in a request that stores an object.
    pub fn header(&self) -> (&'static str, String) {
        match self {
            Self::New => ("if-none-match", "*".into()),
            Self::Etag(etag) => ("if-match", etag.clone()),
            Self::Generation(generation) => (google::IF_GENERATION, generation.clone()),
        }
    }

    /// Whether a write was refused because this does not hold.
    pub fn fails<E: ProvideErrorMetadata>(&self, error: &SdkError<E, HttpResponse>) -> bool {
        self.is_gone(error) || fails_condition(error)
    }

    /// Whether AWS says that someone else has just written to the same name. It completes an
    /// upload in parts no more after that.
    pub fn conflicts<E: ProvideErrorMetadata>(error: &SdkError<E, HttpResponse>) -> bool {
        let code = error.as_service_error().and_then(|error| error.code());
        code == Some("ConditionalRequestConflict")
    }

    /// Whether the service says that nothing is there any more, as AWS and Tigris do instead
    /// of saying that the condition does not hold.
    pub fn is_gone<E: ProvideErrorMetadata>(&self, error: &SdkError<E, HttpResponse>) -> bool {
        let code = error.as_service_error().and_then(|error| error.code());
        *self != Self::New && code == Some("NoSuchKey")
    }

    /// The same as [`Self::header`] for a copy inside the service. Cloudflare R2 ignores the
    /// usual header there, but not its own.
    pub fn copy_headers(&self, options: &Options) -> Vec<(&'static str, String)> {
        let (name, value) = self.header();
        let own = match self {
            Self::New => "cf-copy-destination-if-none-match",
            _ => "cf-copy-destination-if-match",
        };
        let own = options.is_cloudflare().then(|| (own, value.clone()));
        std::iter::once((name, value)).chain(own).collect()
    }
}
