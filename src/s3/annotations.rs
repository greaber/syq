//! What AWS calls annotations of an object. A single request copies them along, and a copy in parts
//! loses them.
use super::client;
use anyhow::Result;
use aws_sdk_s3::Client;
use aws_smithy_runtime_api::{
    box_error::BoxError,
    client::{
        interceptors::{context::BeforeDeserializationInterceptorContextMut, Intercept},
        runtime_components::RuntimeComponents,
    },
};
use aws_smithy_types::{body::SdkBody, config_bag::ConfigBag};
use std::sync::{
    atomic::{AtomicBool, Ordering::Relaxed},
    Arc,
};

#[derive(Debug, PartialEq)]
pub(super) enum Annotations {
    Some,
    None,
    /// The service has none at all, as in some regions.
    Unheard,
}

/// Ask for the annotations of an object.
pub(super) async fn of(
    client: &Client,
    bucket: &str,
    key: &str,
    version: Option<String>,
) -> Result<Annotations> {
    let ignored = Ignored::default();
    let list = client
        .list_object_annotations()
        .bucket(bucket)
        .key(key)
        .set_version_id(version)
        .max_annotation_results(1)
        .customize()
        .interceptor(ignored.clone())
        .send()
        .await
        .map_err(|error| client::request_error("S3 ListObjectAnnotations", error))?;
    Ok(if ignored.0.load(Relaxed) {
        Annotations::Unheard
    } else if list.annotations().is_empty() && list.next_continuation_token().is_none() {
        Annotations::None
    } else {
        Annotations::Some
    })
}

/// More than an answer with one name has, and less than any object that syq asks about.
const LONG: u64 = 1 << 20;

/// A service that doesn't know the question takes it for one for the object, and sends all of it.
/// The SDK would read that into memory.
#[derive(Clone, Debug, Default)]
struct Ignored(Arc<AtomicBool>);
impl Intercept for Ignored {
    fn name(&self) -> &'static str {
        "SyqS3IgnoredAnnotations"
    }
    fn modify_before_deserialization(
        &self,
        context: &mut BeforeDeserializationInterceptorContextMut<'_>,
        _: &RuntimeComponents,
        _: &mut ConfigBag,
    ) -> Result<(), BoxError> {
        let response = context.response_mut();
        let length = response.headers().get("content-length");
        let length = length.and_then(|length| length.parse::<u64>().ok());
        if response.status().is_success() && length.is_some_and(|length| length > LONG) {
            self.0.store(true, Relaxed);
            *response.body_mut() = SdkBody::from("<ListObjectAnnotationsOutput/>");
        }
        Ok(())
    }
}
