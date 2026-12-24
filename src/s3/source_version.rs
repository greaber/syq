//! Whether a request names the version of the object that it reads.
//!
//! Where a bucket keeps versions, an answer tells which one it is about. The
//! requests that follow name that one, so that they get it even if the object
//! is overwritten meanwhile. But that needs a permission of its own
//! (`s3:GetObjectVersion`), which public buckets and many policies do not
//! grant. Without it, requests ask for the object as it is now, as they do in
//! a bucket without versions.
use super::client;
use aws_sdk_s3::error::{ProvideErrorMetadata, SdkError};
use aws_smithy_runtime_api::client::orchestrator::HttpResponse;
use std::{
    future::Future,
    sync::atomic::{AtomicBool, Ordering::Relaxed},
};

pub(super) struct SourceVersion {
    /// Requests without the version will not do.
    required: bool,
    /// The service refuses requests that name a version, and answers the same
    /// ones without it.
    refused: AtomicBool,
}

impl SourceVersion {
    /// The version is `required` if the user named it. Another machine that
    /// signs the requests of a copy also signs for that version alone.
    pub fn new(options: &super::Options, signed_elsewhere: bool) -> Self {
        Self {
            required: options.source_version.is_some() || signed_elsewhere,
            refused: AtomicBool::new(false),
        }
    }

    /// `version`, if requests are to name it.
    pub fn named<'a>(&self, version: Option<&'a str>) -> Option<&'a str> {
        version.filter(|_| !self.refused.load(Relaxed))
    }

    /// Make the request that `send` makes for the version it is given, which
    /// is `version` or none. The answer can be about another version then, so
    /// the caller has to compare it with what it expects, or make the request
    /// depend on the object's ETag.
    pub async fn request<T, E, F>(
        &self,
        version: Option<&str>,
        send: impl Fn(Option<String>) -> F,
    ) -> Result<T, SdkError<E, HttpResponse>>
    where
        E: ProvideErrorMetadata,
        F: Future<Output = Result<T, SdkError<E, HttpResponse>>>,
    {
        let named = self.named(version);
        let answer = send(named.map(str::to_owned)).await;
        let refused = |error| forbidden(error) && !client::archived(error);
        if named.is_none() || self.required || !answer.as_ref().is_err_and(refused) {
            return answer;
        }
        // Seldom needed, so it takes no room in every request's future.
        let answer = Box::pin(send(None)).await;
        // A refusal for another reason says nothing about versions.
        if answer.is_ok() {
            self.refused.store(true, Relaxed);
        }
        answer
    }
}

fn forbidden<E>(error: &SdkError<E, HttpResponse>) -> bool {
    let response = error.raw_response();
    response.is_some_and(|response| response.status().as_u16() == 403)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_sdk_s3::{error::ErrorMetadata, operation::get_object::GetObjectError};
    use std::sync::Mutex;

    type Answer = Result<&'static str, SdkError<GetObjectError, HttpResponse>>;

    fn error(status: u16, code: &str) -> Answer {
        let response = HttpResponse::new(status.try_into().unwrap(), "".into());
        let error = GetObjectError::generic(ErrorMetadata::builder().code(code).build());
        Err(SdkError::service_error(error, response))
    }

    /// Ask for version `v1`. The service gives `named` if a request names it, and
    /// else `unnamed`. Returns its answer, and the version each request named.
    async fn ask(
        source_version: &SourceVersion,
        named: impl Fn() -> Answer,
        unnamed: impl Fn() -> Answer,
    ) -> (Answer, Vec<Option<String>>) {
        let asked = Mutex::new(Vec::new());
        let send = |version: Option<String>| {
            let answer = version.as_ref().map_or_else(&unnamed, |_| named());
            asked.lock().unwrap().push(version);
            std::future::ready(answer)
        };
        let answer = source_version.request(Some("v1"), send).await;
        (answer, asked.into_inner().unwrap())
    }

    fn source_version(options: &[&str], signed_elsewhere: bool) -> SourceVersion {
        let command = ["cp", "--from", "s3://bucket", "key", "--as", "file"];
        let command = command.iter().chain(options).map(Into::into);
        let args = crate::cli::Args::parse_args(&command.collect::<Vec<_>>()).unwrap();
        SourceVersion::new(&args.storage.options.unwrap(), signed_elsewhere)
    }

    #[tokio::test]
    async fn a_refused_version_is_not_named_again() {
        let version = source_version(&[], false);
        let refused = || error(403, "AccessDenied");
        let v1 = || Some("v1".to_owned());
        let (answer, asked) = ask(&version, refused, || Ok("current")).await;
        assert_eq!((answer.unwrap(), asked), ("current", vec![v1(), None]));
        assert_eq!(version.named(Some("v1")), None);
        let (answer, asked) = ask(&version, refused, || Ok("current")).await;
        assert_eq!((answer.unwrap(), asked), ("current", vec![None]));
    }

    #[tokio::test]
    async fn only_a_refusal_of_the_version_itself_counts() {
        let version = source_version(&[], false);
        let v1 = || Some("v1".to_owned());
        // The object is refused altogether.
        let refused = || error(403, "AccessDenied");
        let (answer, asked) = ask(&version, refused, || error(403, "Other")).await;
        let answer = answer.unwrap_err().into_service_error();
        assert_eq!(answer.code(), Some("Other"));
        assert_eq!(asked, [v1(), None]);
        // These would be no different without the version, or bring another one.
        for (status, code) in [
            (403, "InvalidObjectState"),
            (404, "NoSuchVersion"),
            (503, "SlowDown"),
        ] {
            let (answer, asked) = ask(&version, || error(status, code), || Ok("current")).await;
            assert_eq!(answer.unwrap_err().into_service_error().code(), Some(code));
            assert_eq!(asked, [v1()]);
        }
        assert_eq!(version.named(Some("v1")), Some("v1"));
    }

    #[tokio::test]
    async fn a_version_that_was_chosen_or_signed_for_stays() {
        for version in [
            source_version(&["--s3-version-id", "v1"], false),
            source_version(&[], true),
        ] {
            for _ in 0..2 {
                let refused = || error(403, "AccessDenied");
                let (answer, asked) = ask(&version, refused, || Ok("current")).await;
                assert!(answer.is_err());
                assert_eq!(asked, [Some("v1".to_owned())]);
            }
        }
    }
}
